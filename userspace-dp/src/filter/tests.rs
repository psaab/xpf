// Tests for the filter module (#1049). Originally inline in filter.rs,
// relocated as filter_tests.rs in P1 (PR #1052), then renamed to
// filter/tests.rs alongside the structural split into compiler/engine/policer.
// Loaded as a sibling submodule via `#[path = "tests.rs"]` from filter/mod.rs.

use super::*;
// #3077: the flexible-match-range wire struct lives in protocol::security; it is
// only referenced by the flex tests below, so import it here rather than in the
// non-test filter module (which would warn unused in release builds).
use crate::FlexMatchSnapshot;

fn make_filter_state(
    filters: &[FirewallFilterSnapshot],
    policers: &[PolicerSnapshot],
) -> FilterState {
    parse_filter_state(filters, policers, &[], "", "").expect("filter state compiles")
}

fn make_filter_state_with_three_color(
    filters: &[FirewallFilterSnapshot],
    three_color_policers: &[ThreeColorPolicerSnapshot],
) -> FilterState {
    parse_filter_state_with_three_color(filters, &[], three_color_policers, &[], "", "")
        .expect("filter state compiles")
}

fn make_filter_state_with_interfaces(
    filters: &[FirewallFilterSnapshot],
    interfaces: &[crate::InterfaceSnapshot],
) -> FilterState {
    parse_filter_state(filters, &[], interfaces, "", "").expect("filter state compiles")
}

fn assert_changed_input_ifindexes(
    changed: (rustc_hash::FxHashSet<i32>, rustc_hash::FxHashSet<i32>),
    expected_v4: &[i32],
    expected_v6: &[i32],
) {
    assert_eq!(
        changed.0,
        expected_v4.iter().copied().collect(),
        "unexpected IPv4 cached-filter change set"
    );
    assert_eq!(
        changed.1,
        expected_v6.iter().copied().collect(),
        "unexpected IPv6 cached-filter change set"
    );
}

// -- #14656: the coalescer itself is exercised in test builds -------------
//
// Before #14656 `record_filter_counter` was `#[cfg(not(test))]` for the
// coalescer and a write-through `counter.record` under `cfg(test)`, so the
// shipped buffering, counter-switch, and threshold-flush behaviour had no
// cell at all. Mutant M in the issue (both production bodies replaced by
// `let _ = (counter, packet_bytes);`) survived `counted`; neutering
// `FilterCounterCoalescer::record` below now reds every cell in this block.

#[test]
fn filter_coalescer_buffers_until_flush_and_switch_14656() {
    let a = Arc::new(FilterTermCounter::default());
    let b = Arc::new(FilterTermCounter::default());
    let c = Arc::new(FilterTermCounter::default());
    let d = Arc::new(FilterTermCounter::default());
    let e = Arc::new(FilterTermCounter::default());
    let mut coalescer = FilterCounterCoalescer::default();
    for _ in 0..10 {
        coalescer.record(&a, 100);
    }
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(a.packets(), 0, "hits must stay buffered pre-flush");
    assert_eq!(a.bytes(), 0);
    // Up to 4 distinct counters stay buffered without evicting each other.
    coalescer.record(&b, 50);
    coalescer.record(&c, 60);
    coalescer.record(&d, 70);
    assert_eq!(
        a.packets(),
        0,
        "4-slot coalescer must not evict slot 0 when <=4 terms are active"
    );
    // Recording a 5th distinct counter evicts and flushes slot 0 (`a`).
    coalescer.record(&e, 80);
    assert_eq!(
        (a.packets(), a.bytes()),
        (10, 1000),
        "5th distinct counter must evict and flush the oldest pending batch"
    );
    assert_eq!(b.packets(), 0, "b's hit stays buffered");
    coalescer.flush();
    assert_eq!((b.packets(), b.bytes()), (1, 50));
    assert_eq!((c.packets(), c.bytes()), (1, 60));
    assert_eq!((d.packets(), d.bytes()), (1, 70));
    assert_eq!((e.packets(), e.bytes()), (1, 80));
}

#[test]
fn filter_coalescer_threshold_flushes_at_64_14656() {
    let counter = Arc::new(FilterTermCounter::default());
    let mut coalescer = FilterCounterCoalescer::default();
    for _ in 0..63 {
        coalescer.record(&counter, 10);
    }
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(
        counter.packets(),
        0,
        "63 hits must still be buffered below the threshold"
    );
    coalescer.record(&counter, 10);
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(
        (counter.packets(), counter.bytes()),
        (64, 640),
        "the 64th hit must flush the batch without an explicit flush"
    );
}

#[test]
fn filter_thread_local_wrapper_buffers_until_flush_14656() {
    flush_recorded_filter_counters();
    let counter = Arc::new(FilterTermCounter::default());
    for _ in 0..3 {
        record_filter_counter(&counter, 200);
    }
    assert_eq!(
        counter.packets(),
        0,
        "wrapper hits must be coalesced, not written through (#14656)"
    );
    flush_recorded_filter_counters();
    assert_eq!(
        (counter.packets(), counter.bytes()),
        (3, 600)
    );
}

// -- #15107: the operator clear must discard pre-clear pending batches -------

#[test]
fn filter_coalescer_discards_pre_clear_pending_batch_15107() {
    let counter = Arc::new(FilterTermCounter::default());
    let mut coalescer = FilterCounterCoalescer::default();
    for _ in 0..5 {
        coalescer.record(&counter, 100);
    }
    counter.reset();
    // The pending batch was captured under the pre-clear generation: the
    // flush must DROP it, not fold 5 packets onto the freshly-zeroed counter.
    coalescer.flush();
    assert_eq!(
        (counter.packets(), counter.bytes()),
        (0, 0),
        "a pre-clear pending batch resurrected the cleared totals (#15107)"
    );
    // Post-clear hits count fresh from zero under the new generation.
    coalescer.record(&counter, 50);
    coalescer.flush();
    assert_eq!(
        (counter.packets(), counter.bytes()),
        (1, 50),
        "post-clear hits must count fresh from zero (#15107)"
    );
}

#[test]
fn filter_counter_reset_preserves_post_clear_increments_15107() {
    let counter = FilterTermCounter::default();
    counter.record(100);
    counter.record(100);
    counter.reset();
    assert_eq!(
        (counter.packets(), counter.bytes()),
        (0, 0),
        "reset must zero the observed pre-clear totals (#15107)"
    );
    counter.record(200);
    assert_eq!(
        (counter.packets(), counter.bytes()),
        (1, 200),
        "a post-clear increment must survive (#15107)"
    );
}

#[test]
fn filter_counter_concurrent_resets_do_not_over_advance_baseline() {
    let counter = FilterTermCounter::default();
    counter.add_batch(100, 6400);

    // Simulate two concurrent resets observing the same raw shard sum before
    // either updates the baselines; fetch_max must keep baseline at 100/6400
    // rather than double-advancing to 200/12800.
    let raw_packets = counter.raw_packets();
    let raw_bytes = counter.raw_bytes();
    counter.advance_baseline(raw_packets, raw_bytes);
    counter.advance_baseline(raw_packets, raw_bytes);

    counter.add_batch(3, 192);
    assert_eq!(
        (counter.packets(), counter.bytes()),
        (3, 192),
        "concurrent filter resets must not over-advance baseline and swallow post-clear hits"
    );
}

#[test]
fn sharded_filter_counter_multi_worker_and_interleaved_input_output_coalescer() {
    let input_term = Arc::new(FilterTermCounter::default());
    let output_term = Arc::new(FilterTermCounter::default());
    assert_eq!(std::mem::align_of::<FilterTermCounter>(), 64);

    // Interleaved input+output `then count` terms must stay buffered in the
    // 4-slot coalescer without evicting each other on every packet.
    let mut coalescer = FilterCounterCoalescer::default();
    for _ in 0..32 {
        coalescer.record(&input_term, 1500);
        coalescer.record(&output_term, 1500);
    }
    assert_eq!(input_term.packets(), 0);
    assert_eq!(output_term.packets(), 0);
    coalescer.flush();
    assert_eq!((input_term.packets(), input_term.bytes()), (32, 48_000));
    assert_eq!((output_term.packets(), output_term.bytes()), (32, 48_000));

    // Multi-worker dedicated shard aggregation + operator clear.
    let shared = Arc::new(FilterTermCounter::default());
    let mut handles = Vec::new();
    for wid in 0..4u32 {
        let c = Arc::clone(&shared);
        handles.push(std::thread::spawn(move || {
            let _guard = crate::afxdp::WorkerCounterSlotGuard::enter(wid);
            let mut local = FilterCounterCoalescer::default();
            for _ in 0..25 {
                local.record(&c, 128);
            }
            local.flush();
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!((shared.packets(), shared.bytes()), (100, 12_800));
    shared.reset();
    assert_eq!((shared.packets(), shared.bytes()), (0, 0));
    {
        let _guard = crate::afxdp::WorkerCounterSlotGuard::enter(0);
        shared.add_batch(3, 300);
    }
    assert_eq!((shared.packets(), shared.bytes()), (3, 300));
}

#[test]
fn basic_accept_discard() {
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "test-filter".into(),
            family: "inet".into(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "deny-ssh".into(),
                    source_except: false,
                    destination_except: false,
                    source_constrained: false,
                    destination_constrained: false,
                    destination_addresses: vec![],
                    source_addresses: vec![],
                    protocols: vec!["tcp".into()],
                    source_ports: vec![],
                    destination_ports: vec!["22".into()],
                    dscp_values: vec![],
                    action: "discard".into(),
                    next_term: false,
                    count: String::new(),
                    log: false,
                    syslog: false,
                    reject_message_type: String::new(),
                    policer: String::new(),
                    routing_instance: String::new(),
                    forwarding_class: String::new(),
                    dscp_rewrite: None,
                    tcp_flags: None,
                    tcp_flags_forbidden: None,
                    tcp_flags_unparseable: false,
                icmp_type_unrepresentable: false,
                icmp_code_unrepresentable: false,
                dscp_match_unrepresentable: false,
                ports_unrepresentable: false,
                address_unrepresentable: false,
                from_unrepresentable: false,
                    is_fragment: false,
                    icmp_types: vec![],
                    icmp_codes: vec![],
                    flex_match: None,
                    dynamic_applications: vec![],
                    application_categories: vec![],
                    source_ports_except: vec![],
                    destination_ports_except: vec![],
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "allow-all".into(),
                    source_except: false,
                    destination_except: false,
                    source_constrained: false,
                    destination_constrained: false,
                    destination_addresses: vec![],
                    source_addresses: vec![],
                    protocols: vec![],
                    source_ports: vec![],
                    destination_ports: vec![],
                    dscp_values: vec![],
                    action: "accept".into(),
                    next_term: false,
                    count: String::new(),
                    log: false,
                    syslog: false,
                    reject_message_type: String::new(),
                    policer: String::new(),
                    routing_instance: String::new(),
                    forwarding_class: String::new(),
                    dscp_rewrite: None,
                    tcp_flags: None,
                    tcp_flags_forbidden: None,
                    tcp_flags_unparseable: false,
                icmp_type_unrepresentable: false,
                icmp_code_unrepresentable: false,
                dscp_match_unrepresentable: false,
                ports_unrepresentable: false,
                address_unrepresentable: false,
                from_unrepresentable: false,
                    is_fragment: false,
                    icmp_types: vec![],
                    icmp_codes: vec![],
                    flex_match: None,
                    dynamic_applications: vec![],
                    application_categories: vec![],
                    source_ports_except: vec![],
                    destination_ports_except: vec![],
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
        &[],
    );
    // SSH traffic should be discarded
    let result = evaluate_filter(
        &state,
        "inet:test-filter",
        IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 1, 2)),
        PROTO_TCP,
        12345,
        22,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(result.action, FilterAction::Discard);

    // HTTP traffic should be accepted
    let result = evaluate_filter(
        &state,
        "inet:test-filter",
        IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 1, 2)),
        PROTO_TCP,
        12345,
        80,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(result.action, FilterAction::Accept);
}

/// #2521: `then reject` compiles to `FilterAction::Reject(RejectMessage::ADMIN_PROHIBITED)` and stays DISTINCT
/// from `then discard` (`FilterAction::Discard`). The dataplane uses this
/// distinction to synthesize an active reply for reject while keeping discard a
/// silent drop. Fail-on-revert: if the compiler collapses `reject` to
/// `Discard` (the historical silent-drop behavior), this asserts fail.
#[test]
fn reject_action_compiles_distinct_from_discard() {
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "reject-filter".into(),
            family: "inet".into(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "reject-ssh".into(),
                    protocols: vec!["tcp".into()],
                    destination_ports: vec!["22".into()],
                    action: "reject".into(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "discard-telnet".into(),
                    protocols: vec!["tcp".into()],
                    destination_ports: vec!["23".into()],
                    action: "discard".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
        &[],
    );
    let reject = evaluate_filter(
        &state,
        "inet:reject-filter",
        IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 1, 2)),
        PROTO_TCP,
        12345,
        22,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(
        reject.action,
        FilterAction::Reject(RejectMessage::ADMIN_PROHIBITED),
        "`then reject` must compile to FilterAction::Reject(RejectMessage::ADMIN_PROHIBITED), not collapse to Discard"
    );
    let discard = evaluate_filter(
        &state,
        "inet:reject-filter",
        IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 1, 2)),
        PROTO_TCP,
        12345,
        23,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(discard.action, FilterAction::Discard);
}

#[test]
fn interface_filter_log_match_returns_filter_and_term_identity() {
    let state = make_filter_state_with_interfaces(
        &[FirewallFilterSnapshot {
            name: "edge-in".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "log-web".into(),
                protocols: vec!["tcp".into()],
                destination_ports: vec!["443".into()],
                action: "accept".into(),
                log: true,
                syslog: false,
                reject_message_type: String::new(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[crate::InterfaceSnapshot {
            ifindex: 7,
            filter_input_v4: "edge-in".into(),
            ..Default::default()
        }],
    );

    let log_match = evaluate_interface_filter_log_match(
        &state,
        7,
        false,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10)),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
        PROTO_TCP,
        49152,
        443,
        0,
        TermMatchExtra::default(),
        true,
    )
    .expect("logged input filter hit");

    assert_eq!(log_match.filter_id, 0);
    assert_eq!(log_match.term_id, 0);
    assert_eq!(log_match.action, FilterAction::Accept);
}

#[test]
fn interface_filter_log_match_captures_pbr_term_for_cache_replay_14121() {
    // #14121: the cache-seed log capture must freeze a matched PBR term's own
    // `then log` so flow-cache hits can replay it. Previously this returned
    // `None`, so only the cold PBR packet ever logged.
    let state = make_filter_state_with_interfaces(
        &[FirewallFilterSnapshot {
            name: "pbr-in".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "route-and-log".into(),
                protocols: vec!["tcp".into()],
                destination_ports: vec!["443".into()],
                action: "accept".into(),
                log: true,
                syslog: false,
                reject_message_type: String::new(),
                routing_instance: "blue".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[crate::InterfaceSnapshot {
            ifindex: 7,
            filter_input_v4: "pbr-in".into(),
            ..Default::default()
        }],
    );

    let log_match = evaluate_interface_filter_log_match(
        &state,
        7,
        false,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10)),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
        PROTO_TCP,
        49152,
        443,
        0,
        TermMatchExtra::default(),
        true,
    )
    .expect("PBR term log must be captured for cache replay (#14121)");
    assert_eq!(log_match.term_id, 0);
    assert_eq!(log_match.action, FilterAction::Accept);
}

#[test]
fn input_filter_counters_cached_includes_pbr_term_14121() {
    // #14121: the cache-seed counter capture must include a matched PBR
    // term's `then count` (and any fall-through counters before it), so
    // flow-cache hits replay them. Previously the walk returned at the PBR
    // term without pushing its counter.
    let state = make_filter_state_with_interfaces(
        &[FirewallFilterSnapshot {
            name: "pbr-count-in".into(),
            family: "inet".into(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "count-before".into(),
                    protocols: vec!["tcp".into()],
                    destination_ports: vec!["443".into()],
                    action: String::new(),
                    next_term: true,
                    count: "pre-pbr".into(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "route-and-count".into(),
                    protocols: vec!["tcp".into()],
                    destination_ports: vec!["443".into()],
                    action: "accept".into(),
                    count: "pbr-hit".into(),
                    routing_instance: "blue".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
        &[crate::InterfaceSnapshot {
            ifindex: 7,
            filter_input_v4: "pbr-count-in".into(),
            ..Default::default()
        }],
    );
    let counters = evaluate_interface_input_filter_counters_cached(
        &state,
        7,
        false,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10)),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
        PROTO_TCP,
        49152,
        443,
        0,
    );
    assert_eq!(
        counters.len(),
        2,
        "fall-through + PBR term counters must both be captured for cache replay (#14121)"
    );
    // Replay once and assert both handles charged.
    counters.for_each(|c| record_filter_counter(c, 100));
    let filter = state.iface_filter_v4_fast.get(&7).expect("input filter");
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(filter.terms[0].counter.packets(), 1);
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(filter.terms[1].counter.packets(), 1);
    // #14656: counters are coalesced per-thread in every build; flush before asserting.
}
// #14659 (D3-01): a PBR (`then routing-instance`) input term's three-color
// policer, forwarding-class and dscp-rewrite must be enforced by the runtime
// TX-selection walk — the sole enforcer on transit (poll_descriptor defers
// there). Before the fix the walk returned `acc` before
// `merge_matched_tx_modifiers` for any routing-instance term, so the policer
// never metered and FC/DSCP were lost.
#[test]
fn pbr_input_term_enforces_three_color_policer_fc_and_dscp_on_runtime_tx_selection_14659() {
    let state = parse_filter_state_with_three_color(
        &[FirewallFilterSnapshot {
            name: "pbr-ef".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "pbr-ef".into(),
                protocols: vec!["tcp".into()],
                destination_ports: vec!["443".into()],
                action: "accept".into(),
                routing_instance: "vrf-cust".into(),
                forwarding_class: "expedited-forwarding".into(),
                dscp_rewrite: Some(46),
                policer: "tcp-10m".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
        &[ThreeColorPolicerSnapshot {
            name: "tcp-10m".into(),
            mode: "single-rate".into(),
            color_blind: true,
            committed_rate_bytes_per_sec: 1,
            committed_burst_bytes: 1_000,
            peak_or_excess_burst_bytes: 50,
            then_action: "discard".into(),
            ..Default::default()
        }],
        &[crate::InterfaceSnapshot {
            ifindex: 7,
            filter_input_v4: "pbr-ef".into(),
            ..Default::default()
        }],
        "",
        "",
    )
    .expect("filter state compiles");
    let filter = state.iface_filter_v4_fast.get(&7).expect("input filter");
    let meter = |bytes: u64| {
        evaluate_filter_ref_tx_selection_runtime_uncounted(
            filter,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            PROTO_TCP,
            40000,
            443,
            0,
            TermMatchExtra::default(),
            bytes,
            0,
        )
    };
    let first = meter(800);
    assert_eq!(first.forwarding_class, Some("expedited-forwarding"));
    assert_eq!(first.dscp_rewrite, Some(46));
    assert!(!first.policer_drop, "conforming PBR packet must pass");
    let second = meter(800);
    assert!(
        second.policer_drop,
        "second oversized PBR packet must be red-dropped by its three-color policer (#14659)"
    );
    // Cached (flow-cache seed) capture must also contain the PBR term's policer.
    let cached = evaluate_filter_ref_tx_selection_cached(
        filter,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_TCP,
        40000,
        443,
        0,
    );
    assert_eq!(
        cached.three_color_policers.len(),
        1,
        "cached TX selection must carry the PBR term policer for replay"
    );
    assert_eq!(cached.forwarding_class.as_deref(), Some("expedited-forwarding"));
    assert_eq!(cached.dscp_rewrite, Some(46));
}

// #14659: the host-bound session replay capture must include the PBR term's
// policer handle (extend before the routing-instance return), mirroring the
// #14121 counter capture. Before the fix it returned empty.
#[test]
fn pbr_input_term_policer_replay_contains_pbr_term_14659() {
    let state = parse_filter_state_with_three_color(
        &[FirewallFilterSnapshot {
            name: "pbr-pol".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "pbr-pol".into(),
                protocols: vec!["tcp".into()],
                destination_ports: vec!["443".into()],
                action: "accept".into(),
                routing_instance: "vrf-cust".into(),
                policer: "tcp-10m".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
        &[ThreeColorPolicerSnapshot {
            name: "tcp-10m".into(),
            mode: "single-rate".into(),
            color_blind: true,
            committed_rate_bytes_per_sec: 1,
            committed_burst_bytes: 1_000,
            peak_or_excess_burst_bytes: 50,
            then_action: "discard".into(),
            ..Default::default()
        }],
        &[crate::InterfaceSnapshot {
            ifindex: 7,
            filter_input_v4: "pbr-pol".into(),
            ..Default::default()
        }],
        "",
        "",
    )
    .expect("filter state compiles");
    let policers = evaluate_interface_input_filter_policers_cached(
        &state,
        7,
        false,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_TCP,
        40000,
        443,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(
        policers.len(),
        1,
        "policer replay must contain the PBR term (#14659)"
    );
    let first = apply_cached_three_color_policers(&policers, 0, 800);
    assert!(!first.drop);
    let second = apply_cached_three_color_policers(&policers, 0, 800);
    assert!(second.drop, "replayed PBR policer must drop over-rate packet");
}

// #14659: a `next term` policer-drop/log accumulated before a PBR term must
// survive the non-routing walk's deferral (return accumulated `acc`, not
// `FilterResult::default()`).
#[test]
fn non_routing_walk_preserves_next_term_policer_drop_before_pbr_14659() {
    let state = parse_filter_state_with_three_color(
        &[FirewallFilterSnapshot {
            name: "next-then-pbr".into(),
            family: "inet".into(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "police-first".into(),
                    protocols: vec!["tcp".into()],
                    destination_ports: vec!["443".into()],
                    action: String::new(),
                    next_term: true,
                    log: true,
                    policer: "first-pol".into(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "steer".into(),
                    protocols: vec!["tcp".into()],
                    destination_ports: vec!["443".into()],
                    action: "accept".into(),
                    routing_instance: "vrf-cust".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
        &[],
        &[ThreeColorPolicerSnapshot {
            name: "first-pol".into(),
            mode: "single-rate".into(),
            color_blind: true,
            committed_rate_bytes_per_sec: 1,
            committed_burst_bytes: 100,
            peak_or_excess_burst_bytes: 50,
            then_action: "discard".into(),
            ..Default::default()
        }],
        &[crate::InterfaceSnapshot {
            ifindex: 7,
            filter_input_v4: "next-then-pbr".into(),
            ..Default::default()
        }],
        "",
        "",
    )
    .expect("filter state compiles");
    // Inline meter (host-bound): first term meters, second packet is red.
    let eval = |bytes: u64| {
        evaluate_interface_filter_non_routing_counted(
            &state,
            7,
            false,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            PROTO_TCP,
            40000,
            443,
            0,
            TermMatchExtra::default(),
            bytes,
            NonRoutingCountPolicy::Always,
            Some(0),
        )
    };
    let _ = eval(80);
    let second = eval(80);
    assert!(
        second.policer_drop,
        "next-term policer drop must survive the PBR deferral (#14659)"
    );
    assert!(second.log, "next-term log must survive the PBR deferral");
    assert!(second.log_match.is_some());
}

#[test]
fn port_range_matching() {
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "port-range".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "high-ports".into(),
                source_except: false,
                destination_except: false,
                source_constrained: false,
                destination_constrained: false,
                destination_addresses: vec![],
                source_addresses: vec![],
                protocols: vec!["tcp".into()],
                source_ports: vec![],
                destination_ports: vec!["1024-65535".into()],
                dscp_values: vec![],
                action: "discard".into(),
                next_term: false,
                count: String::new(),
                log: false,
                syslog: false,
                reject_message_type: String::new(),
                policer: String::new(),
                routing_instance: String::new(),
                forwarding_class: String::new(),
                dscp_rewrite: None,
                tcp_flags: None,
                tcp_flags_forbidden: None,
                tcp_flags_unparseable: false,
                icmp_type_unrepresentable: false,
                icmp_code_unrepresentable: false,
                dscp_match_unrepresentable: false,
                ports_unrepresentable: false,
                address_unrepresentable: false,
                from_unrepresentable: false,
                is_fragment: false,
                icmp_types: vec![],
                icmp_codes: vec![],
                flex_match: None,
                dynamic_applications: vec![],
                application_categories: vec![],
                source_ports_except: vec![],
                destination_ports_except: vec![],
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
    );
    // Port 2000 is in range
    let result = evaluate_filter(
        &state,
        "inet:port-range",
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_TCP,
        54321,
        2000,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(result.action, FilterAction::Discard);

    // Port 80 is not in range — no match, implicit accept
    let result = evaluate_filter(
        &state,
        "inet:port-range",
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_TCP,
        54321,
        80,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(result.action, FilterAction::Accept);
}

// #2622: negated port match (Junos `destination-port-except` /
// `source-port-except`). A `destination-port-except [ 22 80 ]` term must
// DISCARD every TCP packet whose destination port is NOT 22 and NOT 80, and
// must NOT match (implicit accept) a packet whose dst port IS 22 or 80.
//
// FAIL-ON-REVERT: if the `except` inversion in port_match is reverted to plain
// membership, the two assertions swap — port 80 would discard and port 12345
// would accept — and both asserts below go RED.
#[test]
fn destination_port_except_negation() {
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "dport-except".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "deny-except-web".into(),
                source_except: false,
                destination_except: false,
                source_constrained: false,
                destination_constrained: false,
                destination_addresses: vec![],
                source_addresses: vec![],
                protocols: vec!["tcp".into()],
                source_ports: vec![],
                destination_ports: vec![],
                dscp_values: vec![],
                action: "discard".into(),
                next_term: false,
                count: String::new(),
                log: false,
                syslog: false,
                reject_message_type: String::new(),
                policer: String::new(),
                routing_instance: String::new(),
                forwarding_class: String::new(),
                dscp_rewrite: None,
                tcp_flags: None,
                tcp_flags_forbidden: None,
                tcp_flags_unparseable: false,
                icmp_type_unrepresentable: false,
                icmp_code_unrepresentable: false,
                dscp_match_unrepresentable: false,
                ports_unrepresentable: false,
                address_unrepresentable: false,
                from_unrepresentable: false,
                is_fragment: false,
                icmp_types: vec![],
                icmp_codes: vec![],
                flex_match: None,
                dynamic_applications: vec![],
                application_categories: vec![],
                source_ports_except: vec![],
                destination_ports_except: vec!["22".into(), "80".into()],
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
    );
    // Port 80 IS in the except list -> term does NOT match -> implicit accept.
    let result = evaluate_filter(
        &state,
        "inet:dport-except",
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_TCP,
        54321,
        80,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(
        result.action,
        FilterAction::Accept,
        "port 80 is in the except list, must NOT match the discard term"
    );
    // Port 22 IS in the except list -> implicit accept.
    let result = evaluate_filter(
        &state,
        "inet:dport-except",
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_TCP,
        54321,
        22,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(result.action, FilterAction::Accept, "port 22 is excepted");
    // Port 12345 is NOT in the except list -> term matches -> discard.
    let result = evaluate_filter(
        &state,
        "inet:dport-except",
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_TCP,
        54321,
        12345,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(
        result.action,
        FilterAction::Discard,
        "port 12345 is NOT excepted, must match the discard term"
    );
}

// #2622: source-port-except sibling of the test above, confirming the
// inversion is wired on the SOURCE direction too. FAIL-ON-REVERT: drop the
// source_port_except plumbing in compiler.rs and the second assert goes RED.
#[test]
fn source_port_except_negation() {
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "sport-except".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "deny-except-ephemeral".into(),
                source_except: false,
                destination_except: false,
                source_constrained: false,
                destination_constrained: false,
                destination_addresses: vec![],
                source_addresses: vec![],
                protocols: vec!["udp".into()],
                source_ports: vec![],
                destination_ports: vec![],
                dscp_values: vec![],
                action: "discard".into(),
                next_term: false,
                count: String::new(),
                log: false,
                syslog: false,
                reject_message_type: String::new(),
                policer: String::new(),
                routing_instance: String::new(),
                forwarding_class: String::new(),
                dscp_rewrite: None,
                tcp_flags: None,
                tcp_flags_forbidden: None,
                tcp_flags_unparseable: false,
                icmp_type_unrepresentable: false,
                icmp_code_unrepresentable: false,
                dscp_match_unrepresentable: false,
                ports_unrepresentable: false,
                address_unrepresentable: false,
                from_unrepresentable: false,
                is_fragment: false,
                icmp_types: vec![],
                icmp_codes: vec![],
                flex_match: None,
                dynamic_applications: vec![],
                application_categories: vec![],
                source_ports_except: vec!["53".into()],
                destination_ports_except: vec![],
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
    );
    // Source port 53 IS excepted -> no match -> accept.
    let result = evaluate_filter(
        &state,
        "inet:sport-except",
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        crate::ip_proto::PROTO_UDP,
        53,
        4000,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(
        result.action,
        FilterAction::Accept,
        "src port 53 is excepted"
    );
    // Source port 9999 is NOT excepted -> match -> discard.
    let result = evaluate_filter(
        &state,
        "inet:sport-except",
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        crate::ip_proto::PROTO_UDP,
        9999,
        4000,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(
        result.action,
        FilterAction::Discard,
        "src port 9999 is NOT excepted, must match the discard term"
    );
}

// #12877 (D7-11): a protocol-UNCONSTRAINED port term must never evaluate the
// ICMP/ICMPv6 query pseudo-ports that parse_flow_ports (#3067) supplies —
// (identifier, 0) — nor any other portless-protocol tuple. Pre-#12877 the
// except arm inverted the pseudo destination port 0 into a MATCH, so
// `destination-port-except 80; then discard` dropped every ping while keeping
// its TCP/UDP meaning. FAIL-ON-REVERT: drop the has_l4_ports gate in
// port_terms_match and every ICMP/ICMPv6/GRE assert below goes RED (Discard).
// The snapshots use `..Default::default()` tails (#7689 ratchet hygiene);
// every elided field's derived default is the same zero value the exhaustive
// form would spell out.
#[test]
fn destination_port_except_never_matches_portless_protocols_12877() {
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "dport-except-any".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "deny-except-web".into(),
                // `protocols` deliberately empty (the Default): the
                // protocol-unconstrained shape the cross-field preflight
                // lets through — its never-match reject only fires when a
                // protocol IS declared.
                action: "discard".into(),
                destination_ports_except: vec!["80".into()],
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
    );
    let eval = |protocol, src_port, dst_port| {
        evaluate_filter(
            &state,
            "inet:dport-except-any",
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            protocol,
            src_port,
            dst_port,
            0,
            TermMatchExtra::default(),
        )
        .action
    };
    // Real TCP/UDP behavior is KEPT: port 12345 is not excepted -> discard,
    // port 80 is excepted -> falls through to the implicit accept.
    assert_eq!(
        eval(PROTO_TCP, 54321, 12345),
        FilterAction::Discard,
        "TCP dst 12345 must still match the except term"
    );
    assert_eq!(
        eval(PROTO_TCP, 54321, 80),
        FilterAction::Accept,
        "TCP dst 80 must still be excepted"
    );
    assert_eq!(
        eval(crate::ip_proto::PROTO_UDP, 54321, 5000),
        FilterAction::Discard,
        "UDP dst 5000 must still match the except term"
    );
    // ICMP echo query: the session layer's (identifier, 0) pseudo-ports. The
    // port predicate must NEVER match — ICMP has no destination port to be
    // "not 80" — so the packet falls through to the implicit accept instead of
    // being dropped or PBR-steered by a term about TCP/UDP ports.
    assert_eq!(
        eval(PROTO_ICMP, 0x1234, 0),
        FilterAction::Accept,
        "#12877: ICMP echo (identifier 0x1234, pseudo dst port 0) must not match a destination-port-except term"
    );
    assert_eq!(
        eval(crate::ip_proto::PROTO_ICMPV6, 0x1234, 0),
        FilterAction::Accept,
        "#12877: ICMPv6 echo must not match a destination-port-except term"
    );
    // Same portless semantics for a non-query protocol tuple: GRE has no
    // ports either, so a port predicate about it is unsatisfiable.
    assert_eq!(
        eval(crate::ip_proto::PROTO_GRE, 0, 0),
        FilterAction::Accept,
        "#12877: GRE must not match a destination-port-except term"
    );
}

// #12877 positive-source-port shape: the echo IDENTIFIER is not a source
// port. Pre-#12877 `source-port 4660` matched any ping whose identifier
// happened to equal the configured port (0x1234 == 4660), discarding it.
#[test]
fn source_port_term_never_matches_icmp_identifier_12877() {
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "sport-pick".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "deny-by-src-port".into(),
                action: "discard".into(),
                source_ports: vec!["4660".into()],
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
    );
    let eval = |protocol, src_port| {
        evaluate_filter(
            &state,
            "inet:sport-pick",
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            protocol,
            src_port,
            80,
            0,
            TermMatchExtra::default(),
        )
        .action
    };
    assert_eq!(
        eval(PROTO_ICMP, 0x1234),
        FilterAction::Accept,
        "#12877: an echo identifier numerically equal to the configured source port is NOT that port"
    );
    assert_eq!(
        eval(PROTO_TCP, 0x1234),
        FilterAction::Discard,
        "TCP src port 4660 must still match"
    );
    assert_eq!(
        eval(PROTO_TCP, 0x1235),
        FilterAction::Accept,
        "TCP src port 4661 must still fall through"
    );
}

// #12877 source-except shape: the identifier is also not "a port that differs
// from 80". Pre-#12877 every ICMP query matched `source-port-except 80`.
#[test]
fn source_port_except_never_matches_icmp_query_12877() {
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "sport-except-any".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "deny-except-dns".into(),
                action: "discard".into(),
                source_ports_except: vec!["80".into()],
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
    );
    let eval = |protocol, src_port| {
        evaluate_filter(
            &state,
            "inet:sport-except-any",
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            protocol,
            src_port,
            5000,
            0,
            TermMatchExtra::default(),
        )
        .action
    };
    assert_eq!(
        eval(PROTO_ICMP, 0x1234),
        FilterAction::Accept,
        "#12877: an ICMP query must not match a source-port-except term via its identifier"
    );
    assert_eq!(
        eval(crate::ip_proto::PROTO_UDP, 80),
        FilterAction::Accept,
        "UDP src port 80 must still be excepted"
    );
    assert_eq!(
        eval(crate::ip_proto::PROTO_UDP, 81),
        FilterAction::Discard,
        "UDP src port 81 must still match the except term"
    );
}

#[test]
fn protocol_matching() {
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "proto-filter".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "deny-icmp".into(),
                source_except: false,
                destination_except: false,
                source_constrained: false,
                destination_constrained: false,
                destination_addresses: vec![],
                source_addresses: vec![],
                protocols: vec!["icmp".into()],
                source_ports: vec![],
                destination_ports: vec![],
                dscp_values: vec![],
                action: "discard".into(),
                next_term: false,
                count: String::new(),
                log: false,
                syslog: false,
                reject_message_type: String::new(),
                policer: String::new(),
                routing_instance: String::new(),
                forwarding_class: String::new(),
                dscp_rewrite: None,
                tcp_flags: None,
                tcp_flags_forbidden: None,
                tcp_flags_unparseable: false,
                icmp_type_unrepresentable: false,
                icmp_code_unrepresentable: false,
                dscp_match_unrepresentable: false,
                ports_unrepresentable: false,
                address_unrepresentable: false,
                from_unrepresentable: false,
                is_fragment: false,
                icmp_types: vec![],
                icmp_codes: vec![],
                flex_match: None,
                dynamic_applications: vec![],
                application_categories: vec![],
                source_ports_except: vec![],
                destination_ports_except: vec![],
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
    );
    // ICMP should be discarded
    let result = evaluate_filter(
        &state,
        "inet:proto-filter",
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_ICMP,
        0,
        0,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(result.action, FilterAction::Discard);

    // TCP should pass (no match)
    let result = evaluate_filter(
        &state,
        "inet:proto-filter",
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_TCP,
        1234,
        80,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(result.action, FilterAction::Accept);
}

#[test]
fn protocol_bitmap_rejects_unresolved_fragment_header_protocol_v4_and_v6_11338() {
    let state = make_filter_state(
        &[
            FirewallFilterSnapshot {
                name: "proto-v4".into(),
                family: "inet".into(),
                terms: vec![FirewallTermSnapshot {
                    name: "deny-tcp".into(),
                    protocols: vec!["tcp".into()],
                    action: "discard".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            FirewallFilterSnapshot {
                name: "proto-v6".into(),
                family: "inet6".into(),
                terms: vec![FirewallTermSnapshot {
                    name: "deny-tcp".into(),
                    protocols: vec!["tcp".into()],
                    action: "discard".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            FirewallFilterSnapshot {
                name: "proto-255".into(),
                family: "inet".into(),
                terms: vec![FirewallTermSnapshot {
                    name: "deny-255".into(),
                    protocols: vec!["255".into()],
                    action: "discard".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        &[],
    );
    let fragment_extra = || TermMatchExtra {
        is_fragment: true,
        l4_present: false,
        native_fragment_sentinel: true,
        ..Default::default()
    };

    assert_eq!(
        evaluate_filter(
            &state,
            "inet:proto-v4",
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            crate::session::SHIM_PROTO_FRAGMENT_NO_L4,
            0,
            0,
            0,
            fragment_extra(),
        )
        .action,
        FilterAction::Accept,
        "unresolved native-fragment protocol must not match a TCP term"
    );
    assert_eq!(
        evaluate_filter(
            &state,
            "inet:proto-255",
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            crate::session::SHIM_PROTO_FRAGMENT_NO_L4,
            0,
            0,
            0,
            fragment_extra(),
        )
        .action,
        FilterAction::Accept,
        "unresolved sentinel 255 must not match the authorable protocol 255 term"
    );
    let actual_255_extra = TermMatchExtra {
        is_fragment: true,
        l4_present: false,
        native_fragment_sentinel: true,
        fragment_protocol: Some(255),
        ..Default::default()
    };
    assert_eq!(
        evaluate_filter(
            &state,
            "inet:proto-255",
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            crate::session::SHIM_PROTO_FRAGMENT_NO_L4,
            0,
            0,
            0,
            actual_255_extra,
        )
        .action,
        FilterAction::Discard,
        "a recovered wire protocol 255 must remain matchable"
    );
    assert_eq!(
        evaluate_filter(
            &state,
            "inet:proto-v4",
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            crate::ip_proto::PROTO_TCP,
            0,
            0,
            0,
            fragment_extra(),
        )
        .action,
        FilterAction::Discard,
        "decapsulated TCP fragment must match exactly"
    );
    assert_eq!(
        evaluate_filter(
            &state,
            "inet:proto-v4",
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            crate::ip_proto::PROTO_UDP,
            0,
            0,
            0,
            fragment_extra(),
        )
        .action,
        FilterAction::Accept,
        "decapsulated UDP fragment must not match a TCP term"
    );
    assert_eq!(
        evaluate_filter(
            &state,
            "inet6:proto-v6",
            IpAddr::V6("2001:db8::1".parse().expect("v6 src")),
            IpAddr::V6("2001:db8::2".parse().expect("v6 dst")),
            crate::session::SHIM_PROTO_FRAGMENT_NO_L4,
            0,
            0,
            0,
            fragment_extra(),
        )
        .action,
        FilterAction::Accept,
        "unresolved native-fragment protocol must not match an IPv6 TCP term"
    );
    assert_eq!(
        evaluate_filter(
            &state,
            "inet6:proto-v6",
            IpAddr::V6("2001:db8::1".parse().expect("v6 src")),
            IpAddr::V6("2001:db8::2".parse().expect("v6 dst")),
            crate::ip_proto::PROTO_TCP,
            0,
            0,
            0,
            fragment_extra(),
        )
        .action,
        FilterAction::Discard,
        "decapsulated IPv6 TCP fragment must match exactly"
    );
    assert_eq!(
        evaluate_filter(
            &state,
            "inet6:proto-v6",
            IpAddr::V6("2001:db8::1".parse().expect("v6 src")),
            IpAddr::V6("2001:db8::2".parse().expect("v6 dst")),
            crate::ip_proto::PROTO_UDP,
            0,
            0,
            0,
            fragment_extra(),
        )
        .action,
        FilterAction::Accept,
        "decapsulated IPv6 UDP fragment must not match a TCP term"
    );
}


#[test]
fn dscp_rewrite_action() {
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "dscp-rewrite".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "mark-ef".into(),
                source_except: false,
                destination_except: false,
                source_constrained: false,
                destination_constrained: false,
                destination_addresses: vec![],
                source_addresses: vec![],
                protocols: vec!["udp".into()],
                source_ports: vec![],
                destination_ports: vec!["5060".into()],
                dscp_values: vec![],
                action: "accept".into(),
                next_term: false,
                count: String::new(),
                log: false,
                syslog: false,
                reject_message_type: String::new(),
                policer: String::new(),
                routing_instance: String::new(),
                forwarding_class: String::new(),
                dscp_rewrite: Some(46), // EF
                tcp_flags: None,
                tcp_flags_forbidden: None,
                tcp_flags_unparseable: false,
                icmp_type_unrepresentable: false,
                icmp_code_unrepresentable: false,
                dscp_match_unrepresentable: false,
                ports_unrepresentable: false,
                address_unrepresentable: false,
                from_unrepresentable: false,
                is_fragment: false,
                icmp_types: vec![],
                icmp_codes: vec![],
                flex_match: None,
                dynamic_applications: vec![],
                application_categories: vec![],
                source_ports_except: vec![],
                destination_ports_except: vec![],
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
    );
    let result = evaluate_filter(
        &state,
        "inet:dscp-rewrite",
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_UDP,
        54321,
        5060,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(result.action, FilterAction::Accept);
    assert_eq!(result.dscp_rewrite, Some(46));
}

#[test]
fn dscp_rewrite_action_allows_default_zero() {
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "dscp-default".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "mark-default".into(),
                source_except: false,
                destination_except: false,
                source_constrained: false,
                destination_constrained: false,
                destination_addresses: vec![],
                source_addresses: vec![],
                protocols: vec!["udp".into()],
                source_ports: vec![],
                destination_ports: vec!["5060".into()],
                dscp_values: vec![],
                action: "accept".into(),
                next_term: false,
                count: String::new(),
                log: false,
                syslog: false,
                reject_message_type: String::new(),
                policer: String::new(),
                routing_instance: String::new(),
                forwarding_class: String::new(),
                dscp_rewrite: Some(0),
                tcp_flags: None,
                tcp_flags_forbidden: None,
                tcp_flags_unparseable: false,
                icmp_type_unrepresentable: false,
                icmp_code_unrepresentable: false,
                dscp_match_unrepresentable: false,
                ports_unrepresentable: false,
                address_unrepresentable: false,
                from_unrepresentable: false,
                is_fragment: false,
                icmp_types: vec![],
                icmp_codes: vec![],
                flex_match: None,
                dynamic_applications: vec![],
                application_categories: vec![],
                source_ports_except: vec![],
                destination_ports_except: vec![],
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
    );
    let result = evaluate_filter(
        &state,
        "inet:dscp-default",
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_UDP,
        54321,
        5060,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(result.action, FilterAction::Accept);
    assert_eq!(result.dscp_rewrite, Some(0));
}

// #4514: a legacy single-rate `firewall policer` with `then discard` must be
// ENFORCED on the dataplane — traffic above the committed token bucket is
// dropped, in-rate traffic passes, and the metered term is flow-cache-safe (the
// runtime handle is cached and re-metered, never frozen as a static verdict).
// Before #4514 the term's policer was parsed into a `state.policers` map that
// nothing consumed, so the rate-limit was silently unenforced (fail-open). This
// test drops with the compiler lowering removed (RED on revert).
#[test]
fn single_rate_policer_discard_is_enforced() {
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "rl".into(),
            family: "inet".into(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "meter".into(),
                    // Fall-through modifier-only term (`then policer P`): the
                    // policer meters every matched (UDP) packet.
                    protocols: vec!["udp".into()],
                    policer: "rl-1kbps".into(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "unpoliced".into(),
                    protocols: vec!["tcp".into()],
                    action: "accept".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
        &[PolicerSnapshot {
            name: "rl-1kbps".into(),
            bandwidth_bps: 8_000, // 1000 bytes/sec committed rate
            burst_bytes: 1_000,   // 1000-byte bucket
            discard_excess: true,
            ..Default::default()
        }],
    );

    let filter = state.filters.get("inet:rl").expect("compiled filter");
    // The single-rate policer is lowered into the metered three-color runtime.
    assert!(
        filter.has_three_color_policer_terms,
        "single-rate policer must link a metered runtime"
    );

    let meter = |bytes: u64| {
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
            0, // now_ns fixed so no refill between packets
        )
    };

    // First packet drains most of the 1000-byte bucket — conforming (passes).
    let first = meter(900);
    assert!(!first.policer_drop, "in-rate packet must pass");
    // Next packet exceeds the remaining ~100 tokens — non-conforming (dropped).
    let second = meter(900);
    assert!(
        second.policer_drop,
        "traffic above the committed rate must be discarded"
    );

    // A non-policed term is unaffected: TCP matches the second term (no policer)
    // and is accepted without a policer drop.
    let unpoliced = evaluate_filter_ref_tx_selection_runtime_counted(
        filter,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_TCP,
        12345,
        5000,
        0,
        TermMatchExtra::default(),
        9_000,
        0,
    );
    assert!(
        !unpoliced.policer_drop,
        "a non-policed term must not be policed"
    );
    assert_eq!(unpoliced.action, FilterAction::Accept);

    // The metered term is NOT flow-cached as a static verdict: the cached
    // TX-selection descriptor carries the policer runtime handle so it re-meters
    // on every hit (mirrors three-color cache treatment).
    let cached = evaluate_filter_ref_tx_selection_cached(
        filter,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_UDP,
        12345,
        5000,
        0,
    );
    assert_eq!(
        cached.three_color_policers.len(),
        1,
        "policed term must cache the runtime handle for per-hit re-metering"
    );

    // Status exposes the lowered runtime as a single-rate policer.
    let status = state.three_color_policer_statuses();
    assert_eq!(status.len(), 1);
    assert_eq!(status[0].mode, "single-rate");
    assert!(status[0].drop_packets >= 1, "a drop must be counted");
}

// #16714 / #17760: burst = the shared one-frame floor (1518) must admit
// a maximum-sized 802.1Q-tagged frame for BOTH the two-color (legacy
// single-rate `firewall policer`, CBS=EBS=burst with yellow+red drop,
// as build_single_rate_policer_state lowers it) and three-color paths.
// The meter charges the full Ethernet frame (meta.pkt_len): at a 1500
// MTU, a VLAN frame costs 1500 + 14-byte Ethernet header + 4-byte tag
// = 1518. Pre-fix the Go floor was 1514, so a burst-1514 two-color
// policer dropped this frame at any rate (now rejected at commit).
// FAIL-ON-REVERT (Go side): lowering minPolicerBurstBytes16714 below
// 1518 re-admits the dropping configuration; this cell pins the meter
// semantics the floor is expressed in.
#[test]
fn policer_burst_floor_16714_admits_max_frame_both_paths() {
    const FLOOR: u64 = 1518; // 1500 MTU + 14 Ethernet header + 4-byte VLAN tag
    const MAX_FRAME: u64 = 1518;
    let drop_treatments = ThreeColorTreatments {
        green: ColorTreatment::default(),
        yellow: ColorTreatment::drop(),
        red: ColorTreatment::drop(),
    };
    // Two-color lowering (CBS=EBS=burst, discard): floor admits max frame.
    let two = ThreeColorPolicerState::sr_tcm_with_treatments(
        100_000_000,
        FLOOR,
        FLOOR,
        true,
        drop_treatments,
    )
    .expect("floor two-color policer");
    let d = two.meter(0, MAX_FRAME, PacketColor::Green);
    assert_eq!(d.color, PacketColor::Green, "two-color floor must admit max frame as Green");
    assert!(!d.drop, "two-color floor must not drop max frame");
    // Two-color at the old 1514 floor drops the same tagged frame
    // (#17760 now rejects it at commit; meter semantics are unchanged).
    let old = ThreeColorPolicerState::sr_tcm_with_treatments(
        100_000_000,
        1514,
        1514,
        true,
        drop_treatments,
    )
    .expect("old two-color policer");
    let d_old = old.meter(0, MAX_FRAME, PacketColor::Green);
    assert!(d_old.drop, "1514 burst must drop a 1518-byte VLAN frame (pre-#17760 defect)");
    // Three-color single-rate: CBS=EBS=floor admits the max frame.
    let three = ThreeColorPolicerState::sr_tcm_with_treatments(
        100_000_000,
        FLOOR,
        FLOOR,
        true,
        ThreeColorTreatments {
            red: ColorTreatment::drop(),
            ..ThreeColorTreatments::default()
        },
    )
    .expect("floor three-color policer");
    let d3 = three.meter(0, MAX_FRAME, PacketColor::Green);
    assert_eq!(d3.color, PacketColor::Green, "three-color floor must admit max frame as Green");
    // Three-color two-rate: CBS=PBS=floor admits the max frame.
    let three2 = ThreeColorPolicerState::tr_tcm_with_treatments(
        100_000_000,
        FLOOR,
        200_000_000,
        FLOOR,
        true,
        ThreeColorTreatments {
            red: ColorTreatment::drop(),
            ..ThreeColorTreatments::default()
        },
    )
    .expect("floor two-rate policer");
    let d32 = three2.meter(0, MAX_FRAME, PacketColor::Green);
    assert_eq!(d32.color, PacketColor::Green, "two-rate floor must admit max frame as Green");
    assert!(!d32.drop, "two-rate floor must not drop max frame");
}

#[test]
fn three_color_runtime_ids_and_miss_path_counters_are_stable() {
    let state = make_filter_state_with_three_color(
        &[FirewallFilterSnapshot {
            name: "policed".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "meter".into(),
                action: "accept".into(),
                policer: "alpha".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[
            ThreeColorPolicerSnapshot {
                name: "zeta".into(),
                mode: "single-rate".into(),
                color_blind: true,
                committed_rate_bytes_per_sec: 1,
                committed_burst_bytes: 100,
                peak_or_excess_burst_bytes: 50,
                then_action: "discard".into(),
                ..Default::default()
            },
            ThreeColorPolicerSnapshot {
                name: "alpha".into(),
                mode: "single-rate".into(),
                color_blind: true,
                committed_rate_bytes_per_sec: 1,
                committed_burst_bytes: 100,
                peak_or_excess_burst_bytes: 50,
                then_action: "discard".into(),
                ..Default::default()
            },
        ],
    );

    let alpha_scope = PolicerRuntimeScope::for_term("inet", "policed", "meter", "alpha");
    let alpha_runtime = state
        .three_color_policer_by_scope
        .get(&alpha_scope)
        .expect("referenced alpha runtime");
    let zeta_scope = PolicerRuntimeScope::unreferenced("zeta");
    let zeta_runtime = state
        .three_color_policer_by_scope
        .get(&zeta_scope)
        .expect("unreferenced zeta status runtime");
    assert_eq!(
        zeta_runtime.id,
        three_color_policer_runtime_id("zeta"),
        "unreferenced definitions retain their name-derived status ID"
    );
    assert_ne!(
        alpha_runtime.id, zeta_runtime.id,
        "distinct scopes need distinct cache-dedup identities"
    );

    let filter = state.filters.get("inet:policed").unwrap();
    assert!(filter.has_three_color_policer_terms);
    let first = evaluate_filter_ref_tx_selection_runtime_counted(
        filter,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_UDP,
        12345,
        5000,
        0,
        TermMatchExtra::default(),
        100,
        0,
    );
    assert!(!first.policer_drop);

    let second = evaluate_filter_ref_tx_selection_runtime_counted(
        filter,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_UDP,
        12345,
        5000,
        0,
        TermMatchExtra::default(),
        51,
        0,
    );
    assert!(second.policer_drop);

    let status = state.three_color_policer_statuses();
    assert_eq!(status.len(), 2);
    let zeta = status.iter().find(|item| item.name == "zeta").unwrap();
    assert_eq!(zeta.id, zeta_runtime.id);
    let alpha = status.iter().find(|item| item.name == "alpha").unwrap();
    assert_eq!(alpha.mode, "single-rate");
    assert!(alpha.color_blind);
    assert_eq!(alpha.green_packets, 1);
    assert_eq!(alpha.green_bytes, 100);
    assert_eq!(alpha.red_packets, 1);
    assert_eq!(alpha.red_bytes, 51);
    assert_eq!(alpha.drop_packets, 1);
    assert_eq!(alpha.drop_bytes, 51);
}

#[test]
fn single_rate_policer_instances_are_term_scoped_11333() {
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "legacy-rl".into(),
            family: "inet".into(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "meter-first".into(),
                    policer: "shared-legacy".into(),
                    next_term: true,
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "meter-second".into(),
                    action: "accept".into(),
                    policer: "shared-legacy".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
        &[PolicerSnapshot {
            name: "shared-legacy".into(),
            bandwidth_bps: 8_000,
            burst_bytes: 1_000,
            discard_excess: true,
            ..Default::default()
        }],
    );
    let filter = state.filters.get("inet:legacy-rl").expect("compiled filter");
    let result = evaluate_filter_ref_tx_selection_runtime_counted(
        filter,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_UDP,
        12345,
        5000,
        0,
        TermMatchExtra::default(),
        1_000,
        0,
    );
    assert!(!result.policer_drop, "each term starts with its own bucket");
    assert_eq!(result.action, FilterAction::Accept);
    // #15680: statuses are per-term rows carrying their scope, not a
    // name-keyed aggregate. Each term metered one conforming packet.
    let status = state.three_color_policer_statuses();
    assert_eq!(status.len(), 2);
    for row in &status {
        assert_eq!(row.name, "shared-legacy");
        assert_eq!(row.green_packets, 1);
        assert_eq!(row.green_bytes, 1_000);
        assert_eq!(row.red_packets, 0);
        assert_eq!(row.drop_packets, 0);
    }
    let terms: Vec<&str> = status.iter().map(|row| row.term_name.as_str()).collect();
    assert!(terms.contains(&"meter-first"), "status rows: {status:?}");
    assert!(terms.contains(&"meter-second"), "status rows: {status:?}");
    assert!(status.iter().all(|row| row.family == "inet" && row.filter_name == "legacy-rl"));
}

#[test]
fn flow_cache_hits_run_three_color_policer() {
    let state = make_filter_state_with_three_color(
        &[FirewallFilterSnapshot {
            name: "policed".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "meter".into(),
                action: "accept".into(),
                policer: "cache-pol".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[ThreeColorPolicerSnapshot {
            name: "cache-pol".into(),
            mode: "single-rate".into(),
            color_blind: true,
            committed_rate_bytes_per_sec: 1,
            committed_burst_bytes: 100,
            peak_or_excess_burst_bytes: 50,
            then_action: "discard".into(),
            ..Default::default()
        }],
    );

    let filter = state.filters.get("inet:policed").unwrap();
    let cached = evaluate_filter_ref_tx_selection_cached(
        filter,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_UDP,
        12345,
        5000,
        0,
    );
    assert_eq!(cached.three_color_policers.len(), 1);

    let first = apply_cached_three_color_policers(&cached.three_color_policers, 0, 100);
    assert!(!first.drop);
    let second = apply_cached_three_color_policers(&cached.three_color_policers, 0, 51);
    assert!(second.drop);

    let status = state.three_color_policer_statuses();
    assert_eq!(status[0].green_packets, 1);
    assert_eq!(status[0].red_packets, 1);
    assert_eq!(status[0].drop_packets, 1);
}

// #4566: three fall-through three-color policer terms on ONE flow. The cached
// TX-selection replay MUST carry all three policers — the previous two-`Option`
// layout silently dropped the 3rd, so its rate limit was never enforced on the
// cached path. RED on revert: `len()` is 2 and `gamma` never meters.
#[test]
fn flow_cache_hit_runs_all_three_fall_through_policers() {
    fn policer(name: &str) -> ThreeColorPolicerSnapshot {
        ThreeColorPolicerSnapshot {
            name: name.into(),
            mode: "single-rate".into(),
            color_blind: true,
            // Generous committed burst so a single 100-byte packet is GREEN on
            // every policer — the assertion checks each one metered, not that it
            // dropped.
            committed_rate_bytes_per_sec: 1,
            committed_burst_bytes: 10_000,
            peak_or_excess_burst_bytes: 5_000,
            then_action: "discard".into(),
            ..Default::default()
        }
    }
    fn fall_through_term(name: &str, policer: &str, terminating: bool) -> FirewallTermSnapshot {
        FirewallTermSnapshot {
            name: name.into(),
            // Authored `next term` => fall-through (continue_term, #14632);
            // a terminating "accept" stops the walk but still merges its own
            // policer first. Modifier-only without next_term would implicitly
            // accept and stop the walk.
            action: if terminating { "accept".into() } else { String::new() },
            next_term: !terminating,
            policer: policer.into(),
            ..Default::default()
        }
    }

    let state = make_filter_state_with_three_color(
        &[FirewallFilterSnapshot {
            name: "policed".into(),
            family: "inet".into(),
            terms: vec![
                fall_through_term("t-alpha", "alpha", false),
                fall_through_term("t-beta", "beta", false),
                fall_through_term("t-gamma", "gamma", true),
            ],
            ..Default::default()
        }],
        &[policer("alpha"), policer("beta"), policer("gamma")],
    );

    let filter = state.filters.get("inet:policed").unwrap();
    let cached = evaluate_filter_ref_tx_selection_cached(
        filter,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_UDP,
        12345,
        5000,
        0,
    );
    // The 3rd policer must NOT be truncated out of the cached set (RED: 2).
    assert_eq!(
        cached.three_color_policers.len(),
        3,
        "cached path must carry all three fall-through policers"
    );

    // One cached-path packet must meter ALL THREE policers. On revert `gamma` is
    // dropped from the cached set and never records a green packet.
    let action = apply_cached_three_color_policers(&cached.three_color_policers, 0, 100);
    assert!(!action.drop);

    let status = state.three_color_policer_statuses();
    for name in ["alpha", "beta", "gamma"] {
        let item = status
            .iter()
            .find(|item| item.name == name)
            .unwrap_or_else(|| panic!("policer {name} missing from status"));
        assert_eq!(
            item.green_packets, 1,
            "policer {name} must meter the cached-path packet"
        );
    }
}

// #4566 unchanged-behavior guard: a flow with exactly TWO fall-through policer
// terms still caches both and meters both — identical to pre-fix behavior for
// the common case (the fix only affects the 3rd+ policer).
#[test]
fn flow_cache_hit_runs_both_fall_through_policers() {
    fn policer(name: &str) -> ThreeColorPolicerSnapshot {
        ThreeColorPolicerSnapshot {
            name: name.into(),
            mode: "single-rate".into(),
            color_blind: true,
            committed_rate_bytes_per_sec: 1,
            committed_burst_bytes: 10_000,
            peak_or_excess_burst_bytes: 5_000,
            then_action: "discard".into(),
            ..Default::default()
        }
    }

    let state = make_filter_state_with_three_color(
        &[FirewallFilterSnapshot {
            name: "policed".into(),
            family: "inet".into(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "t-alpha".into(),
                    action: String::new(),
                    next_term: true,
                    policer: "alpha".into(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "t-beta".into(),
                    action: "accept".into(),
                    policer: "beta".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
        &[policer("alpha"), policer("beta")],
    );

    let filter = state.filters.get("inet:policed").unwrap();
    let cached = evaluate_filter_ref_tx_selection_cached(
        filter,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_UDP,
        12345,
        5000,
        0,
    );
    assert_eq!(cached.three_color_policers.len(), 2);

    let action = apply_cached_three_color_policers(&cached.three_color_policers, 0, 100);
    assert!(!action.drop);
    let status = state.three_color_policer_statuses();
    for name in ["alpha", "beta"] {
        let item = status.iter().find(|item| item.name == name).unwrap();
        assert_eq!(item.green_packets, 1);
    }
}

// #15793: cached/deferred three-color policer replay must apply DSCP
// rewrites with the same precedence as the fresh/inline walk — the LATEST
// matched term's policer rewrite wins. The cached replay folded with
// `.or` (first-wins), so two fall-through policer terms carrying distinct
// DSCP rewrites emitted the first term's mark on cached packets while the
// inline walk (per-term assignment in merge_matched_tx_modifiers /
// merge_matched_modifiers) emitted the second term's. Because production
// snapshot policers carry no DSCP treatments, the runtimes are built
// directly so each term's policer has a deterministic rewrite.
#[test]
fn cached_three_color_replay_latest_policer_dscp_wins_15793() {
    use std::sync::Arc as StdArc;
    let rt = |id: u32, name: &str, dscp: u8| {
        let treatments = ThreeColorTreatments {
            green: ColorTreatment::rewrite(dscp),
            yellow: ColorTreatment::rewrite(dscp),
            red: ColorTreatment::rewrite(dscp),
        };
        let state =
            ThreeColorPolicerState::sr_tcm_with_treatments(1, 10_000, 5_000, true, treatments)
                .expect("valid srTCM");
        StdArc::new(ThreeColorPolicerRuntime::new(id, name.into(), state))
    };
    let first_pol = rt(90_001, "first-pol".into(), 10);
    let second_pol = rt(90_002, "second-pol".into(), 46);
    let make_term =
        |id: u32, name: &str, pol: &StdArc<ThreeColorPolicerRuntime>, cont: bool| FilterTerm {
            id,
            name: name.into(),
            source_v4: Vec::new(),
            source_v6: Vec::new(),
            dest_v4: Vec::new(),
            dest_v6: Vec::new(),
            source_addr_constrained: false,
            dest_addr_constrained: false,
            source_except: false,
            dest_except: false,
            protocol_bitmap: [0; 4],
            protocol_match_enabled: false,
            source_ports: PortMatcher::Any,
            dest_ports: PortMatcher::Any,
            source_port_constrained: false,
            dest_port_constrained: false,
            source_port_except: false,
            dest_port_except: false,
            dscp_bitmap: 0,
            dscp_match_enabled: false,
            tcp_flags_mask: None,
            tcp_flags_forbidden: None,
            is_fragment: false,
            icmp_type_bitmap: [0; 4],
            icmp_type_match_enabled: false,
            icmp_code_bitmap: [0; 4],
            icmp_code_match_enabled: false,
            flex_enabled: false,
            flex_offset: 0,
            flex_length: 0,
            flex_value: 0,
            flex_mask: 0,
            flex_match_start: FlexMatchStart::Layer3,
            packet_lengths: PacketLengthMatcher::Any,
            packet_length_constrained: false,
            geo: TermGeoMatch::default(),
            action: FilterAction::Accept,
            continue_term: cont,
            count: String::new(),
            has_count: false,
            log: false,
            policer_name: StdArc::from(""),
            three_color_policer: Some(StdArc::clone(pol)),
            routing_instance: StdArc::from(""),
            forwarding_class: StdArc::from(""),
            dscp_rewrite: None,
            dynamic_app: None,
            counter: StdArc::new(FilterTermCounter::default()),
        };
    let filter = Filter {
        id: 1,
        name: "policed".into(),
        family: "inet".into(),
        terms: vec![
            make_term(1, "t-first", &first_pol, true),
            make_term(2, "t-second", &second_pol, false),
        ],
        affects_tx_selection: true,
        affects_route_lookup: false,
        has_counter_terms: false,
        has_log_terms: false,
        has_terminal_action_terms: true,
        has_dscp_match_terms: false,
        has_per_packet_l4_match_terms: false,
        has_three_color_policer_terms: true,
        tss: None,
        has_geo_match_terms: false,
        geo_table: crate::geoip::GeoTableHandle::new(),
    };
    // Fresh/inline walk: latest matched term wins.
    let fresh = evaluate_filter_ref_tx_selection_runtime_counted(
        &filter,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_UDP,
        12345,
        5000,
        0,
        TermMatchExtra::default(),
        100,
        0,
    );
    assert_eq!(
        fresh.dscp_rewrite,
        Some(46),
        "fresh walk: latest matched term's policer rewrite wins (#15793)"
    );
    // Cached capture + replay must agree with the fresh walk.
    let cached = evaluate_filter_ref_tx_selection_cached(
        &filter,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_UDP,
        12345,
        5000,
        0,
    );
    assert_eq!(cached.three_color_policers.len(), 2);
    let replayed = apply_cached_three_color_policers(&cached.three_color_policers, 0, 100);
    assert_eq!(
        replayed.dscp_rewrite, fresh.dscp_rewrite,
        "cached replay DSCP must equal fresh walk DSCP (#15793)"
    );
    assert_eq!(replayed.dscp_rewrite, Some(46));
}

#[test]
fn equivalent_snapshot_refresh_preserves_three_color_state_and_counters() {
    let filters = [FirewallFilterSnapshot {
        name: "policed".into(),
        family: "inet".into(),
        terms: vec![FirewallTermSnapshot {
            name: "meter".into(),
            action: "accept".into(),
            policer: "stable-pol".into(),
            ..Default::default()
        }],
        ..Default::default()
    }];
    let policers = [ThreeColorPolicerSnapshot {
        name: "stable-pol".into(),
        mode: "single-rate".into(),
        color_blind: true,
        committed_rate_bytes_per_sec: 1,
        committed_burst_bytes: 100,
        peak_or_excess_burst_bytes: 50,
        then_action: "discard".into(),
        ..Default::default()
    }];

    let state = make_filter_state_with_three_color(&filters, &policers);
    let filter = state.filters.get("inet:policed").unwrap();
    let green = evaluate_filter_ref_tx_selection_runtime_counted(
        filter,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_UDP,
        12345,
        5000,
        0,
        TermMatchExtra::default(),
        100,
        0,
    );
    assert!(!green.policer_drop);

    let refreshed = parse_filter_state_with_three_color_preserving(
        &filters,
        &[],
        &policers,
        &[],
        "",
        "",
        Some(&state),
    )
    .expect("filter state compiles");
    assert!(
        std::sync::Arc::ptr_eq(
            &state.three_color_policers[0],
            &refreshed.three_color_policers[0]
        ),
        "compatible refresh must reuse the live runtime, not clone state"
    );
    let refreshed_filter = refreshed.filters.get("inet:policed").unwrap();
    let red = evaluate_filter_ref_tx_selection_runtime_counted(
        refreshed_filter,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_UDP,
        12345,
        5000,
        0,
        TermMatchExtra::default(),
        51,
        0,
    );

    assert!(
        red.policer_drop,
        "equivalent snapshot refresh must preserve consumed token state"
    );
    let status = refreshed.three_color_policer_statuses();
    assert_eq!(status[0].green_packets, 1);
    assert_eq!(status[0].green_bytes, 100);
    assert_eq!(status[0].red_packets, 1);
    assert_eq!(status[0].red_bytes, 51);
    assert_eq!(status[0].drop_packets, 1);
    assert_eq!(status[0].drop_bytes, 51);
}

#[test]
fn three_color_adding_lower_sorted_policer_does_not_reset_existing_runtime() {
    let filters = [FirewallFilterSnapshot {
        name: "policed".into(),
        family: "inet".into(),
        terms: vec![FirewallTermSnapshot {
            name: "meter".into(),
            action: "accept".into(),
            policer: "stable-pol".into(),
            ..Default::default()
        }],
        ..Default::default()
    }];
    let stable = ThreeColorPolicerSnapshot {
        name: "stable-pol".into(),
        mode: "single-rate".into(),
        color_blind: true,
        committed_rate_bytes_per_sec: 1,
        committed_burst_bytes: 100,
        peak_or_excess_burst_bytes: 50,
        then_action: "discard".into(),
        ..Default::default()
    };
    let inserted = ThreeColorPolicerSnapshot {
        name: "aaa-new-pol".into(),
        ..stable.clone()
    };

    let state = make_filter_state_with_three_color(&filters, &[stable.clone()]);
    let filter = state.filters.get("inet:policed").unwrap();
    let first = evaluate_filter_ref_tx_selection_runtime_counted(
        filter,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_UDP,
        12345,
        5000,
        0,
        TermMatchExtra::default(),
        100,
        0,
    );
    assert!(!first.policer_drop);

    let refreshed = parse_filter_state_with_three_color_preserving(
        &filters,
        &[],
        &[inserted, stable],
        &[],
        "",
        "",
        Some(&state),
    )
    .expect("filter state compiles");
    let scope = PolicerRuntimeScope::for_term("inet", "policed", "meter", "stable-pol");
    let previous_runtime = state
        .three_color_policer_by_scope
        .get(&scope)
        .expect("previous runtime");
    let refreshed_runtime = refreshed
        .three_color_policer_by_scope
        .get(&scope)
        .expect("refreshed runtime");
    assert!(
        std::sync::Arc::ptr_eq(previous_runtime, refreshed_runtime),
        "adding an alphabetically earlier policer must not reset stable-pol"
    );
    assert_eq!(refreshed_runtime.id, previous_runtime.id);

    let refreshed_filter = refreshed.filters.get("inet:policed").unwrap();
    let second = evaluate_filter_ref_tx_selection_runtime_counted(
        refreshed_filter,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_UDP,
        12345,
        5000,
        0,
        TermMatchExtra::default(),
        51,
        0,
    );
    assert!(
        second.policer_drop,
        "refreshed stable-pol must retain tokens consumed before insertion"
    );
}

#[test]
fn three_color_compatible_refresh_observes_old_runtime_mutations_after_rebuild() {
    let filters = [FirewallFilterSnapshot {
        name: "policed".into(),
        family: "inet".into(),
        terms: vec![FirewallTermSnapshot {
            name: "meter".into(),
            action: "accept".into(),
            policer: "stable-pol".into(),
            ..Default::default()
        }],
        ..Default::default()
    }];
    let policers = [ThreeColorPolicerSnapshot {
        name: "stable-pol".into(),
        mode: "single-rate".into(),
        color_blind: true,
        committed_rate_bytes_per_sec: 1,
        committed_burst_bytes: 100,
        peak_or_excess_burst_bytes: 50,
        then_action: "discard".into(),
        ..Default::default()
    }];

    let state = make_filter_state_with_three_color(&filters, &policers);
    let refreshed = parse_filter_state_with_three_color_preserving(
        &filters,
        &[],
        &policers,
        &[],
        "",
        "",
        Some(&state),
    )
    .expect("filter state compiles");
    assert!(std::sync::Arc::ptr_eq(
        &state.three_color_policers[0],
        &refreshed.three_color_policers[0]
    ));

    let old_filter = state.filters.get("inet:policed").unwrap();
    let old_green = evaluate_filter_ref_tx_selection_runtime_counted(
        old_filter,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_UDP,
        12345,
        5000,
        0,
        TermMatchExtra::default(),
        100,
        0,
    );
    assert!(!old_green.policer_drop);

    let refreshed_filter = refreshed.filters.get("inet:policed").unwrap();
    let refreshed_red = evaluate_filter_ref_tx_selection_runtime_counted(
        refreshed_filter,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_UDP,
        12345,
        5000,
        0,
        TermMatchExtra::default(),
        51,
        0,
    );

    assert!(
        refreshed_red.policer_drop,
        "post-rebuild mutations through the old handle must be visible"
    );
    let status = refreshed.three_color_policer_statuses();
    assert_eq!(status[0].green_packets, 1);
    assert_eq!(status[0].red_packets, 1);
    assert_eq!(status[0].drop_packets, 1);
}

#[test]
fn changed_snapshot_shape_resets_three_color_runtime_state() {
    let filters = [FirewallFilterSnapshot {
        name: "policed".into(),
        family: "inet".into(),
        terms: vec![FirewallTermSnapshot {
            name: "meter".into(),
            action: "accept".into(),
            policer: "stable-pol".into(),
            ..Default::default()
        }],
        ..Default::default()
    }];
    let original = [ThreeColorPolicerSnapshot {
        name: "stable-pol".into(),
        mode: "single-rate".into(),
        color_blind: true,
        committed_rate_bytes_per_sec: 1,
        committed_burst_bytes: 100,
        peak_or_excess_burst_bytes: 50,
        then_action: "discard".into(),
        ..Default::default()
    }];
    let changed = [ThreeColorPolicerSnapshot {
        committed_burst_bytes: 200,
        ..original[0].clone()
    }];

    let state = make_filter_state_with_three_color(&filters, &original);
    let filter = state.filters.get("inet:policed").unwrap();
    let first = evaluate_filter_ref_tx_selection_runtime_counted(
        filter,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_UDP,
        12345,
        5000,
        0,
        TermMatchExtra::default(),
        100,
        0,
    );
    assert!(!first.policer_drop);

    let refreshed = parse_filter_state_with_three_color_preserving(
        &filters,
        &[],
        &changed,
        &[],
        "",
        "",
        Some(&state),
    )
    .expect("filter state compiles");
    let refreshed_filter = refreshed.filters.get("inet:policed").unwrap();
    let second = evaluate_filter_ref_tx_selection_runtime_counted(
        refreshed_filter,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_UDP,
        12345,
        5000,
        0,
        TermMatchExtra::default(),
        200,
        0,
    );

    assert!(
        !second.policer_drop,
        "changed token shape should create a fresh runtime with new burst"
    );
    let status = refreshed.three_color_policer_statuses();
    assert_eq!(status[0].green_packets, 1);
    assert_eq!(status[0].green_bytes, 200);
}

// -- #15108: term hit counters survive an unchanged snapshot refresh -------
//
// `parse_term` used to mint a fresh `Arc<FilterTermCounter>` on every
// rebuild and `previous` was consulted only for three-color policer
// runtimes, so any committed config change or HA config-sync apply
// silently zeroed `show firewall` hit counts.

fn counted_filter_15108(count_name: &str, action: &str) -> Vec<FirewallFilterSnapshot> {
    vec![FirewallFilterSnapshot {
        name: "edge".into(),
        family: "inet".into(),
        terms: vec![FirewallTermSnapshot {
            name: "web".into(),
            action: action.into(),
            count: count_name.into(),
            destination_ports: vec!["80".into()],
            ..Default::default()
        }],
        ..Default::default()
    }]
}

fn hit_web_15108(state: &FilterState, hits: usize) {
    for _ in 0..hits {
        let _ = evaluate_filter_counted(
            state,
            "inet:edge",
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            PROTO_TCP,
            40000,
            80,
            0,
            TermMatchExtra::default(),
            100,
        );
    }
    flush_recorded_filter_counters();
}

fn web_counter_15108(state: &FilterState) -> (u64, u64) {
    let term = &state.filters["inet:edge"].terms[0];
    (
        term.counter.packets(),
        term.counter.bytes(),
    )
}

#[test]
fn unchanged_refresh_preserves_term_counter_15108() {
    let filters = counted_filter_15108("hits", "accept");
    let state = make_filter_state(&filters, &[]);
    hit_web_15108(&state, 7);
    assert_eq!(web_counter_15108(&state), (7, 700));

    let refreshed = parse_filter_state_with_three_color_preserving(
        &filters,
        &[],
        &[],
        &[],
        "",
        "",
        Some(&state),
    )
    .expect("filter state compiles");
    assert!(
        Arc::ptr_eq(
            &state.filters["inet:edge"].terms[0].counter,
            &refreshed.filters["inet:edge"].terms[0].counter,
        ),
        "unchanged term must carry its counter Arc across the refresh (#15108)"
    );
    assert_eq!(
        web_counter_15108(&refreshed),
        (7, 700),
        "the probe must still show 7 after the refresh (#15108)"
    );

    // Traffic recorded through the refreshed handle keeps accumulating on
    // the same counter (the old handle observes it too).
    hit_web_15108(&refreshed, 1);
    assert_eq!(web_counter_15108(&state), (8, 800));
}

#[test]
fn changed_term_gets_fresh_counter_15108() {
    // Counter-name change: same match/action, different `then count` name.
    let state = make_filter_state(&counted_filter_15108("hits", "accept"), &[]);
    hit_web_15108(&state, 7);
    assert_eq!(web_counter_15108(&state), (7, 700));
    let renamed = parse_filter_state_with_three_color_preserving(
        &counted_filter_15108("renamed", "accept"),
        &[],
        &[],
        &[],
        "",
        "",
        Some(&state),
    )
    .expect("filter state compiles");
    assert!(
        !Arc::ptr_eq(
            &state.filters["inet:edge"].terms[0].counter,
            &renamed.filters["inet:edge"].terms[0].counter,
        ),
        "a renamed counter must not inherit the old counter (#15108)"
    );
    assert_eq!(web_counter_15108(&renamed), (0, 0));

    // Match change: destination port 80 -> 443.
    let mut moved = counted_filter_15108("hits", "accept");
    moved[0].terms[0].destination_ports = vec!["443".into()];
    let moved = parse_filter_state_with_three_color_preserving(
        &moved,
        &[],
        &[],
        &[],
        "",
        "",
        Some(&state),
    )
    .expect("filter state compiles");
    assert_eq!(
        web_counter_15108(&moved),
        (0, 0),
        "a changed match must start from zero (#15108)"
    );

    // Action change: accept -> discard.
    let discarded = parse_filter_state_with_three_color_preserving(
        &counted_filter_15108("hits", "discard"),
        &[],
        &[],
        &[],
        "",
        "",
        Some(&state),
    )
    .expect("filter state compiles");
    assert_eq!(
        web_counter_15108(&discarded),
        (0, 0),
        "a changed action must start from zero (#15108)"
    );
}

#[test]
fn renamed_term_does_not_inherit_counter_15108() {
    // A different term name at the same position is a different identity:
    // (family, filter, term) lookup must not carry the old counter.
    let state = make_filter_state(&counted_filter_15108("hits", "accept"), &[]);
    hit_web_15108(&state, 7);
    let mut renamed_term = counted_filter_15108("hits", "accept");
    renamed_term[0].terms[0].name = "web2".into();
    let refreshed = parse_filter_state_with_three_color_preserving(
        &renamed_term,
        &[],
        &[],
        &[],
        "",
        "",
        Some(&state),
    )
    .expect("filter state compiles");
    assert_eq!(web_counter_15108(&refreshed), (0, 0));
}

// -- #16460: same-named term instances carry their OWN counter ------------
//
// A lenient load may keep two `term t` instances (different actions).
// Matching the previous term by name alone found instance 1 for both:
// instance 2 compared against the wrong shape and minted a fresh zero
// counter on every refresh — and in the same-shape case it would have
// aliased instance 1's Arc. Matching by (name, ordinal) keeps each
// instance's own counter.
//
// FAIL-ON-REVERT: reverting parse_term to a name-only find makes
// instance 2 compare against instance 1 (discard vs accept) and read
// (0, 0) after the unchanged refresh.
fn dup_name_filter_16460() -> Vec<FirewallFilterSnapshot> {
    vec![FirewallFilterSnapshot {
        name: "edge".into(),
        family: "inet".into(),
        terms: vec![
            FirewallTermSnapshot {
                name: "t".into(),
                action: "discard".into(),
                count: "hits".into(),
                destination_ports: vec!["80".into()],
                ..Default::default()
            },
            FirewallTermSnapshot {
                name: "t".into(),
                action: "accept".into(),
                count: "hits".into(),
                destination_ports: vec!["443".into()],
                ..Default::default()
            },
        ],
        ..Default::default()
    }]
}

#[test]
fn dup_name_terms_carry_own_counter_unchanged_refresh_16460() {
    let filters = dup_name_filter_16460();
    let state = make_filter_state(&filters, &[]);
    // Seed both instances' counters directly: the terms match disjoint
    // ports, so evaluating packets would need two flows; the invariant
    // under test is Arc identity across the refresh, not matching.
    state.filters["inet:edge"].terms[0]
        .counter
        .add_batch(3, 300);
    state.filters["inet:edge"].terms[1]
        .counter
        .add_batch(5, 500);

    let refreshed = parse_filter_state_with_three_color_preserving(
        &filters,
        &[],
        &[],
        &[],
        "",
        "",
        Some(&state),
    )
    .expect("filter state compiles");
    let before = &state.filters["inet:edge"].terms;
    let after = &refreshed.filters["inet:edge"].terms;
    assert!(
        Arc::ptr_eq(&before[0].counter, &after[0].counter),
        "instance 1 must carry its own counter Arc (#16460)"
    );
    assert!(
        Arc::ptr_eq(&before[1].counter, &after[1].counter),
        "instance 2 must carry its OWN counter Arc, not instance 1's or a fresh one (#16460)"
    );
    assert!(
        !Arc::ptr_eq(&after[0].counter, &after[1].counter),
        "same-named instances must not alias one counter (#16460)"
    );
    assert_eq!(
        (
            after[1].counter.packets(),
            after[1].counter.bytes()
        ),
        (5, 500),
        "instance 2 keeps 5 after an unchanged refresh (#16460)"
    );
    assert_eq!(
        (
            after[0].counter.packets(),
            after[0].counter.bytes()
        ),
        (3, 300),
        "instance 1 keeps 3 after an unchanged refresh (#16460)"
    );
}

#[test]
fn dup_name_same_shape_terms_do_not_alias_counter_16460() {
    // Same name AND same shape: name-only matching would clone
    // instance 1's Arc into instance 2, so both would report the same
    // hits. Ordinal matching keeps them distinct.
    let mut filters = dup_name_filter_16460();
    filters[0].terms[1].action = "discard".into();
    filters[0].terms[1].destination_ports = vec!["80".into()];
    let state = make_filter_state(&filters, &[]);
    state.filters["inet:edge"].terms[1]
        .counter
        .add_batch(5, 0);
    let refreshed = parse_filter_state_with_three_color_preserving(
        &filters,
        &[],
        &[],
        &[],
        "",
        "",
        Some(&state),
    )
    .expect("filter state compiles");
    let after = &refreshed.filters["inet:edge"].terms;
    assert!(
        !Arc::ptr_eq(&after[0].counter, &after[1].counter),
        "identical same-named instances must keep distinct counters (#16460)"
    );
    assert_eq!(
        after[1].counter.packets(),
        5,
        "instance 2 keeps its own 5 (#16460)"
    );
    assert_eq!(
        after[0].counter.packets(),
        0,
        "instance 1 must not absorb instance 2's hits (#16460)"
    );
}

#[test]
fn unsupported_three_color_snapshots_fail_closed_in_rust_compiler() {
    let cases = vec![
        (
            "color-aware",
            ThreeColorPolicerSnapshot {
                name: "bad-pol".into(),
                mode: "single-rate".into(),
                color_blind: false,
                committed_rate_bytes_per_sec: 1_000,
                committed_burst_bytes: 100,
                peak_or_excess_burst_bytes: 50,
                then_action: "discard".into(),
                ..Default::default()
            },
        ),
        (
            // #9503: `loss-priority <level>` is now meter-only (see
            // three_color_loss_priority_meters_without_dropping_9503). An
            // action the helper does not know still fails closed.
            "unknown-action",
            ThreeColorPolicerSnapshot {
                name: "bad-pol".into(),
                mode: "single-rate".into(),
                color_blind: true,
                committed_rate_bytes_per_sec: 1_000,
                committed_burst_bytes: 100,
                peak_or_excess_burst_bytes: 50,
                then_action: "frobnicate".into(),
                ..Default::default()
            },
        ),
        (
            "invalid-token-shape",
            ThreeColorPolicerSnapshot {
                name: "bad-pol".into(),
                mode: "single-rate".into(),
                color_blind: true,
                committed_rate_bytes_per_sec: 0,
                committed_burst_bytes: 100,
                peak_or_excess_burst_bytes: 50,
                then_action: "discard".into(),
                ..Default::default()
            },
        ),
        (
            "mode-drift",
            ThreeColorPolicerSnapshot {
                name: "bad-pol".into(),
                mode: "single_rate".into(),
                color_blind: true,
                committed_rate_bytes_per_sec: 1_000,
                committed_burst_bytes: 100,
                peak_or_excess_burst_bytes: 50,
                then_action: "discard".into(),
                ..Default::default()
            },
        ),
        (
            "pir-below-cir",
            ThreeColorPolicerSnapshot {
                name: "bad-pol".into(),
                mode: "two-rate".into(),
                color_blind: true,
                committed_rate_bytes_per_sec: 1_000,
                committed_burst_bytes: 100,
                peak_or_excess_rate_bytes_per_sec: 999,
                peak_or_excess_burst_bytes: 100,
                then_action: "discard".into(),
                ..Default::default()
            },
        ),
        (
            "zero-pir-two-rate",
            ThreeColorPolicerSnapshot {
                name: "bad-pol".into(),
                mode: "two-rate".into(),
                color_blind: true,
                committed_rate_bytes_per_sec: 1_000,
                committed_burst_bytes: 100,
                peak_or_excess_rate_bytes_per_sec: 0,
                peak_or_excess_burst_bytes: 100,
                then_action: "discard".into(),
                ..Default::default()
            },
        ),
        (
            "zero-committed-burst-two-rate",
            ThreeColorPolicerSnapshot {
                name: "bad-pol".into(),
                mode: "two-rate".into(),
                color_blind: true,
                committed_rate_bytes_per_sec: 1_000,
                committed_burst_bytes: 0,
                peak_or_excess_rate_bytes_per_sec: 2_000,
                peak_or_excess_burst_bytes: 100,
                then_action: "discard".into(),
                ..Default::default()
            },
        ),
        (
            "peak-burst-below-committed-burst",
            ThreeColorPolicerSnapshot {
                name: "bad-pol".into(),
                mode: "two-rate".into(),
                color_blind: true,
                committed_rate_bytes_per_sec: 1_000,
                committed_burst_bytes: 100,
                peak_or_excess_rate_bytes_per_sec: 2_000,
                peak_or_excess_burst_bytes: 99,
                then_action: "discard".into(),
                ..Default::default()
            },
        ),
        (
            "zero-peak-burst-two-rate",
            ThreeColorPolicerSnapshot {
                name: "bad-pol".into(),
                mode: "two-rate".into(),
                color_blind: true,
                committed_rate_bytes_per_sec: 1_000,
                committed_burst_bytes: 100,
                peak_or_excess_rate_bytes_per_sec: 2_000,
                peak_or_excess_burst_bytes: 0,
                then_action: "discard".into(),
                ..Default::default()
            },
        ),
        (
            "zero-excess-burst",
            ThreeColorPolicerSnapshot {
                name: "bad-pol".into(),
                mode: "single-rate".into(),
                color_blind: true,
                committed_rate_bytes_per_sec: 1_000,
                committed_burst_bytes: 100,
                peak_or_excess_burst_bytes: 0,
                then_action: "discard".into(),
                ..Default::default()
            },
        ),
        (
            "serde-defaulted-malformed",
            serde_json::from_value(serde_json::json!({
                "name": "bad-pol",
                "color_blind": true,
                "then_action": "discard"
            }))
            .expect("defaulted malformed snapshot decodes"),
        ),
    ];

    for (name, snapshot) in cases {
        let state = make_filter_state_with_three_color(
            &[FirewallFilterSnapshot {
                name: format!("policed-{name}"),
                family: "inet".into(),
                terms: vec![FirewallTermSnapshot {
                    name: "meter".into(),
                    action: "accept".into(),
                    policer: "bad-pol".into(),
                    ..Default::default()
                }],
                ..Default::default()
            }],
            &[snapshot],
        );

        let filter = state
            .filters
            .get(&format!("inet:policed-{name}"))
            .expect("compiled filter");
        assert!(
            filter.has_three_color_policer_terms,
            "{name}: unsupported snapshot must still link a fail-closed runtime"
        );

        let result = evaluate_filter_ref_tx_selection_runtime_counted(
            filter,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            PROTO_UDP,
            12345,
            5000,
            0,
            TermMatchExtra::default(),
            1,
            0,
        );

        assert!(
            result.policer_drop,
            "{name}: unsupported snapshot must drop matching traffic"
        );
        let status = state.three_color_policer_statuses();
        assert_eq!(status.len(), 1, "{name}: status should expose runtime");
        assert_eq!(status[0].mode, "unsupported", "{name}: mode");
        assert_eq!(status[0].red_packets, 1, "{name}: red packets");
        assert_eq!(status[0].drop_packets, 1, "{name}: drop packets");
    }
}

#[test]
fn three_color_empty_then_action_uses_default_discard() {
    let state = make_filter_state_with_three_color(
        &[FirewallFilterSnapshot {
            name: "policed".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "meter".into(),
                action: "accept".into(),
                policer: "default-action-pol".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[ThreeColorPolicerSnapshot {
            name: "default-action-pol".into(),
            mode: "single-rate".into(),
            color_blind: true,
            committed_rate_bytes_per_sec: 1,
            committed_burst_bytes: 100,
            peak_or_excess_burst_bytes: 50,
            then_action: String::new(),
            ..Default::default()
        }],
    );

    let filter = state.filters.get("inet:policed").unwrap();
    let green = evaluate_filter_ref_tx_selection_runtime_counted(
        filter,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_UDP,
        12345,
        5000,
        0,
        TermMatchExtra::default(),
        100,
        0,
    );
    let red = evaluate_filter_ref_tx_selection_runtime_counted(
        filter,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_UDP,
        12345,
        5000,
        0,
        TermMatchExtra::default(),
        51,
        0,
    );

    assert!(!green.policer_drop);
    assert!(red.policer_drop);
    let status = state.three_color_policer_statuses();
    assert_eq!(status[0].mode, "single-rate");
    assert_eq!(status[0].green_packets, 1);
    assert_eq!(status[0].red_packets, 1);
    assert_eq!(status[0].drop_packets, 1);
}

#[test]
fn cached_three_color_policer_instances_are_term_scoped_11333() {
    let state = make_filter_state_with_three_color(
        &[
            FirewallFilterSnapshot {
                name: "in".into(),
                family: "inet".into(),
                terms: vec![
                    FirewallTermSnapshot {
                        name: "meter-in-a".into(),
                        policer: "same-pol".into(),
                        next_term: true,
                        ..Default::default()
                    },
                    FirewallTermSnapshot {
                        name: "meter-in-b".into(),
                        action: "accept".into(),
                        policer: "same-pol".into(),
                        ..Default::default()
                    },
                ],
                ..Default::default()
            },
            FirewallFilterSnapshot {
                name: "out".into(),
                family: "inet".into(),
                terms: vec![FirewallTermSnapshot {
                    name: "meter-out".into(),
                    action: "accept".into(),
                    policer: "same-pol".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        &[ThreeColorPolicerSnapshot {
            name: "same-pol".into(),
            mode: "single-rate".into(),
            color_blind: true,
            committed_rate_bytes_per_sec: 1_000,
            committed_burst_bytes: 1_000,
            peak_or_excess_burst_bytes: 1,
            then_action: "discard".into(),
            ..Default::default()
        }],
    );
    let input = state.filters.get("inet:in").unwrap();
    let output = state.filters.get("inet:out").unwrap();
    let meter_drops = |filter: &Filter, now_ns| {
        evaluate_filter_ref_tx_selection_runtime_counted(
            filter,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            PROTO_UDP,
            12345,
            5000,
            0,
            TermMatchExtra::default(),
            1_000,
            now_ns,
        )
        .policer_drop
    };

    assert!(!meter_drops(input, 0));
    assert!(!meter_drops(output, 0));
    // Each term independently refills at the configured 1,000 bytes/sec.
    assert!(!meter_drops(input, 1_000_000_000));
    assert!(!meter_drops(output, 1_000_000_000));

    let cached_input = evaluate_filter_ref_tx_selection_cached(
        input,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_UDP,
        12345,
        5000,
        0,
    )
    .three_color_policers;
    let cached_output = evaluate_filter_ref_tx_selection_cached(
        output,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_UDP,
        12345,
        5000,
        0,
    )
    .three_color_policers;
    let mut combined = cached_input.clone();
    combined.extend(cached_input.clone());
    combined.extend(cached_output);
    assert!(
        !apply_cached_three_color_policers(&combined, 2_000_000_000, 1_000).drop,
        "cached replay meters each distinct term once, despite repeated references"
    );
    // #15680: one scoped row per (family, filter, term) instance. The
    // charges split across the two fall-through input terms and the
    // output term; only the 9-packet total is order-independent, so
    // assert the term set and the sum rather than a split.
    let status = state.three_color_policer_statuses();
    assert_eq!(status.len(), 3, "status is per-term, not grouped by name");
    assert!(status.iter().all(|row| row.name == "same-pol"));
    let terms: Vec<&str> = status.iter().map(|row| row.term_name.as_str()).collect();
    for term in ["meter-in-a", "meter-in-b", "meter-out"] {
        assert!(terms.contains(&term), "status rows: {status:?}");
    }
    assert_eq!(status.iter().map(|row| row.green_packets).sum::<u64>(), 9);
    assert_eq!(status.iter().map(|row| row.green_bytes).sum::<u64>(), 9_000);
    assert!(status.iter().all(|row| row.red_packets == 0 && row.drop_packets == 0));
}

#[test]
fn multiple_terms_first_match_wins() {
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "multi".into(),
            family: "inet".into(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "allow-dns".into(),
                    source_except: false,
                    destination_except: false,
                    source_constrained: false,
                    destination_constrained: false,
                    destination_addresses: vec![],
                    source_addresses: vec![],
                    protocols: vec!["udp".into()],
                    source_ports: vec![],
                    destination_ports: vec!["53".into()],
                    dscp_values: vec![],
                    action: "accept".into(),
                    next_term: false,
                    count: String::new(),
                    log: false,
                    syslog: false,
                    reject_message_type: String::new(),
                    policer: String::new(),
                    routing_instance: String::new(),
                    forwarding_class: String::new(),
                    dscp_rewrite: None,
                    tcp_flags: None,
                    tcp_flags_forbidden: None,
                    tcp_flags_unparseable: false,
                icmp_type_unrepresentable: false,
                icmp_code_unrepresentable: false,
                dscp_match_unrepresentable: false,
                ports_unrepresentable: false,
                address_unrepresentable: false,
                from_unrepresentable: false,
                    is_fragment: false,
                    icmp_types: vec![],
                    icmp_codes: vec![],
                    flex_match: None,
                    dynamic_applications: vec![],
                    application_categories: vec![],
                    source_ports_except: vec![],
                    destination_ports_except: vec![],
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "deny-all-udp".into(),
                    source_except: false,
                    destination_except: false,
                    source_constrained: false,
                    destination_constrained: false,
                    destination_addresses: vec![],
                    source_addresses: vec![],
                    protocols: vec!["udp".into()],
                    source_ports: vec![],
                    destination_ports: vec![],
                    dscp_values: vec![],
                    action: "discard".into(),
                    next_term: false,
                    count: String::new(),
                    log: false,
                    syslog: false,
                    reject_message_type: String::new(),
                    policer: String::new(),
                    routing_instance: String::new(),
                    forwarding_class: String::new(),
                    dscp_rewrite: None,
                    tcp_flags: None,
                    tcp_flags_forbidden: None,
                    tcp_flags_unparseable: false,
                icmp_type_unrepresentable: false,
                icmp_code_unrepresentable: false,
                dscp_match_unrepresentable: false,
                ports_unrepresentable: false,
                address_unrepresentable: false,
                from_unrepresentable: false,
                    is_fragment: false,
                    icmp_types: vec![],
                    icmp_codes: vec![],
                    flex_match: None,
                    dynamic_applications: vec![],
                    application_categories: vec![],
                    source_ports_except: vec![],
                    destination_ports_except: vec![],
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
        &[],
    );
    // DNS should be accepted (first term wins)
    let result = evaluate_filter(
        &state,
        "inet:multi",
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_UDP,
        12345,
        53,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(result.action, FilterAction::Accept);

    // Other UDP should be discarded (second term)
    let result = evaluate_filter(
        &state,
        "inet:multi",
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_UDP,
        12345,
        1234,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(result.action, FilterAction::Discard);
}

#[test]
fn source_dest_address_matching() {
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "addr-filter".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "deny-from-subnet".into(),
                source_except: false,
                destination_except: false,
                source_constrained: false,
                destination_constrained: false,
                source_addresses: vec!["192.168.1.0/24".into()],
                destination_addresses: vec!["10.0.0.0/8".into()],
                protocols: vec![],
                source_ports: vec![],
                destination_ports: vec![],
                dscp_values: vec![],
                action: "discard".into(),
                next_term: false,
                count: String::new(),
                log: false,
                syslog: false,
                reject_message_type: String::new(),
                policer: String::new(),
                routing_instance: String::new(),
                forwarding_class: String::new(),
                dscp_rewrite: None,
                tcp_flags: None,
                tcp_flags_forbidden: None,
                tcp_flags_unparseable: false,
                icmp_type_unrepresentable: false,
                icmp_code_unrepresentable: false,
                dscp_match_unrepresentable: false,
                ports_unrepresentable: false,
                address_unrepresentable: false,
                from_unrepresentable: false,
                is_fragment: false,
                icmp_types: vec![],
                icmp_codes: vec![],
                flex_match: None,
                dynamic_applications: vec![],
                application_categories: vec![],
                source_ports_except: vec![],
                destination_ports_except: vec![],
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
    );
    // Matching src+dst
    let result = evaluate_filter(
        &state,
        "inet:addr-filter",
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        PROTO_TCP,
        1234,
        80,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(result.action, FilterAction::Discard);

    // Non-matching source
    let result = evaluate_filter(
        &state,
        "inet:addr-filter",
        IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        PROTO_TCP,
        1234,
        80,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(result.action, FilterAction::Accept);
}

#[test]
fn interface_filter_assignment() {
    let ifaces = vec![crate::InterfaceSnapshot {
        name: "ge-0/0/0.0".into(),
        ifindex: 5,
        filter_input_v4: "protect-RE".into(),
        filter_input_v6: "protect-RE-v6".into(),
        filter_output_v4: "egress-v4".into(),
        filter_output_v6: "egress-v6".into(),
        ..Default::default()
    }];
    let state = parse_filter_state(
        &[
            FirewallFilterSnapshot {
                name: "protect-RE".into(),
                family: "inet".into(),
                terms: vec![FirewallTermSnapshot {
                    name: "deny-all".into(),
                    action: "discard".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            FirewallFilterSnapshot {
                name: "protect-RE-v6".into(),
                family: "inet6".into(),
                terms: vec![FirewallTermSnapshot {
                    name: "deny-all".into(),
                    action: "discard".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            FirewallFilterSnapshot {
                name: "egress-v4".into(),
                family: "inet".into(),
                terms: vec![FirewallTermSnapshot {
                    name: "classify".into(),
                    action: "accept".into(),
                    forwarding_class: "bandwidth-10mb".into(),
                    protocols: vec!["tcp".into()],
                    destination_ports: vec!["5201".into()],
                    ..Default::default()
                }],
                ..Default::default()
            },
            FirewallFilterSnapshot {
                name: "egress-v6".into(),
                family: "inet6".into(),
                terms: vec![FirewallTermSnapshot {
                    name: "classify".into(),
                    action: "accept".into(),
                    forwarding_class: "bandwidth-10mb".into(),
                    protocols: vec!["tcp".into()],
                    destination_ports: vec!["5201".into()],
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        &[],
        &ifaces,
        "",
        "",
    )
    .expect("filter state compiles");
    // v4 filter on ifindex 5
    let result = evaluate_interface_filter(
        &state,
        5,
        false,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_TCP,
        1234,
        80,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(result.action, FilterAction::Discard);

    // No filter on ifindex 6
    let result = evaluate_interface_filter(
        &state,
        6,
        false,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_TCP,
        1234,
        80,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(result.action, FilterAction::Accept);

    let result = evaluate_interface_output_filter(
        &state,
        5,
        false,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_TCP,
        1234,
        5201,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(result.forwarding_class.as_deref(), Some("bandwidth-10mb"));
}

/// #5151: FilterResult's forwarding-class accumulator is zero-allocation on the
/// warmed packet path. The default (accumulator init for every full v4/v6/lo0
/// eval) must be `None` — NOT an allocated empty `Arc::<str>::from("")`. A
/// filter eval that matches NO `then forwarding-class` term must yield `None`
/// (zero-alloc, semantically identical to the historical empty `""`), and a
/// term that DOES set a forwarding-class must yield `Some("class")`.
///
/// Fail-on-revert: reverting the default to `Arc::<str>::from("")` makes the
/// `None` assertions RED (the default becomes `Some("")`), and reverting the
/// `merge_matched_modifiers` write to a bare `Arc` clone fails to compile.
#[test]
fn filter_result_forwarding_class_defaults_none_zero_alloc() {
    // The accumulator init is `None` — no empty Arc header/data block allocated.
    assert_eq!(FilterResult::default().forwarding_class, None);

    let ifaces = vec![crate::InterfaceSnapshot {
        name: "ge-0/0/0.0".into(),
        ifindex: 5,
        filter_output_v4: "fc-egress".into(),
        filter_output_v6: "plain-egress".into(),
        ..Default::default()
    }];
    let state = parse_filter_state(
        &[
            // Output filter WITH a `then forwarding-class` term.
            FirewallFilterSnapshot {
                name: "fc-egress".into(),
                family: "inet".into(),
                terms: vec![FirewallTermSnapshot {
                    name: "classify".into(),
                    action: "accept".into(),
                    forwarding_class: "iperf-a".into(),
                    protocols: vec!["tcp".into()],
                    destination_ports: vec!["5201".into()],
                    ..Default::default()
                }],
                ..Default::default()
            },
            // Output filter with NO forwarding-class term at all.
            FirewallFilterSnapshot {
                name: "plain-egress".into(),
                family: "inet6".into(),
                terms: vec![FirewallTermSnapshot {
                    name: "accept-all".into(),
                    action: "accept".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        &[],
        &ifaces,
        "",
        "",
    )
    .expect("filter state compiles");

    // A matching `then forwarding-class` term → Some("iperf-a").
    let matched = evaluate_interface_output_filter(
        &state,
        5,
        false,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_TCP,
        1234,
        5201,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(matched.forwarding_class.as_deref(), Some("iperf-a"));

    // No forwarding-class term matched → None (zero-alloc, == old empty "").
    let no_fc = evaluate_interface_output_filter(
        &state,
        5,
        true,
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2)),
        PROTO_TCP,
        1234,
        5201,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(no_fc.forwarding_class, None);
}

/// #5444: a matched term's `policer`, `routing-instance`, and
/// `forwarding-class` modifiers round-trip into the FilterResult accumulator.
///
/// This is a PERF change with a CORRECTNESS guard — NOT a RED-on-revert. The
/// fix converts the two owned `String` modifier slots
/// (`FilterTerm`/`FilterResult` `policer_name` and `routing_instance`) to
/// reference-counted `Arc<str>` so `merge_matched_modifiers` propagates them
/// with a refcount bump instead of a per-packet String heap allocation+copy on
/// the filter fast path. The VALUES carried are byte-identical either way, so a
/// revert to `String` would still pass this test. It exists so a future
/// refactor of the modifier merge cannot silently drop or mis-propagate a
/// modifier, and to pin the zero-alloc `None` default on the no-match path.
#[test]
fn filter_result_modifiers_roundtrip_5444() {
    let ifaces = vec![crate::InterfaceSnapshot {
        name: "ge-0/0/0.0".into(),
        ifindex: 9,
        filter_input_v4: "steer".into(),
        ..Default::default()
    }];
    let state = parse_filter_state(
        &[FirewallFilterSnapshot {
            name: "steer".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "mark".into(),
                action: "accept".into(),
                protocols: vec!["tcp".into()],
                destination_ports: vec!["5201".into()],
                policer: "p-lo".into(),
                routing_instance: "blue".into(),
                forwarding_class: "assured".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        // #6540: `p-lo` must be DEFINED. Before #6540 this fixture named a
        // policer that existed nowhere, the compiler resolved it to `None`,
        // and the meter silently no-opped — so this test asserted the policer
        // NAME propagates into the accumulator while the rate limit it names
        // was not being enforced at all. It was an unwitting demonstration of
        // the bug. Meter-only (`discard_excess: false`) so the policer cannot
        // drop the probe packet and change the assertions below; this fixture
        // is about modifier propagation, not about metering.
        &[PolicerSnapshot {
            name: "p-lo".into(),
            bandwidth_bps: 1_000_000,
            burst_bytes: 125_000,
            discard_excess: false,
            ..Default::default()
        }],
        &ifaces,
        "",
        "",
    )
    .expect("filter state compiles");

    // A matching flow carries all three modifiers into the FilterResult.
    let matched = evaluate_interface_filter(
        &state,
        9,
        false,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_TCP,
        40000,
        5201,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(matched.action, FilterAction::Accept);
    assert_eq!(matched.policer_name.as_deref(), Some("p-lo"));
    assert_eq!(matched.routing_instance.as_deref(), Some("blue"));
    assert_eq!(matched.forwarding_class.as_deref(), Some("assured"));

    // A non-matching flow leaves every modifier at the zero-alloc default None.
    let unmatched = evaluate_interface_filter(
        &state,
        9,
        false,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_TCP,
        40000,
        22,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(unmatched.policer_name, None);
    assert_eq!(unmatched.routing_instance, None);
    assert_eq!(unmatched.forwarding_class, None);
}

#[test]
fn filter_state_struct_size_is_reported() {
    // #6236 PR-1 evidence + #6350 revert guard: print the compiled size of
    // FilterState so the dead-field deletion (31 -> 23 fields) is measurable
    // rather than back-solved. Run with `-- --nocapture` to see the value.
    // The exact byte count is toolchain-dependent (hashbrown inline size,
    // niche packing), so the ceiling is `<=` the measured post-deletion size
    // rather than an exact `==` — a benign alignment shift will not false-RED,
    // but re-adding ANY deleted field (each was >= 24 bytes: HashSet<u32> is
    // 48, Option<u8> plus padding is 24, so the struct jumps to >= 520) breaks
    // the ceiling. The old `<= 736` ceiling was the PRE-deletion footprint and
    // passed even after a full revert; this tightens it to guard the deletion.
    let bytes = std::mem::size_of::<FilterState>();
    println!("FilterState size_of = {bytes} bytes");
    assert!(
        bytes <= 496,
        "FilterState grew past the post-#6236 footprint ({bytes} bytes) — a \
         deleted dead field was likely re-added"
    );
}

#[test]
fn parse_filter_state_prequalifies_interface_and_lo0_filter_keys() {
    let ifaces = vec![crate::InterfaceSnapshot {
        name: "reth0.80".into(),
        ifindex: 7,
        filter_input_v4: "ingress-v4".into(),
        filter_output_v6: "egress-v6".into(),
        ..Default::default()
    }];
    let state = parse_filter_state(
        &[
            FirewallFilterSnapshot {
                name: "ingress-v4".into(),
                family: "inet".into(),
                terms: vec![FirewallTermSnapshot {
                    name: "tx-select".into(),
                    forwarding_class: "best-effort".into(),
                    routing_instance: "sfmix".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            FirewallFilterSnapshot {
                name: "egress-v6".into(),
                family: "inet6".into(),
                terms: vec![],
                ..Default::default()
            },
            FirewallFilterSnapshot {
                name: "protect-re".into(),
                family: "inet".into(),
                terms: vec![],
                ..Default::default()
            },
            FirewallFilterSnapshot {
                name: "protect-re-v6".into(),
                family: "inet6".into(),
                terms: vec![],
                ..Default::default()
            },
        ],
        &[],
        &ifaces,
        "protect-re",
        "protect-re-v6",
    )
    .expect("filter state compiles");
    // #6236 PR-1: the dead per-interface/lo0 name maps and the dead input
    // `iface_filter_v4_affects_tx_selection` set are removed. The retained fast
    // maps carry the resolved `Arc<Filter>` (name is the unqualified filter
    // name), and the aggregate boolean carries the family-wide tx-selection
    // fact. #6236 PR-2B: the route-lookup and output needs_tx_eval property sets
    // are deleted — the capability facts are now read through the migrated
    // accessors (which read the flag off the fast map) and the retained
    // `has_output_needs_tx_eval_*` aggregate.
    assert_eq!(
        state.iface_filter_v4_fast.get(&7).map(|f| f.name.as_str()),
        Some("ingress-v4")
    );
    assert!(state.has_input_tx_selection_v4);
    assert!(interface_filter_affects_route_lookup(&state, 7, false));
    assert!(!interface_output_filter_needs_tx_eval(&state, 7, false));
    assert!(!interface_output_filter_needs_tx_eval(&state, 7, true));
    assert!(!state.has_output_needs_tx_eval_v4);
    assert!(!state.has_output_needs_tx_eval_v6);
    assert_eq!(
        state
            .iface_filter_out_v6_fast
            .get(&7)
            .map(|f| f.name.as_str()),
        Some("egress-v6")
    );
    assert_eq!(
        state.lo0_filter_v4_fast.as_ref().map(|f| f.name.as_str()),
        Some("protect-re")
    );
    assert_eq!(
        state.lo0_filter_v6_fast.as_ref().map(|f| f.name.as_str()),
        Some("protect-re-v6")
    );
}

#[test]
fn accept_only_output_filter_does_not_need_tx_eval() {
    let ifaces = vec![crate::InterfaceSnapshot {
        name: "reth0.80".into(),
        ifindex: 7,
        filter_output_v4: "wan-allow".into(),
        ..Default::default()
    }];
    let state = parse_filter_state(
        &[FirewallFilterSnapshot {
            name: "wan-allow".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "allow".into(),
                action: "accept".into(),
                protocols: vec!["tcp".into()],
                destination_ports: vec!["5201".into()],
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
        &ifaces,
        "",
        "",
    )
    .expect("filter state compiles");

    assert!(!interface_output_filter_needs_tx_eval(&state, 7, false));
    // #6236 PR-2B: `filter_state_has_output_tx_selection` is deleted; an
    // accept-only output filter leaves the retained needs-tx-eval aggregate false.
    assert!(!state.has_output_needs_tx_eval_v4);
}

/// #6236 PR-2A parent-RED anchor: a `then count`-only OUTPUT filter (no
/// forwarding-class / dscp-rewrite, no terminal action, no log, no policer)
/// still needs a TX-path walk. This binds `Filter::needs_tx_eval()` — the SOLE
/// five-flag predicate — to (a) the compiler set-insert (via the
/// `interface_output_filter_needs_tx_eval` accessor), and (b) the
/// `has_output_needs_tx_eval_v4` aggregate recomputed from the final fast map.
/// Dropping `has_counter_terms` from `Filter::needs_tx_eval()` fails all of them
/// RED. It also pins `needs_tx_eval ⊋ affects_tx_selection` (the old
/// `has_output_tx_selection` clause stays false).
#[test]
fn counter_only_output_filter_needs_tx_eval_and_sets_aggregate() {
    let ifaces = vec![crate::InterfaceSnapshot {
        name: "reth0.80".into(),
        ifindex: 7,
        filter_output_v4: "wan-count".into(),
        ..Default::default()
    }];
    let state = parse_filter_state(
        &[FirewallFilterSnapshot {
            name: "wan-count".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "tally".into(),
                action: "accept".into(),
                count: "wan-bytes".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
        &ifaces,
        "",
        "",
    )
    .expect("filter state compiles");

    let filter = state
        .iface_filter_out_v4_fast
        .get(&7)
        .expect("output filter present in fast map");
    assert!(filter.needs_tx_eval(), "counter-only filter needs a TX walk");
    assert!(
        !filter.affects_tx_selection,
        "counter is not a tx-selection action"
    );
    // #6236 PR-2B: the accessor now reads `Filter::needs_tx_eval()` off the
    // output fast-map entry (the set is deleted).
    assert!(interface_output_filter_needs_tx_eval(&state, 7, false));
    // Aggregate recomputed from the FINAL output fast map.
    assert!(state.has_output_needs_tx_eval_v4);
    // needs_tx_eval strictly supersets affects_tx_selection — read the flag off
    // the fast-map filter now that `has_output_tx_selection_v4` is deleted.
    assert!(!filter.affects_tx_selection);
}

/// #6236 PR-2A blocker-#1 pin (updated for PR-2B), as narrowed by #16059:
/// differing per-unit filters on a shared ifindex now REJECT (#16059, see
/// `shared_ifindex_wg_filters_conflict_rejects_16059`), so this pin uses
/// KNOWN BASE rows (`is_unit: Some(false)`) — base rows carry no Go
/// filters, but a hand-built snapshot can set them; the #16059 gate
/// deliberately excludes known bases, so the fast-map last-wins +
/// final-map aggregate semantics the #6236 fold pins are still exercised
/// here. The fast map holds the SECOND (plain) filter; the
/// `has_output_needs_tx_eval_v4` aggregate — recomputed from the FINAL
/// map, NOT accumulated in-loop — therefore reads FALSE, agreeing with
/// the filter the hot path actually evaluates.
#[test]
fn duplicate_ifindex_output_filter_aggregate_is_last_wins() {
    let ifaces = vec![
        crate::InterfaceSnapshot {
            name: "reth0.80".into(),
            ifindex: 7,
            is_unit: Some(false),
            filter_output_v4: "wan-count".into(),
            ..Default::default()
        },
        crate::InterfaceSnapshot {
            name: "reth0.80-dup".into(),
            ifindex: 7,
            is_unit: Some(false),
            filter_output_v4: "plain".into(),
            ..Default::default()
        },
    ];
    let state = parse_filter_state(
        &[
            FirewallFilterSnapshot {
                name: "wan-count".into(),
                family: "inet".into(),
                terms: vec![FirewallTermSnapshot {
                    name: "tally".into(),
                    action: "accept".into(),
                    count: "wan-bytes".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            FirewallFilterSnapshot {
                name: "plain".into(),
                family: "inet".into(),
                terms: vec![FirewallTermSnapshot {
                    name: "ok".into(),
                    action: "accept".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        &[],
        &ifaces,
        "",
        "",
    )
    .expect("known-base duplicate ifindex is accepted (last-wins canonical)");

    // (a) last-wins: the fast map holds the SECOND (plain) filter.
    assert_eq!(
        state
            .iface_filter_out_v4_fast
            .get(&7)
            .map(|f| f.name.as_str()),
        Some("plain")
    );
    // (b) the recomputed aggregate follows the final map (plain → false).
    assert!(
        !state.has_output_needs_tx_eval_v4,
        "aggregate must derive from the final last-wins filter"
    );
    // (c) the accessor reads `Filter::needs_tx_eval()` off the last-wins
    // fast-map entry — FALSE, agreeing with the evaluated (plain) filter.
    assert!(!interface_output_filter_needs_tx_eval(&state, 7, false));
}

/// #16059 helpers: one accept-term filter per name, WG unit rows sharing
/// ifindex 42 (the `wg0.0`/`wg0.1` -> one `wg0` netdev fan-out).
fn wg_unit_16059(name: &str, ifindex: i32) -> crate::InterfaceSnapshot {
    crate::InterfaceSnapshot {
        name: name.into(),
        ifindex,
        is_unit: Some(true),
        tunnel: true,
        ..Default::default()
    }
}

fn accept_filter_16059(name: &str, family: &str) -> FirewallFilterSnapshot {
    FirewallFilterSnapshot {
        name: name.into(),
        family: family.into(),
        terms: vec![FirewallTermSnapshot {
            name: "ok".into(),
            action: "accept".into(),
            ..Default::default()
        }],
        ..Default::default()
    }
}

/// #16059 decisive: differing WG output filters on a shared ifindex
/// reject (before the fix this compiled Ok and `plain` last-won, so
/// `deny-out` never evaluated). Each family+direction arm rejects;
/// identical names stay valid. #16847: a single claimant (one unit
/// filtered, sibling naming no filter) also rejects — see
/// `shared_ifindex_single_claimant_rejects_16847`.
#[test]
fn shared_ifindex_wg_filters_conflict_rejects_16059() {
    // WG/output v4 — the issue's headline arm.
    let mut a = wg_unit_16059("wg0.0", 42);
    a.filter_output_v4 = "deny-out".into();
    let mut b = wg_unit_16059("wg0.1", 42);
    b.filter_output_v4 = "plain".into();
    let err = parse_filter_state(
        &[
            accept_filter_16059("deny-out", "inet"),
            accept_filter_16059("plain", "inet"),
        ],
        &[],
        &[a.clone(), b.clone()],
        "",
        "",
    )
    .expect_err("differing WG output filters on one ifindex must reject");
    match err {
        crate::policy::SnapshotIntegrityError::InterfaceFilterSharedIfindexConflict {
            ifindex,
            ref family,
            ref direction,
            ref first_interface,
            ref first_filter,
            ref second_interface,
            ref second_filter,
        } => {
            assert_eq!(ifindex, 42);
            assert_eq!(family, "inet");
            assert_eq!(direction, "output");
            assert_eq!(first_interface, "wg0.0");
            assert_eq!(first_filter, "deny-out");
            assert_eq!(second_interface, "wg0.1");
            assert_eq!(second_filter, "plain");
        }
        other => panic!("expected InterfaceFilterSharedIfindexConflict, got {other:?}"),
    }
    // Reversed row order names the other row first — still rejects.
    assert!(
        parse_filter_state(
            &[
                accept_filter_16059("deny-out", "inet"),
                accept_filter_16059("plain", "inet"),
            ],
            &[],
            &[b, a],
            "",
            "",
        )
        .is_err()
    );

    // Each remaining arm rejects too: input v4, input v6, output v6.
    for (hook, family) in [("in4", "inet"), ("in6", "inet6"), ("out6", "inet6")] {
        let mut x = wg_unit_16059("wg0.0", 42);
        let mut y = wg_unit_16059("wg0.1", 42);
        match hook {
            "in4" => {
                x.filter_input_v4 = "f-a".into();
                y.filter_input_v4 = "f-b".into();
            }
            "in6" => {
                x.filter_input_v6 = "f-a".into();
                y.filter_input_v6 = "f-b".into();
            }
            _ => {
                x.filter_output_v6 = "f-a".into();
                y.filter_output_v6 = "f-b".into();
            }
        }
        assert!(
            parse_filter_state(
                &[
                    accept_filter_16059("f-a", family),
                    accept_filter_16059("f-b", family),
                ],
                &[],
                &[x, y],
                "",
                "",
            )
            .is_err(),
            "{hook} conflict must reject"
        );
    }

    // Identical output filter on both units: unambiguous, compiles, and
    // the fast map holds that filter (the winner is proven, not assumed).
    let mut a = wg_unit_16059("wg0.0", 42);
    a.filter_output_v4 = "plain".into();
    let mut b = wg_unit_16059("wg0.1", 42);
    b.filter_output_v4 = "plain".into();
    let state = parse_filter_state(
        &[accept_filter_16059("plain", "inet")],
        &[],
        &[a, b],
        "",
        "",
    )
    .expect("identical shared-ifindex filters are unambiguous");
    assert_eq!(
        state
            .iface_filter_out_v4_fast
            .get(&42)
            .map(|f| f.name.as_str()),
        Some("plain")
    );

    // #16847: one unit filtered, sibling unfiltered on a shared ifindex
    // must reject (was "single claimant wins"). The full matrix lives in
    // `shared_ifindex_single_claimant_rejects_16847`; here the former
    // acceptance cell now refuses in both row orders.
    let mut a = wg_unit_16059("wg0.0", 42);
    a.filter_output_v4 = "plain".into();
    let b = wg_unit_16059("wg0.1", 42);
    for ifaces in [vec![a.clone(), b.clone()], vec![b, a]] {
        assert!(
            parse_filter_state(
                &[accept_filter_16059("plain", "inet")],
                &[],
                &ifaces,
                "",
                "",
            )
            .is_err(),
            "single claimant on shared ifindex must reject (#16847)"
        );
    }

    // Different ifindices with different filters: no sharing, no conflict.
    let mut a = wg_unit_16059("wg0.0", 42);
    a.filter_output_v4 = "deny-out".into();
    let mut b = wg_unit_16059("wg1.0", 43);
    b.filter_output_v4 = "plain".into();
    parse_filter_state(
        &[
            accept_filter_16059("deny-out", "inet"),
            accept_filter_16059("plain", "inet"),
        ],
        &[],
        &[a, b],
        "",
        "",
    )
    .expect("distinct ifindices keep distinct filters");

    // #10816 control (fold 2): GRE INPUT dispute on a shared ifindex
    // still compiles and the winner is the FIRST row's filter — decap
    // attributes to the first-sorting row by design, and the assignment
    // is now first-wins so the fast map PROVES the winner's identity
    // (not merely contains_key). The discriminator is tunnel_mode, so
    // the wg-named-on-gr-* counterexample below must still reject.
    let gre_unit = |name: &str| crate::InterfaceSnapshot {
        name: name.into(),
        ifindex: 77,
        is_unit: Some(true),
        tunnel: true,
        tunnel_mode: "gre".into(),
        ..Default::default()
    };
    let mut g0 = gre_unit("gr-0/0/0.0");
    g0.filter_input_v4 = "f-a".into();
    let mut g1 = gre_unit("gr-0/0/0.1");
    g1.filter_input_v4 = "f-b".into();
    let state = parse_filter_state(
        &[
            accept_filter_16059("f-a", "inet"),
            accept_filter_16059("f-b", "inet"),
        ],
        &[],
        &[g0.clone(), g1.clone()],
        "",
        "",
    )
    .expect("GRE input dispute keeps #10816 first-sorting-wins");
    assert_eq!(
        state
            .iface_filter_v4_fast
            .get(&77)
            .map(|f| f.name.as_str()),
        Some("f-a"),
        "first-sorting row's filter must WIN the shared GRE-input key \
         (first-wins, #10816)"
    );
    // Reversed order: the other row is now first and must win instead.
    let state = parse_filter_state(
        &[
            accept_filter_16059("f-a", "inet"),
            accept_filter_16059("f-b", "inet"),
        ],
        &[],
        &[g1.clone(), g0.clone()],
        "",
        "",
    )
    .expect("reversed GRE input dispute still compiles");
    assert_eq!(
        state
            .iface_filter_v4_fast
            .get(&77)
            .map(|f| f.name.as_str()),
        Some("f-b"),
        "snapshot order decides the GRE-input winner (#10816)"
    );
    // Distinct-logical-ifindex spelling (the production GRE shape: one
    // device, per-unit logical ifindexes): each unit keeps its filter.
    let mut g0d = gre_unit("gr-0/0/0.0");
    g0d.ifindex = 77;
    g0d.filter_input_v4 = "f-a".into();
    let mut g1d = gre_unit("gr-0/0/0.1");
    g1d.ifindex = 78;
    g1d.filter_input_v4 = "f-b".into();
    let state = parse_filter_state(
        &[
            accept_filter_16059("f-a", "inet"),
            accept_filter_16059("f-b", "inet"),
        ],
        &[],
        &[g0d, g1d],
        "",
        "",
    )
    .expect("distinct-logical-ifindex GRE units keep their own filters");
    assert_eq!(
        state
            .iface_filter_v4_fast
            .get(&77)
            .map(|f| f.name.as_str()),
        Some("f-a"),
        "first-sorting row's filter is the #10816 decap winner"
    );
    // Counterexample (fold 2 #1): WireGuard legally configured ON a
    // gr-* name (tunnel_mode=wireguard) must NOT inherit the GRE
    // exemption — its input dispute rejects like any WG row.
    let mut w0 = gre_unit("gr-0/0/0.0");
    w0.tunnel_mode = "wireguard".into();
    w0.filter_input_v4 = "f-a".into();
    let mut w1 = gre_unit("gr-0/0/0.1");
    w1.tunnel_mode = "wireguard".into();
    w1.filter_input_v4 = "f-b".into();
    assert!(
        parse_filter_state(
            &[
                accept_filter_16059("f-a", "inet"),
                accept_filter_16059("f-b", "inet"),
            ],
            &[],
            &[w0, w1],
            "",
            "",
        )
        .is_err(),
        "WG-on-gr-name input conflict must reject (mode, not name)"
    );
    // GRE output dispute on shared-ifindex GRE rows still rejects.
    let mut g0 = gre_unit("gr-0/0/0.0");
    g0.filter_output_v4 = "f-a".into();
    let mut g1 = gre_unit("gr-0/0/0.1");
    g1.filter_output_v4 = "f-b".into();
    assert!(
        parse_filter_state(
            &[
                accept_filter_16059("f-a", "inet"),
                accept_filter_16059("f-b", "inet"),
            ],
            &[],
            &[g0, g1],
            "",
            "",
        )
        .is_err(),
        "GRE output conflict must still reject"
    );
}

/// #16847 decisive: a filter on ONE unit of a shared-ifindex device must
/// reject, in every family+direction and both row orders — pre-fix the
/// gate skipped empty names, so wg0.1's filter was installed for the
/// whole ifindex and wg0.0 packets were evaluated by it with no warning.
/// Uniform names and a lone unit row stay valid; both-unfiltered and
/// distinct-ifindex shapes stay valid. Fail-on-revert: restoring the
/// empty-name skip makes every reject cell compile Ok (RED).
#[test]
fn shared_ifindex_single_claimant_rejects_16847() {
    // Headline: wg0.1 filtered, wg0.0 unfiltered — error names the
    // unfiltered sibling as `<none>` so the operator sees who is hit.
    let a = wg_unit_16059("wg0.0", 42);
    let mut b = wg_unit_16059("wg0.1", 42);
    b.filter_input_v4 = "plain".into();
    let err = parse_filter_state(
        &[accept_filter_16059("plain", "inet")],
        &[],
        &[a.clone(), b.clone()],
        "",
        "",
    )
    .expect_err("single claimant input v4 on shared ifindex must reject");
    match err {
        crate::policy::SnapshotIntegrityError::InterfaceFilterSharedIfindexConflict {
            ifindex,
            ref family,
            ref direction,
            ref first_interface,
            ref first_filter,
            ref second_interface,
            ref second_filter,
        } => {
            assert_eq!(ifindex, 42);
            assert_eq!(family, "inet");
            assert_eq!(direction, "input");
            assert_eq!(first_interface, "wg0.0");
            assert_eq!(first_filter, "<none>");
            assert_eq!(second_interface, "wg0.1");
            assert_eq!(second_filter, "plain");
        }
        other => panic!("expected InterfaceFilterSharedIfindexConflict, got {other:?}"),
    }

    // Every arm, filtered-first and unfiltered-first row orders.
    for hook in ["in4", "out4", "in6", "out6"] {
        let family = if hook.ends_with('6') { "inet6" } else { "inet" };
        for filtered_first in [true, false] {
            let mut filtered = wg_unit_16059("wg0.1", 42);
            match hook {
                "in4" => filtered.filter_input_v4 = "plain".into(),
                "out4" => filtered.filter_output_v4 = "plain".into(),
                "in6" => filtered.filter_input_v6 = "plain".into(),
                _ => filtered.filter_output_v6 = "plain".into(),
            }
            let bare = wg_unit_16059("wg0.0", 42);
            let ifaces = if filtered_first {
                vec![filtered, bare]
            } else {
                vec![bare, filtered]
            };
            assert!(
                parse_filter_state(
                    &[accept_filter_16059("plain", family)],
                    &[],
                    &ifaces,
                    "",
                    "",
                )
                .is_err(),
                "{hook} single claimant (filtered_first={filtered_first}) must reject"
            );
        }
    }

    // Three units, two filtered identically + one unfiltered: still
    // disputed — the empty name is a claim.
    let mut a = wg_unit_16059("wg0.0", 42);
    a.filter_output_v4 = "plain".into();
    let mut b = wg_unit_16059("wg0.1", 42);
    b.filter_output_v4 = "plain".into();
    let c = wg_unit_16059("wg0.2", 42);
    assert!(
        parse_filter_state(
            &[accept_filter_16059("plain", "inet")],
            &[],
            &[a, b, c],
            "",
            "",
        )
        .is_err(),
        "two claimants + one unfiltered sibling must reject"
    );

    // Both units unfiltered everywhere: nothing to dispute, compiles.
    parse_filter_state(
        &[],
        &[],
        &[wg_unit_16059("wg0.0", 42), wg_unit_16059("wg0.1", 42)],
        "",
        "",
    )
    .expect("both-unfiltered shared ifindex is valid");

    // Lone unit row on the ifindex (single-unit device): its filter
    // applies to exactly the device that configured it — valid, and the
    // fast map holds it.
    let mut only = wg_unit_16059("wg0.0", 42);
    only.filter_output_v4 = "plain".into();
    let state = parse_filter_state(
        &[accept_filter_16059("plain", "inet")],
        &[],
        &[only],
        "",
        "",
    )
    .expect("single unit row on the ifindex stays valid");
    assert_eq!(
        state
            .iface_filter_out_v4_fast
            .get(&42)
            .map(|f| f.name.as_str()),
        Some("plain")
    );

    // Distinct ifindices, one filtered: no sharing, no conflict.
    let mut a = wg_unit_16059("wg0.0", 42);
    a.filter_output_v4 = "plain".into();
    let b = wg_unit_16059("wg1.0", 43);
    parse_filter_state(
        &[accept_filter_16059("plain", "inet")],
        &[],
        &[a, b],
        "",
        "",
    )
    .expect("distinct ifindices with a single claimant are unaffected");

    // GRE-input exemption keeps its #10816 first-wins model even when a
    // sibling names no input filter (#16847 must not widen into GRE).
    let gre_unit = |name: &str| crate::InterfaceSnapshot {
        name: name.into(),
        ifindex: 77,
        is_unit: Some(true),
        tunnel: true,
        tunnel_mode: "gre".into(),
        ..Default::default()
    };
    let mut g0 = gre_unit("gr-0/0/0.0");
    g0.filter_input_v4 = "plain".into();
    let g1 = gre_unit("gr-0/0/0.1");
    let state = parse_filter_state(
        &[accept_filter_16059("plain", "inet")],
        &[],
        &[g0, g1],
        "",
        "",
    )
    .expect("GRE input single claimant keeps #10816 first-wins");
    assert_eq!(
        state
            .iface_filter_v4_fast
            .get(&77)
            .map(|f| f.name.as_str()),
        Some("plain")
    );
}

/// #6236 PR-2B equivalence gate. During development this assertion was written
/// and confirmed green in the pre-deletion form
/// (`set.contains(&if) == fast.get(&if).is_some_and(flag)`) to PROVE the
/// accessor body-swap is behavior-preserving before the eight property sets
/// were removed; that pre-deletion form is not a separate commit in this
/// squashed PR. Post-deletion it survives as an
/// accessor-semantics regression pin: for a normally compiled `FilterState`
/// (unique ifindices) each migrated capability accessor returns exactly the
/// mirrored `Filter` flag off the per-interface fast map, across both families
/// and both directions. If any accessor drifts to the wrong flag/map this fails.
#[test]
fn capability_accessors_equal_fast_map_flags_for_unique_ifindices() {
    let ifaces = vec![
        // input v4 / v6 route-lookup (routing-instance term)
        crate::InterfaceSnapshot {
            name: "a".into(),
            ifindex: 10,
            filter_input_v4: "pbr4".into(),
            ..Default::default()
        },
        crate::InterfaceSnapshot {
            name: "b".into(),
            ifindex: 11,
            filter_input_v6: "pbr6".into(),
            ..Default::default()
        },
        // input v4 / v6 DSCP match
        crate::InterfaceSnapshot {
            name: "c".into(),
            ifindex: 20,
            filter_input_v4: "dscp4".into(),
            ..Default::default()
        },
        crate::InterfaceSnapshot {
            name: "d".into(),
            ifindex: 21,
            filter_input_v6: "dscp6".into(),
            ..Default::default()
        },
        // input v4 / v6 per-packet L4 match (tcp-flags)
        crate::InterfaceSnapshot {
            name: "e".into(),
            ifindex: 30,
            filter_input_v4: "ppl4".into(),
            ..Default::default()
        },
        crate::InterfaceSnapshot {
            name: "f".into(),
            ifindex: 31,
            filter_input_v6: "ppl6".into(),
            ..Default::default()
        },
        // output v4 (counter) / v6 (log) → needs_tx_eval
        crate::InterfaceSnapshot {
            name: "g".into(),
            ifindex: 40,
            filter_output_v4: "count4".into(),
            ..Default::default()
        },
        crate::InterfaceSnapshot {
            name: "h".into(),
            ifindex: 41,
            filter_output_v6: "log6".into(),
            ..Default::default()
        },
        // plain-accept input+output (no capability flag) — negative side
        crate::InterfaceSnapshot {
            name: "i".into(),
            ifindex: 50,
            filter_input_v4: "plain4".into(),
            filter_input_v6: "plain6".into(),
            filter_output_v4: "plain4".into(),
            filter_output_v6: "plain6".into(),
            ..Default::default()
        },
    ];
    let state = parse_filter_state(
        &[
            FirewallFilterSnapshot {
                name: "pbr4".into(),
                family: "inet".into(),
                terms: vec![FirewallTermSnapshot {
                    name: "t".into(),
                    action: "accept".into(),
                    routing_instance: "ri".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            FirewallFilterSnapshot {
                name: "pbr6".into(),
                family: "inet6".into(),
                terms: vec![FirewallTermSnapshot {
                    name: "t".into(),
                    action: "accept".into(),
                    routing_instance: "ri".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            FirewallFilterSnapshot {
                name: "dscp4".into(),
                family: "inet".into(),
                terms: vec![FirewallTermSnapshot {
                    name: "t".into(),
                    action: "accept".into(),
                    dscp_values: vec![46],
                    ..Default::default()
                }],
                ..Default::default()
            },
            FirewallFilterSnapshot {
                name: "dscp6".into(),
                family: "inet6".into(),
                terms: vec![FirewallTermSnapshot {
                    name: "t".into(),
                    action: "accept".into(),
                    dscp_values: vec![46],
                    ..Default::default()
                }],
                ..Default::default()
            },
            FirewallFilterSnapshot {
                name: "ppl4".into(),
                family: "inet".into(),
                terms: vec![FirewallTermSnapshot {
                    name: "t".into(),
                    action: "accept".into(),
                    protocols: vec!["tcp".into()],
                    tcp_flags: Some(0x02),
                    ..Default::default()
                }],
                ..Default::default()
            },
            FirewallFilterSnapshot {
                name: "ppl6".into(),
                family: "inet6".into(),
                terms: vec![FirewallTermSnapshot {
                    name: "t".into(),
                    action: "accept".into(),
                    protocols: vec!["tcp".into()],
                    tcp_flags: Some(0x02),
                    ..Default::default()
                }],
                ..Default::default()
            },
            FirewallFilterSnapshot {
                name: "count4".into(),
                family: "inet".into(),
                terms: vec![FirewallTermSnapshot {
                    name: "t".into(),
                    action: "accept".into(),
                    count: "c4".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            FirewallFilterSnapshot {
                name: "log6".into(),
                family: "inet6".into(),
                terms: vec![FirewallTermSnapshot {
                    name: "t".into(),
                    action: "accept".into(),
                    log: true,
                    syslog: false,
                    reject_message_type: String::new(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            FirewallFilterSnapshot {
                name: "plain4".into(),
                family: "inet".into(),
                terms: vec![FirewallTermSnapshot {
                    name: "t".into(),
                    action: "accept".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            FirewallFilterSnapshot {
                name: "plain6".into(),
                family: "inet6".into(),
                terms: vec![FirewallTermSnapshot {
                    name: "t".into(),
                    action: "accept".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        &[],
        &ifaces,
        "",
        "",
    )
    .expect("filter state compiles");

    // Probe every used ifindex plus absent ones (0, 1, 99) so both the positive
    // and negative sides of the equivalence are exercised.
    let probe: [i32; 12] = [10, 11, 20, 21, 30, 31, 40, 41, 50, 99, 0, 1];
    for &ifx in &probe {
        assert_eq!(
            interface_filter_affects_route_lookup(&state, ifx, false),
            state
                .iface_filter_v4_fast
                .get(&ifx)
                .is_some_and(|f| f.affects_route_lookup),
            "v4 affects_route_lookup accessor != fast-map flag at {ifx}"
        );
        assert_eq!(
            interface_filter_affects_route_lookup(&state, ifx, true),
            state
                .iface_filter_v6_fast
                .get(&ifx)
                .is_some_and(|f| f.affects_route_lookup),
            "v6 affects_route_lookup accessor != fast-map flag at {ifx}"
        );
        assert_eq!(
            interface_input_filter_has_dscp_match(&state, ifx, false),
            state
                .iface_filter_v4_fast
                .get(&ifx)
                .is_some_and(|f| f.has_dscp_match_terms),
            "v4 has_dscp_match accessor != fast-map flag at {ifx}"
        );
        assert_eq!(
            interface_input_filter_has_dscp_match(&state, ifx, true),
            state
                .iface_filter_v6_fast
                .get(&ifx)
                .is_some_and(|f| f.has_dscp_match_terms),
            "v6 has_dscp_match accessor != fast-map flag at {ifx}"
        );
        assert_eq!(
            interface_input_filter_has_per_packet_l4_match(&state, ifx, false),
            state
                .iface_filter_v4_fast
                .get(&ifx)
                .is_some_and(|f| f.has_per_packet_l4_match_terms),
            "v4 has_per_packet_l4_match accessor != fast-map flag at {ifx}"
        );
        assert_eq!(
            interface_input_filter_has_per_packet_l4_match(&state, ifx, true),
            state
                .iface_filter_v6_fast
                .get(&ifx)
                .is_some_and(|f| f.has_per_packet_l4_match_terms),
            "v6 has_per_packet_l4_match accessor != fast-map flag at {ifx}"
        );
        assert_eq!(
            interface_output_filter_needs_tx_eval(&state, ifx, false),
            state
                .iface_filter_out_v4_fast
                .get(&ifx)
                .is_some_and(|f| f.needs_tx_eval()),
            "v4 out needs_tx_eval accessor != fast-map flag at {ifx}"
        );
        assert_eq!(
            interface_output_filter_needs_tx_eval(&state, ifx, true),
            state
                .iface_filter_out_v6_fast
                .get(&ifx)
                .is_some_and(|f| f.needs_tx_eval()),
            "v6 out needs_tx_eval accessor != fast-map flag at {ifx}"
        );
    }

    // Sanity: the fixture actually drives a positive result on every
    // accessor/flag pair (otherwise the equivalence above is vacuously true).
    assert!(interface_filter_affects_route_lookup(&state, 10, false));
    assert!(interface_filter_affects_route_lookup(&state, 11, true));
    assert!(interface_input_filter_has_dscp_match(&state, 20, false));
    assert!(interface_input_filter_has_dscp_match(&state, 21, true));
    assert!(interface_input_filter_has_per_packet_l4_match(&state, 30, false));
    assert!(interface_input_filter_has_per_packet_l4_match(&state, 31, true));
    assert!(interface_output_filter_needs_tx_eval(&state, 40, false));
    assert!(interface_output_filter_needs_tx_eval(&state, 41, true));
}

/// #6236 PR-2C fail-on-revert equivalence gate. PR-2C folds the co-located
/// multi-flag hot-path checks into ONE `.get()` per call site via shared pure
/// `&Filter` evaluator cores. This test proves each folded single-lookup path
/// returns EXACTLY the value the pre-fold two-lookup path returned, for
/// representative filters (DSCP-only, L4-only, both, needs-tx-eval, none) across
/// both families and both directions.
///
/// The three cores under test:
///   1. route-lookup: `interface_filter_route_lookup_affecting(..).is_some()`
///      == the bool precheck, AND the borrow feeds the routing-instance
///      evaluator core so `evaluate_filter_ref_routing_instance_event_counted`
///      (one lookup) == `evaluate_interface_filter_routing_instance_event_counted`
///      (its own lookup).
///   2. DSCP/L4: `interface_input_filter_varies_per_packet` (the folded session-
///      hit re-eval gate) == `has_dscp_match(..) || has_per_packet_l4_match(..)`.
///   3. needs-tx-eval: `interface_output_filter_needing_tx_eval(..).is_some()`
///      == the bool accessor `interface_output_filter_needs_tx_eval`.
///
/// Reverts that make a core read the wrong flag, or drop one of the two OR'd
/// flags (`Filter::varies_per_packet_within_flow`), fail this test at a
/// representative ifindex.
#[test]
fn pr2c_folded_single_lookup_equals_two_lookup_path() {
    let ifaces = vec![
        // input v4/v6 DSCP-only
        crate::InterfaceSnapshot {
            name: "dscp-a".into(),
            ifindex: 100,
            filter_input_v4: "dscp4".into(),
            ..Default::default()
        },
        crate::InterfaceSnapshot {
            name: "dscp-b".into(),
            ifindex: 101,
            filter_input_v6: "dscp6".into(),
            ..Default::default()
        },
        // input v4/v6 per-packet-L4-only (tcp-flags)
        crate::InterfaceSnapshot {
            name: "l4-a".into(),
            ifindex: 110,
            filter_input_v4: "ppl4".into(),
            ..Default::default()
        },
        crate::InterfaceSnapshot {
            name: "l4-b".into(),
            ifindex: 111,
            filter_input_v6: "ppl6".into(),
            ..Default::default()
        },
        // input v4/v6 BOTH DSCP and per-packet-L4 on one term
        crate::InterfaceSnapshot {
            name: "both-a".into(),
            ifindex: 120,
            filter_input_v4: "both4".into(),
            ..Default::default()
        },
        crate::InterfaceSnapshot {
            name: "both-b".into(),
            ifindex: 121,
            filter_input_v6: "both6".into(),
            ..Default::default()
        },
        // input v4/v6 route-lookup-affecting (routing-instance PBR term)
        crate::InterfaceSnapshot {
            name: "pbr-a".into(),
            ifindex: 130,
            filter_input_v4: "pbr4".into(),
            ..Default::default()
        },
        crate::InterfaceSnapshot {
            name: "pbr-b".into(),
            ifindex: 131,
            filter_input_v6: "pbr6".into(),
            ..Default::default()
        },
        // output v4 (counter) / v6 (log) → needs_tx_eval
        crate::InterfaceSnapshot {
            name: "out-a".into(),
            ifindex: 140,
            filter_output_v4: "count4".into(),
            ..Default::default()
        },
        crate::InterfaceSnapshot {
            name: "out-b".into(),
            ifindex: 141,
            filter_output_v6: "log6".into(),
            ..Default::default()
        },
        // plain input+output both families (no capability flag) — negative side
        crate::InterfaceSnapshot {
            name: "plain".into(),
            ifindex: 150,
            filter_input_v4: "plain4".into(),
            filter_input_v6: "plain6".into(),
            filter_output_v4: "plain4".into(),
            filter_output_v6: "plain6".into(),
            ..Default::default()
        },
    ];
    let dscp_term = |dscp: bool, l4: bool| FirewallTermSnapshot {
        name: "t".into(),
        action: "accept".into(),
        dscp_values: if dscp { vec![46] } else { vec![] },
        protocols: if l4 { vec!["tcp".into()] } else { vec![] },
        tcp_flags: if l4 { Some(0x02) } else { None },
        ..Default::default()
    };
    let state = parse_filter_state(
        &[
            FirewallFilterSnapshot {
                name: "dscp4".into(),
                family: "inet".into(),
                terms: vec![dscp_term(true, false)],
                ..Default::default()
            },
            FirewallFilterSnapshot {
                name: "dscp6".into(),
                family: "inet6".into(),
                terms: vec![dscp_term(true, false)],
                ..Default::default()
            },
            FirewallFilterSnapshot {
                name: "ppl4".into(),
                family: "inet".into(),
                terms: vec![dscp_term(false, true)],
                ..Default::default()
            },
            FirewallFilterSnapshot {
                name: "ppl6".into(),
                family: "inet6".into(),
                terms: vec![dscp_term(false, true)],
                ..Default::default()
            },
            FirewallFilterSnapshot {
                name: "both4".into(),
                family: "inet".into(),
                terms: vec![dscp_term(true, true)],
                ..Default::default()
            },
            FirewallFilterSnapshot {
                name: "both6".into(),
                family: "inet6".into(),
                terms: vec![dscp_term(true, true)],
                ..Default::default()
            },
            FirewallFilterSnapshot {
                name: "pbr4".into(),
                family: "inet".into(),
                terms: vec![FirewallTermSnapshot {
                    name: "t".into(),
                    action: "accept".into(),
                    routing_instance: "ri".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            FirewallFilterSnapshot {
                name: "pbr6".into(),
                family: "inet6".into(),
                terms: vec![FirewallTermSnapshot {
                    name: "t".into(),
                    action: "accept".into(),
                    routing_instance: "ri".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            FirewallFilterSnapshot {
                name: "count4".into(),
                family: "inet".into(),
                terms: vec![FirewallTermSnapshot {
                    name: "t".into(),
                    action: "accept".into(),
                    count: "c4".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            FirewallFilterSnapshot {
                name: "log6".into(),
                family: "inet6".into(),
                terms: vec![FirewallTermSnapshot {
                    name: "t".into(),
                    action: "accept".into(),
                    log: true,
                    syslog: false,
                    reject_message_type: String::new(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            FirewallFilterSnapshot {
                name: "plain4".into(),
                family: "inet".into(),
                terms: vec![FirewallTermSnapshot {
                    name: "t".into(),
                    action: "accept".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            FirewallFilterSnapshot {
                name: "plain6".into(),
                family: "inet6".into(),
                terms: vec![FirewallTermSnapshot {
                    name: "t".into(),
                    action: "accept".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        &[],
        &ifaces,
        "",
        "",
    )
    .expect("filter state compiles");

    // Probe every used ifindex plus absent ones so both sides of each
    // equivalence are exercised.
    let probe: [i32; 15] = [
        100, 101, 110, 111, 120, 121, 130, 131, 140, 141, 150, 0, 1, 999, 42,
    ];
    for &ifx in &probe {
        for is_v6 in [false, true] {
            // Core 1a: route-lookup borrow `.is_some()` == the bool precheck.
            let borrow = interface_filter_route_lookup_affecting(&state, ifx, is_v6);
            assert_eq!(
                borrow.is_some(),
                interface_filter_affects_route_lookup(&state, ifx, is_v6),
                "route-lookup borrow.is_some() != bool precheck at {ifx} v6={is_v6}"
            );
            // The borrow, when present, is a route-lookup-affecting filter.
            if let Some(filter) = borrow {
                assert!(
                    filter.affects_route_lookup,
                    "route-lookup borrow returned a non-affecting filter at {ifx} v6={is_v6}"
                );
            }

            // Core 2: the folded DSCP||L4 gate == OR of the two per-flag
            // accessors the flow-cache decline gate still uses individually.
            assert_eq!(
                interface_input_filter_varies_per_packet(&state, ifx, is_v6),
                interface_input_filter_has_dscp_match(&state, ifx, is_v6)
                    || interface_input_filter_has_per_packet_l4_match(&state, ifx, is_v6),
                "varies_per_packet != (has_dscp || has_l4) at {ifx} v6={is_v6}"
            );

            // Core 3: needs-tx-eval borrow `.is_some()` == the bool accessor,
            // and the borrow, when present, actually needs a TX walk.
            let out_borrow = interface_output_filter_needing_tx_eval(&state, ifx, is_v6);
            assert_eq!(
                out_borrow.is_some(),
                interface_output_filter_needs_tx_eval(&state, ifx, is_v6),
                "needs-tx-eval borrow.is_some() != bool accessor at {ifx} v6={is_v6}"
            );
            if let Some(filter) = out_borrow {
                assert!(
                    filter.needs_tx_eval(),
                    "needs-tx-eval borrow returned a filter that does not need eval at {ifx} v6={is_v6}"
                );
            }
        }
    }

    // Core 1b: the routing-instance evaluator core off the shared borrow returns
    // the same override the two-lookup entry point returns, for the v4 and v6
    // route-lookup-affecting interfaces. A `routing-instance ri; accept` term
    // with no `from` match steers every packet.
    for &(ifx, is_v6, src, dst) in &[
        (
            130i32,
            false,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        ),
        (
            131i32,
            true,
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2)),
        ),
    ] {
        let two_lookup = evaluate_interface_filter_routing_instance_event_counted(
            &state,
            ifx,
            is_v6,
            src,
            dst,
            PROTO_TCP,
            40000,
            5201,
            0,
            TermMatchExtra::default(),
            1400,
        );
        let borrow = interface_filter_route_lookup_affecting(&state, ifx, is_v6)
            .expect("route-lookup-affecting filter present");
        let single_lookup = evaluate_filter_ref_routing_instance_event_counted(
            borrow,
            src,
            dst,
            PROTO_TCP,
            40000,
            5201,
            0,
            TermMatchExtra::default(),
            1400,
        );
        assert_eq!(
            two_lookup.map(|r| r.routing_instance),
            single_lookup.map(|r| r.routing_instance),
            "routing-instance override diverged between one- and two-lookup paths at {ifx} v6={is_v6}"
        );
        assert_eq!(
            single_lookup.map(|r| r.routing_instance),
            Some("ri"),
            "expected the fixture PBR term to steer to `ri` at {ifx} v6={is_v6}"
        );
    }

    // Sanity: the fixture drives a positive result on each folded core so the
    // equivalences above are not vacuously true.
    assert!(interface_filter_route_lookup_affecting(&state, 130, false).is_some());
    assert!(interface_filter_route_lookup_affecting(&state, 131, true).is_some());
    assert!(interface_input_filter_varies_per_packet(&state, 100, false)); // dscp-only
    assert!(interface_input_filter_varies_per_packet(&state, 110, false)); // l4-only
    assert!(interface_input_filter_varies_per_packet(&state, 120, false)); // both
    assert!(interface_input_filter_varies_per_packet(&state, 121, true)); // both v6
    assert!(!interface_input_filter_varies_per_packet(&state, 150, false)); // plain
    assert!(interface_output_filter_needing_tx_eval(&state, 140, false).is_some());
    assert!(interface_output_filter_needing_tx_eval(&state, 141, true).is_some());
    assert!(interface_output_filter_needing_tx_eval(&state, 150, false).is_none());
}

#[test]
fn interface_filter_routing_instance_counted_returns_matching_override() {
    let ifaces = vec![crate::InterfaceSnapshot {
        name: "reth1.0".into(),
        ifindex: 11,
        filter_input_v6: "sfmix-pbr".into(),
        ..Default::default()
    }];
    let state = parse_filter_state(
        &[FirewallFilterSnapshot {
            name: "sfmix-pbr".into(),
            family: "inet6".into(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "match-iperf".into(),
                    action: "accept".into(),
                    count: "iperf-v6".into(),
                    protocols: vec!["tcp".into()],
                    destination_ports: vec!["5201".into()],
                    routing_instance: "sfmix".into(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "default".into(),
                    action: "accept".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
        &[],
        &ifaces,
        "",
        "",
    )
    .expect("filter state compiles");

    assert!(interface_filter_affects_route_lookup(&state, 11, true));
    let routing_instance = evaluate_interface_filter_routing_instance_counted(
        &state,
        11,
        true,
        IpAddr::V6("2001:db8::10".parse().unwrap()),
        IpAddr::V6("2001:db8::200".parse().unwrap()),
        PROTO_TCP,
        12345,
        5201,
        0,
        TermMatchExtra::default(),
        1500,
    );
    assert_eq!(routing_instance, Some("sfmix"));
    let filter = state.iface_filter_v6_fast.get(&11).expect("input filter");
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(filter.terms[0].counter.packets(), 1);
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(filter.terms[0].counter.bytes(), 1500);
    // #14656: counters are coalesced per-thread in every build; flush before asserting.
}

/// #4499 H6: an IPv6 PBR term `from destination-port 80 then routing-instance
/// vrf1` steers a tcp/80 packet into vrf1, and a packet on ANY OTHER port does
/// NOT match the term — it falls through to the default (routing-instance-less)
/// term, so the evaluator returns None (no override) and the flow uses BASE
/// routing. This is the fail-CLOSED behavior: the dest-port constraint is
/// honored, so a PBR dest-port term can never be bypassed into matching every
/// port (which would silently steer/leak unrelated flows). The L4-offset walk
/// PAST IPv6 extension headers (so port 80 is extractable behind a Hop-by-Hop /
/// Dest-Opts / Mobility header) is separately pinned by #4517's
/// `inspect_walkers_traverse_exotic_length_prefixed_ext_headers`; this pins the
/// PBR dest-port MATCH + fail-closed decision at the filter engine.
#[test]
fn pbr_destination_port_term_matches_and_fails_closed_no_bypass() {
    let ifaces = vec![crate::InterfaceSnapshot {
        name: "reth1.0".into(),
        ifindex: 11,
        filter_input_v6: "pbr6".into(),
        ..Default::default()
    }];
    let state = parse_filter_state(
        &[FirewallFilterSnapshot {
            name: "pbr6".into(),
            family: "inet6".into(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "steer-http".into(),
                    action: "accept".into(),
                    protocols: vec!["tcp".into()],
                    destination_ports: vec!["80".into()],
                    routing_instance: "vrf1".into(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "default".into(),
                    action: "accept".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
        &[],
        &ifaces,
        "",
        "",
    )
    .expect("filter state compiles");
    assert!(interface_filter_affects_route_lookup(&state, 11, true));

    let src = IpAddr::V6("2001:db8::10".parse().unwrap());
    let dst = IpAddr::V6("2001:db8::200".parse().unwrap());

    // tcp/80 matches the PBR dest-port term -> steered into vrf1.
    let matched = evaluate_interface_filter_routing_instance_counted(
        &state,
        11,
        true,
        src,
        dst,
        PROTO_TCP,
        40000,
        80,
        0,
        TermMatchExtra::default(),
        1500,
    );
    assert_eq!(
        matched,
        Some("vrf1"),
        "a tcp/80 packet must be PBR-steered into vrf1"
    );

    // tcp/8080 does NOT match the dest-port term -> the default (no-RI) term
    // matches -> no routing-instance override -> None -> base routing. Fail
    // CLOSED: the dest-port constraint is enforced, so there is no bypass.
    let miss = evaluate_interface_filter_routing_instance_counted(
        &state,
        11,
        true,
        src,
        dst,
        PROTO_TCP,
        40000,
        8080,
        0,
        TermMatchExtra::default(),
        1500,
    );
    assert_eq!(
        miss, None,
        "a non-80 packet must NOT match the PBR dest-port term (fail-closed to base routing, no bypass)"
    );
}

/// #4499 H4 (Rust kernel): the per-interface OUTPUT filter is a pure function of
/// the EGRESS interface config + packet tuple. `evaluate_interface_output_filter`
/// takes NO session argument and reads only `state` (egress config) + the tuple,
/// so it is NOT part of synced session state and is RE-EVALUATED per egress
/// packet. Therefore, on a NEW PRIMARY after an HA failover, the SAME egress
/// config yields the SAME verdict — a session synced from the old primary carries
/// no output-filter decision and cannot suppress the new primary's egress filter.
///
/// This pins that kernel by building the FilterState TWICE from the SAME egress
/// config (two independent instances standing in for the pre- and post-failover
/// nodes) and asserting BOTH deny tcp/80 on the egress ifindex — with no session
/// / NatDecision involved. The full cross-chassis failover-under-traffic
/// assertion is the cluster integration test the issue calls out (out of scope
/// for a Rust-only, test-only PR).
#[test]
fn output_filter_reevaluated_from_egress_config_not_session_state() {
    let ifaces = vec![crate::InterfaceSnapshot {
        name: "reth0.80".into(),
        ifindex: 7,
        filter_output_v4: "deny-80".into(),
        ..Default::default()
    }];
    let filters = [FirewallFilterSnapshot {
        name: "deny-80".into(),
        family: "inet".into(),
        terms: vec![
            FirewallTermSnapshot {
                name: "block-http".into(),
                protocols: vec!["tcp".into()],
                destination_ports: vec!["80".into()],
                action: "discard".into(),
                ..Default::default()
            },
            FirewallTermSnapshot {
                name: "default".into(),
                action: "accept".into(),
                ..Default::default()
            },
        ],
        ..Default::default()
    }];
    let build =
        || parse_filter_state(&filters, &[], &ifaces, "", "").expect("filter state compiles");
    // Two independent nodes with identical egress config: the original primary
    // and the new primary after failover.
    let node_a = build();
    let new_primary = build();

    let src = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
    let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9));
    for (label, state) in [("original-primary", &node_a), ("new-primary", &new_primary)] {
        let verdict = evaluate_interface_output_filter_counted(
            state,
            7,
            false,
            src,
            dst,
            PROTO_TCP,
            40000,
            80,
            0,
            TermMatchExtra::default(),
            1500,
        );
        assert_eq!(
            verdict.action,
            FilterAction::Discard,
            "{label}: the egress output filter must deny tcp/80 (re-evaluated from egress config, never synced session state)"
        );
    }

    // The new primary forwards a non-80 port identically — the verdict is a
    // function of the tuple + egress config, not carried session state.
    let allowed = evaluate_interface_output_filter_counted(
        &new_primary,
        7,
        false,
        src,
        dst,
        PROTO_TCP,
        40000,
        443,
        0,
        TermMatchExtra::default(),
        1500,
    );
    assert_eq!(allowed.action, FilterAction::Accept);
}

#[test]
fn interface_output_filter_counted_records_term_hits() {
    let ifaces = vec![crate::InterfaceSnapshot {
        name: "reth0.80".into(),
        ifindex: 7,
        filter_output_v6: "bandwidth-output".into(),
        ..Default::default()
    }];
    let state = parse_filter_state(
        &[FirewallFilterSnapshot {
            name: "bandwidth-output".into(),
            family: "inet6".into(),
            terms: vec![FirewallTermSnapshot {
                name: "iperf-a".into(),
                action: "accept".into(),
                forwarding_class: "iperf-a".into(),
                count: "iperf-a-v6".into(),
                protocols: vec!["tcp".into()],
                destination_ports: vec!["5201".into()],
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
        &ifaces,
        "",
        "",
    )
    .expect("filter state compiles");
    let result = evaluate_interface_output_filter_counted(
        &state,
        7,
        true,
        IpAddr::V6("2001:db8::10".parse().unwrap()),
        IpAddr::V6("2001:db8::200".parse().unwrap()),
        PROTO_TCP,
        40000,
        5201,
        0,
        TermMatchExtra::default(),
        1514,
    );
    assert_eq!(result.forwarding_class.as_deref(), Some("iperf-a"));
    let filter = state
        .filters
        .get("inet6:bandwidth-output")
        .expect("inet6 output filter");
    let term = filter.terms.first().expect("first term");
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(term.counter.packets(), 1);
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(term.counter.bytes(), 1514);
    // #14656: counters are coalesced per-thread in every build; flush before asserting.
}

#[test]
fn interface_output_filter_without_count_does_not_record_term_hits() {
    let ifaces = vec![crate::InterfaceSnapshot {
        name: "reth0.80".into(),
        ifindex: 7,
        filter_output_v6: "bandwidth-output".into(),
        ..Default::default()
    }];
    let state = parse_filter_state(
        &[FirewallFilterSnapshot {
            name: "bandwidth-output".into(),
            family: "inet6".into(),
            terms: vec![FirewallTermSnapshot {
                name: "iperf-a".into(),
                action: "accept".into(),
                forwarding_class: "iperf-a".into(),
                protocols: vec!["tcp".into()],
                destination_ports: vec!["5201".into()],
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
        &ifaces,
        "",
        "",
    )
    .expect("filter state compiles");
    let result = evaluate_interface_output_filter_counted(
        &state,
        7,
        true,
        IpAddr::V6("2001:db8::10".parse().unwrap()),
        IpAddr::V6("2001:db8::200".parse().unwrap()),
        PROTO_TCP,
        40000,
        5201,
        0,
        TermMatchExtra::default(),
        1514,
    );
    assert_eq!(result.forwarding_class.as_deref(), Some("iperf-a"));
    let filter = state
        .filters
        .get("inet6:bandwidth-output")
        .expect("inet6 output filter");
    let term = filter.terms.first().expect("first term");
    assert_eq!(term.counter.packets(), 0);
    assert_eq!(term.counter.bytes(), 0);
}

#[test]
fn lo0_filter_evaluation() {
    let state = parse_filter_state(
        &[FirewallFilterSnapshot {
            name: "protect-RE".into(),
            family: "inet".into(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "allow-ssh".into(),
                    protocols: vec!["tcp".into()],
                    destination_ports: vec!["22".into()],
                    action: "accept".into(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "deny-rest".into(),
                    action: "discard".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
        &[],
        &[],
        "protect-RE",
        "",
    )
    .expect("filter state compiles");
    // SSH should pass lo0 filter
    let result = evaluate_lo0_filter(
        &state,
        false,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_TCP,
        12345,
        22,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(result.action, FilterAction::Accept);

    // HTTP should be denied by lo0 filter
    let result = evaluate_lo0_filter(
        &state,
        false,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_TCP,
        12345,
        80,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(result.action, FilterAction::Discard);
}

#[test]
fn lo0_protocol_filter_does_not_wildcard_unresolved_native_fragment_11338() {
    let state = parse_filter_state(
        &[FirewallFilterSnapshot {
            name: "protect-fragments".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "drop-tcp".into(),
                protocols: vec!["tcp".into()],
                action: "discard".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
        &[],
        "protect-fragments",
        "",
    )
    .expect("fragment lo0 filter compiles");
    let src = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let fragment_extra = || TermMatchExtra {
        is_fragment: true,
        l4_present: false,
        native_fragment_sentinel: true,
        ..Default::default()
    };

    for (label, protocol, expected) in [
        (
            "unresolved-native-255",
            crate::session::SHIM_PROTO_FRAGMENT_NO_L4,
            FilterAction::Accept,
        ),
        (
            "decapped-tcp",
            crate::ip_proto::PROTO_TCP,
            FilterAction::Discard,
        ),
        (
            "decapped-udp",
            crate::ip_proto::PROTO_UDP,
            FilterAction::Accept,
        ),
    ] {
        let result =
            evaluate_lo0_filter(&state, false, src, dst, protocol, 0, 0, 0, fragment_extra());
        assert_eq!(result.action, expected, "#10676 lo0 {label} protocol");
    }
}

#[test]
fn dscp_match_in_term() {
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "dscp-filter".into(),
            family: "inet".into(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "match-ef".into(),
                    dscp_values: vec![46],
                    action: "accept".into(),
                    dscp_rewrite: None,
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "deny-rest".into(),
                    action: "discard".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
        &[],
    );
    // DSCP 46 (EF) matches
    let result = evaluate_filter(
        &state,
        "inet:dscp-filter",
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_UDP,
        1234,
        5060,
        46,
        TermMatchExtra::default(),
    );
    assert_eq!(result.action, FilterAction::Accept);

    // DSCP 0 doesn't match first term, falls through to deny
    let result = evaluate_filter(
        &state,
        "inet:dscp-filter",
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_UDP,
        1234,
        5060,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(result.action, FilterAction::Discard);
}

#[test]
fn input_dscp_filter_ifindexes_changed_detects_cached_action_change() {
    let iface = crate::InterfaceSnapshot {
        name: "reth1.0".into(),
        ifindex: 10,
        filter_input_v4: "dscp-filter".into(),
        ..Default::default()
    };
    let old = make_filter_state_with_interfaces(
        &[FirewallFilterSnapshot {
            name: "dscp-filter".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "dscp-term".into(),
                dscp_values: vec![0],
                action: "accept".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        std::slice::from_ref(&iface),
    );
    let new = make_filter_state_with_interfaces(
        &[FirewallFilterSnapshot {
            name: "dscp-filter".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "dscp-term".into(),
                dscp_values: vec![46],
                action: "discard".into(),
                log: true,
                syslog: false,
                reject_message_type: String::new(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[iface],
    );

    assert_changed_input_ifindexes(input_dscp_filter_ifindexes_changed(&old, &new), &[10], &[]);
}

#[test]
fn input_dscp_filter_ifindexes_changed_ignores_unchanged_filter() {
    let iface = crate::InterfaceSnapshot {
        name: "reth1.0".into(),
        ifindex: 10,
        filter_input_v4: "dscp-filter".into(),
        ..Default::default()
    };
    let filter = FirewallFilterSnapshot {
        name: "dscp-filter".into(),
        family: "inet".into(),
        terms: vec![FirewallTermSnapshot {
            name: "dscp-term".into(),
            dscp_values: vec![46],
            action: "discard".into(),
            log: true,
            syslog: false,
            reject_message_type: String::new(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let old = make_filter_state_with_interfaces(
        std::slice::from_ref(&filter),
        std::slice::from_ref(&iface),
    );
    let new = make_filter_state_with_interfaces(&[filter], &[iface]);

    assert_changed_input_ifindexes(input_dscp_filter_ifindexes_changed(&old, &new), &[], &[]);
}

#[test]
fn input_dscp_filter_ifindexes_changed_ignores_positional_filter_id_change() {
    let iface = crate::InterfaceSnapshot {
        name: "reth1.0".into(),
        ifindex: 10,
        filter_input_v4: "dscp-filter".into(),
        ..Default::default()
    };
    let unrelated = FirewallFilterSnapshot {
        name: "unrelated".into(),
        family: "inet".into(),
        terms: vec![FirewallTermSnapshot {
            name: "accept".into(),
            action: "accept".into(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let dscp_filter = FirewallFilterSnapshot {
        name: "dscp-filter".into(),
        family: "inet".into(),
        terms: vec![FirewallTermSnapshot {
            name: "dscp-term".into(),
            dscp_values: vec![46],
            action: "discard".into(),
            log: true,
            syslog: false,
            reject_message_type: String::new(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let old = make_filter_state_with_interfaces(
        &[unrelated.clone(), dscp_filter.clone()],
        std::slice::from_ref(&iface),
    );
    let new = make_filter_state_with_interfaces(&[dscp_filter, unrelated], &[iface]);

    assert_ne!(
        old.iface_filter_v4_fast.get(&10).unwrap().id,
        new.iface_filter_v4_fast.get(&10).unwrap().id,
        "test setup must shift the compiler-positional filter id"
    );
    assert_changed_input_ifindexes(input_dscp_filter_ifindexes_changed(&old, &new), &[], &[]);
}

#[test]
fn input_dscp_filter_ifindexes_changed_detects_three_color_shape_change() {
    let iface = crate::InterfaceSnapshot {
        name: "reth1.0".into(),
        ifindex: 10,
        filter_input_v4: "dscp-filter".into(),
        ..Default::default()
    };
    let filters = [FirewallFilterSnapshot {
        name: "dscp-filter".into(),
        family: "inet".into(),
        terms: vec![FirewallTermSnapshot {
            name: "dscp-term".into(),
            dscp_values: vec![46],
            action: "accept".into(),
            policer: "stable-pol".into(),
            ..Default::default()
        }],
        ..Default::default()
    }];
    let original = [ThreeColorPolicerSnapshot {
        name: "stable-pol".into(),
        mode: "single-rate".into(),
        color_blind: true,
        committed_rate_bytes_per_sec: 1,
        committed_burst_bytes: 100,
        peak_or_excess_burst_bytes: 50,
        then_action: "discard".into(),
        ..Default::default()
    }];
    let changed = [ThreeColorPolicerSnapshot {
        committed_burst_bytes: 200,
        ..original[0].clone()
    }];

    let old = parse_filter_state_with_three_color(
        &filters,
        &[],
        &original,
        std::slice::from_ref(&iface),
        "",
        "",
    )
    .expect("filter state compiles");
    let new = parse_filter_state_with_three_color_preserving(
        &filters,
        &[],
        &changed,
        &[iface],
        "",
        "",
        Some(&old),
    )
    .expect("filter state compiles");

    assert!(
        !std::sync::Arc::ptr_eq(
            old.iface_filter_v4_fast.get(&10).unwrap().terms[0]
                .three_color_policer
                .as_ref()
                .unwrap(),
            new.iface_filter_v4_fast.get(&10).unwrap().terms[0]
                .three_color_policer
                .as_ref()
                .unwrap(),
        ),
        "test setup must create a new runtime for the changed policer shape"
    );
    assert_changed_input_ifindexes(input_dscp_filter_ifindexes_changed(&old, &new), &[10], &[]);
}

// DSCP- and per-packet-L4-sensitive interface filter add/remove must report
// only the affected ifindex. Same-ifindex and positional-ID tests cover
// content, identity, and cached-runtime changes.

#[test]
fn input_dscp_filter_ifindexes_changed_detects_filter_added_to_interface() {
    let iface = crate::InterfaceSnapshot {
        name: "reth1.0".into(),
        ifindex: 10,
        filter_input_v4: "dscp-filter".into(),
        ..Default::default()
    };
    let filter = FirewallFilterSnapshot {
        name: "dscp-filter".into(),
        family: "inet".into(),
        terms: vec![FirewallTermSnapshot {
            name: "dscp-term".into(),
            dscp_values: vec![46],
            action: "discard".into(),
            log: true,
            syslog: false,
            reject_message_type: String::new(),
            ..Default::default()
        }],
        ..Default::default()
    };

    // `old` has no DSCP-sensitive filter bound to ifindex 10.
    let bare_iface = crate::InterfaceSnapshot {
        name: "reth1.0".into(),
        ifindex: 10,
        ..Default::default()
    };
    let old = make_filter_state_with_interfaces(&[], std::slice::from_ref(&bare_iface));
    // `new` adds the DSCP-sensitive filter on ifindex 10.
    let new = make_filter_state_with_interfaces(&[filter], &[iface]);

    assert_changed_input_ifindexes(input_dscp_filter_ifindexes_changed(&old, &new), &[10], &[]);
}

#[test]
fn input_dscp_filter_ifindexes_changed_detects_filter_removed_from_interface() {
    let iface = crate::InterfaceSnapshot {
        name: "reth1.0".into(),
        ifindex: 10,
        filter_input_v4: "dscp-filter".into(),
        ..Default::default()
    };
    let filter = FirewallFilterSnapshot {
        name: "dscp-filter".into(),
        family: "inet".into(),
        terms: vec![FirewallTermSnapshot {
            name: "dscp-term".into(),
            dscp_values: vec![46],
            action: "discard".into(),
            log: true,
            syslog: false,
            reject_message_type: String::new(),
            ..Default::default()
        }],
        ..Default::default()
    };

    // `old` has the DSCP-sensitive filter bound to ifindex 10.
    let old = make_filter_state_with_interfaces(
        std::slice::from_ref(&filter),
        std::slice::from_ref(&iface),
    );
    // `new` removes the DSCP-sensitive filter from ifindex 10.
    let bare_iface = crate::InterfaceSnapshot {
        name: "reth1.0".into(),
        ifindex: 10,
        ..Default::default()
    };
    let new = make_filter_state_with_interfaces(&[], &[bare_iface]);

    assert_changed_input_ifindexes(input_dscp_filter_ifindexes_changed(&old, &new), &[10], &[]);
}

#[test]
fn input_dscp_filter_ifindexes_changed_ignores_counter_only_edit_16889() {
    let iface = crate::InterfaceSnapshot {
        name: "reth1.0".into(),
        ifindex: 10,
        filter_input_v4: "dscp-filter".into(),
        ..Default::default()
    };
    let filter = |count: &str| FirewallFilterSnapshot {
        name: "dscp-filter".into(),
        family: "inet".into(),
        terms: vec![FirewallTermSnapshot {
            name: "dscp-term".into(),
            dscp_values: vec![46],
            action: "accept".into(),
            count: count.into(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let old =
        make_filter_state_with_interfaces(&[filter("counter-old")], std::slice::from_ref(&iface));
    let new = make_filter_state_with_interfaces(&[filter("counter-new")], &[iface]);

    assert_changed_input_ifindexes(input_dscp_filter_ifindexes_changed(&old, &new), &[], &[]);
}

#[test]
fn input_dscp_filter_ifindexes_changed_ignores_per_packet_term_edit_16889() {
    let iface = crate::InterfaceSnapshot {
        name: "reth1.0".into(),
        ifindex: 10,
        filter_input_v4: "dscp-filter".into(),
        ..Default::default()
    };
    let filter = |dscp| FirewallFilterSnapshot {
        name: "dscp-filter".into(),
        family: "inet".into(),
        terms: vec![FirewallTermSnapshot {
            name: "dscp-term".into(),
            dscp_values: vec![dscp],
            action: "accept".into(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let old = make_filter_state_with_interfaces(&[filter(0)], std::slice::from_ref(&iface));
    let new = make_filter_state_with_interfaces(&[filter(46)], &[iface]);

    assert_changed_input_ifindexes(input_dscp_filter_ifindexes_changed(&old, &new), &[], &[]);
}

#[test]
fn input_dscp_filter_ifindexes_changed_detects_cached_effect_in_added_term_16889() {
    let iface = crate::InterfaceSnapshot {
        name: "reth1.0".into(),
        ifindex: 10,
        filter_input_v4: "dscp-filter".into(),
        ..Default::default()
    };
    let term = |name: &str, dscp, forwarding_class: &str| FirewallTermSnapshot {
        name: name.into(),
        dscp_values: vec![dscp],
        action: "accept".into(),
        forwarding_class: forwarding_class.into(),
        ..Default::default()
    };
    let filter = |terms| FirewallFilterSnapshot {
        name: "dscp-filter".into(),
        family: "inet".into(),
        terms,
        ..Default::default()
    };
    let old = make_filter_state_with_interfaces(
        &[filter(vec![term("existing", 0, "best-effort")])],
        std::slice::from_ref(&iface),
    );
    let new = make_filter_state_with_interfaces(
        &[filter(vec![
            term("existing", 0, "best-effort"),
            term("added", 46, "expedited"),
        ])],
        &[iface],
    );
    assert!(
        old.iface_filter_v4_fast[&10].affects_tx_selection
            && new.iface_filter_v4_fast[&10].affects_tx_selection
    );

    assert_changed_input_ifindexes(input_dscp_filter_ifindexes_changed(&old, &new), &[10], &[]);
}

#[test]
fn input_dscp_filter_ifindexes_changed_tracks_pbr_routing_instance_16889() {
    let iface = crate::InterfaceSnapshot {
        name: "reth1.0".into(),
        ifindex: 10,
        filter_input_v4: "dscp-filter".into(),
        ..Default::default()
    };
    let filter = |routing_instance: &str| FirewallFilterSnapshot {
        name: "dscp-filter".into(),
        family: "inet".into(),
        terms: vec![FirewallTermSnapshot {
            name: "pbr-term".into(),
            dscp_values: vec![46],
            routing_instance: routing_instance.into(),
            action: "accept".into(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let old = make_filter_state_with_interfaces(&[filter("blue")], std::slice::from_ref(&iface));
    let new = make_filter_state_with_interfaces(&[filter("red")], &[iface]);

    assert_changed_input_ifindexes(input_dscp_filter_ifindexes_changed(&old, &new), &[10], &[]);
}

#[test]
fn input_dscp_filter_ifindexes_changed_scopes_to_changed_interface_16889() {
    let changed_iface = crate::InterfaceSnapshot {
        name: "reth1.0".into(),
        ifindex: 10,
        filter_input_v4: "changed-filter".into(),
        ..Default::default()
    };
    let stable_iface = crate::InterfaceSnapshot {
        name: "reth2.0".into(),
        ifindex: 11,
        filter_input_v4: "stable-filter".into(),
        ..Default::default()
    };
    let filter = |name: &str, action: &str| FirewallFilterSnapshot {
        name: name.into(),
        family: "inet".into(),
        terms: vec![FirewallTermSnapshot {
            name: "dscp-term".into(),
            dscp_values: vec![46],
            action: action.into(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let interfaces = [changed_iface, stable_iface];
    let old = make_filter_state_with_interfaces(
        &[
            filter("changed-filter", "accept"),
            filter("stable-filter", "accept"),
        ],
        &interfaces,
    );
    let new = make_filter_state_with_interfaces(
        &[
            filter("changed-filter", "discard"),
            filter("stable-filter", "accept"),
        ],
        &interfaces,
    );

    assert_changed_input_ifindexes(input_dscp_filter_ifindexes_changed(&old, &new), &[10], &[]);
}

#[test]
fn input_per_packet_l4_filter_ifindexes_changed_tracks_one_interface_16889() {
    let changed_iface = crate::InterfaceSnapshot {
        name: "reth1.0".into(),
        ifindex: 10,
        filter_input_v4: "changed-filter".into(),
        ..Default::default()
    };
    let stable_iface = crate::InterfaceSnapshot {
        name: "reth2.0".into(),
        ifindex: 11,
        filter_input_v4: "stable-filter".into(),
        ..Default::default()
    };
    let filter = |name: &str, action: &str| FirewallFilterSnapshot {
        name: name.into(),
        family: "inet".into(),
        terms: vec![FirewallTermSnapshot {
            name: "syn-term".into(),
            tcp_flags: Some(0x02),
            action: action.into(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let interfaces = [changed_iface, stable_iface];
    let old = make_filter_state_with_interfaces(
        &[
            filter("changed-filter", "accept"),
            filter("stable-filter", "accept"),
        ],
        &interfaces,
    );
    let new = make_filter_state_with_interfaces(
        &[
            filter("changed-filter", "discard"),
            filter("stable-filter", "accept"),
        ],
        &interfaces,
    );

    assert_changed_input_ifindexes(
        input_per_packet_l4_filter_ifindexes_changed(&old, &new),
        &[10],
        &[],
    );
}

// #11330: local-delivery sessions only need republishing when the lo0 filter's
// match/action semantics change. These helpers build the real compiler output,
// so independently parsed states have fresh Filter Arcs and compiler IDs.
fn make_lo0_filter_state(
    filters: &[FirewallFilterSnapshot],
    lo0_v4: &str,
    lo0_v6: &str,
) -> FilterState {
    parse_filter_state(filters, &[], &[], lo0_v4, lo0_v6).expect("lo0 filter state compiles")
}

fn lo0_test_filter(name: &str, family: &str, action: &str) -> FirewallFilterSnapshot {
    FirewallFilterSnapshot {
        name: name.into(),
        family: family.into(),
        terms: vec![FirewallTermSnapshot {
            name: "term".into(),
            action: action.into(),
            ..Default::default()
        }],
        ..Default::default()
    }
}

#[test]
fn lo0_filter_families_changed_ignores_fresh_identical_filters_and_positional_ids_11330() {
    let v4 = lo0_test_filter("protect-v4", "inet", "accept");
    let v6 = lo0_test_filter("protect-v6", "inet6", "accept");
    let unrelated = lo0_test_filter("unrelated", "inet", "accept");

    // Reordering changes both lo0 filters' compiler-positional IDs, while their
    // independently compiled filter contents remain semantically identical.
    let old = make_lo0_filter_state(
        &[v4.clone(), v6.clone(), unrelated.clone()],
        "protect-v4",
        "protect-v6",
    );
    let new = make_lo0_filter_state(&[unrelated, v4, v6], "protect-v4", "protect-v6");

    assert_ne!(
        old.lo0_filter_v4_fast.as_ref().unwrap().id,
        new.lo0_filter_v4_fast.as_ref().unwrap().id,
        "test setup must shift the inet lo0 filter ID"
    );
    assert_ne!(
        old.lo0_filter_v6_fast.as_ref().unwrap().id,
        new.lo0_filter_v6_fast.as_ref().unwrap().id,
        "test setup must shift the inet6 lo0 filter ID"
    );
    assert!(
        !std::sync::Arc::ptr_eq(
            old.lo0_filter_v4_fast.as_ref().unwrap(),
            new.lo0_filter_v4_fast.as_ref().unwrap()
        ),
        "test setup must compile a fresh inet lo0 filter"
    );
    assert!(
        !std::sync::Arc::ptr_eq(
            old.lo0_filter_v6_fast.as_ref().unwrap(),
            new.lo0_filter_v6_fast.as_ref().unwrap()
        ),
        "test setup must compile a fresh inet6 lo0 filter"
    );
    assert_eq!(lo0_filter_families_changed(&old, &new), (false, false));
}

#[test]
fn lo0_filter_families_changed_detects_semantic_content_changes_11330() {
    let v4 = lo0_test_filter("protect-v4", "inet", "accept");
    let v6 = lo0_test_filter("protect-v6", "inet6", "accept");
    let changed_v4 = lo0_test_filter("protect-v4", "inet", "discard");
    let changed_v6 = lo0_test_filter("protect-v6", "inet6", "discard");
    let old = make_lo0_filter_state(&[v4.clone(), v6.clone()], "protect-v4", "protect-v6");
    let v4_changed = make_lo0_filter_state(&[changed_v4, v6.clone()], "protect-v4", "protect-v6");
    let v6_changed = make_lo0_filter_state(&[v4, changed_v6], "protect-v4", "protect-v6");

    assert_eq!(
        lo0_filter_families_changed(&old, &v4_changed),
        (true, false),
        "inet semantic changes must be reported independently"
    );
    assert_eq!(
        lo0_filter_families_changed(&old, &v6_changed),
        (false, true),
        "inet6 semantic changes must be reported independently"
    );
}

#[test]
fn lo0_filter_families_changed_detects_presence_transitions_11330() {
    let absent = make_lo0_filter_state(&[], "", "");
    let present_v4 = make_lo0_filter_state(
        &[lo0_test_filter("protect-v4", "inet", "accept")],
        "protect-v4",
        "",
    );
    let present_v6 = make_lo0_filter_state(
        &[lo0_test_filter("protect-v6", "inet6", "accept")],
        "",
        "protect-v6",
    );

    assert_eq!(
        lo0_filter_families_changed(&absent, &present_v4),
        (true, false)
    );
    assert_eq!(
        lo0_filter_families_changed(&present_v4, &absent),
        (true, false)
    );
    assert_eq!(
        lo0_filter_families_changed(&absent, &present_v6),
        (false, true)
    );
    assert_eq!(
        lo0_filter_families_changed(&present_v6, &absent),
        (false, true)
    );
    assert_eq!(
        lo0_filter_families_changed(&absent, &absent),
        (false, false),
        "None/None in both families is unchanged"
    );
}

// ============================================================
// #1725 — engine evaluation coverage gaps
//
// filter/tests.rs already covers most of eval.rs / tx_selection.rs /
// cache_sensitive.rs. The tests below fill the nine genuinely-uncovered
// behaviors identified in docs/pr/1725-filter-engine-tests/plan.md:
// Reject via the plain evaluate_filter path; missing-filter / empty-filter
// default; address-family mismatch default; IPv6 baseline evaluate / lo0 /
// interface-input paths; baseline counter increment; the non-routing
// (PBR-reject) variant; the FilterState-keyed tx_selection wrappers; the
// thin accessor predicates; and cached-vs-runtime baseline parity.
// ============================================================

// --- Gap 1: FilterAction::Reject(RejectMessage::ADMIN_PROHIBITED) through the plain evaluate_filter path ---
#[test]
fn evaluate_filter_returns_reject_action() {
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "reject-filter".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "reject-telnet".into(),
                protocols: vec!["tcp".into()],
                destination_ports: vec!["23".into()],
                action: "reject".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
    );
    let result = evaluate_filter(
        &state,
        "inet:reject-filter",
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_TCP,
        40000,
        23,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(result.action, FilterAction::Reject(RejectMessage::ADMIN_PROHIBITED));
}

// --- Gap 2: missing filter key + empty filter both fall through to Accept ---
#[test]
fn evaluate_filter_missing_key_returns_default_accept() {
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "present".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "deny-all".into(),
                action: "discard".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
    );
    // A key that was never compiled must return the implicit Accept default,
    // never panic and never reach into an unrelated filter.
    let result = evaluate_filter(
        &state,
        "inet:does-not-exist",
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_TCP,
        1234,
        80,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(result.action, FilterAction::Accept);
    assert_eq!(result, FilterResult::default());
}

#[test]
fn evaluate_filter_empty_filter_returns_default_accept() {
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "empty".into(),
            family: "inet".into(),
            terms: vec![],
            ..Default::default()
        }],
        &[],
    );
    let result = evaluate_filter(
        &state,
        "inet:empty",
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_TCP,
        1234,
        80,
        0,
        TermMatchExtra::default(),
    );
    // A compiled-but-empty filter must fall through to the full default,
    // distinguishable from the missing-key path: the filter exists with zero
    // terms, so a compiler bug that dropped empty filters would also surface
    // here.
    assert_eq!(result, FilterResult::default());
    let filter = state
        .filters
        .get("inet:empty")
        .expect("empty filter compiled");
    assert!(filter.terms.is_empty());
}

// --- Gap 3: address-family mismatch (V4 src + V6 dst) takes the default arm ---
#[test]
fn evaluate_filter_mixed_address_family_returns_default_accept() {
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "deny-all".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "deny".into(),
                action: "discard".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
    );
    // A V4 source with a V6 destination hits the `_ => default` arm in
    // evaluate_filter_ref_counted rather than matching the discard term.
    let result = evaluate_filter(
        &state,
        "inet:deny-all",
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V6("2001:db8::2".parse().unwrap()),
        PROTO_TCP,
        1234,
        80,
        0,
        TermMatchExtra::default(),
    );
    // The default arm must produce the full default result, not just an Accept
    // action with leftover rewrite/routing/forwarding-class fields.
    assert_eq!(result, FilterResult::default());
}

// --- Gap 4: IPv6 baseline evaluate_filter / lo0 / interface-input paths ---
#[test]
fn evaluate_filter_ipv6_matches_term() {
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "v6-filter".into(),
            family: "inet6".into(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "deny-from-doc".into(),
                    source_addresses: vec!["2001:db8::/32".into()],
                    action: "discard".into(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "allow-rest".into(),
                    action: "accept".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
        &[],
    );
    // In-prefix source matches the discard term.
    let denied = evaluate_filter(
        &state,
        "inet6:v6-filter",
        IpAddr::V6("2001:db8::100".parse().unwrap()),
        IpAddr::V6("2001:db8::200".parse().unwrap()),
        PROTO_TCP,
        40000,
        443,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(denied.action, FilterAction::Discard);
    // Out-of-prefix source falls through to the accept term.
    let allowed = evaluate_filter(
        &state,
        "inet6:v6-filter",
        IpAddr::V6("2001:db9::1".parse().unwrap()),
        IpAddr::V6("2001:db8::200".parse().unwrap()),
        PROTO_TCP,
        40000,
        443,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(allowed.action, FilterAction::Accept);
}

#[test]
fn evaluate_lo0_filter_ipv6_path() {
    let state = parse_filter_state(
        &[FirewallFilterSnapshot {
            name: "protect-RE-v6".into(),
            family: "inet6".into(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "allow-ssh".into(),
                    protocols: vec!["tcp".into()],
                    destination_ports: vec!["22".into()],
                    action: "accept".into(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "deny-rest".into(),
                    action: "discard".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
        &[],
        &[],
        "",
        "protect-RE-v6",
    )
    .expect("filter state compiles");
    let accepted = evaluate_lo0_filter(
        &state,
        true,
        IpAddr::V6("2001:db8::1".parse().unwrap()),
        IpAddr::V6("2001:db8::2".parse().unwrap()),
        PROTO_TCP,
        40000,
        22,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(accepted.action, FilterAction::Accept);
    let discarded = evaluate_lo0_filter(
        &state,
        true,
        IpAddr::V6("2001:db8::1".parse().unwrap()),
        IpAddr::V6("2001:db8::2".parse().unwrap()),
        PROTO_TCP,
        40000,
        80,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(discarded.action, FilterAction::Discard);
}

#[test]
fn evaluate_interface_filter_ipv6_input_path() {
    let ifaces = vec![crate::InterfaceSnapshot {
        name: "reth0.80".into(),
        ifindex: 9,
        filter_input_v6: "edge-in-v6".into(),
        ..Default::default()
    }];
    let state = parse_filter_state(
        &[FirewallFilterSnapshot {
            name: "edge-in-v6".into(),
            family: "inet6".into(),
            terms: vec![FirewallTermSnapshot {
                name: "deny-web".into(),
                protocols: vec!["tcp".into()],
                destination_ports: vec!["443".into()],
                action: "discard".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
        &ifaces,
        "",
        "",
    )
    .expect("filter state compiles");
    let result = evaluate_interface_filter(
        &state,
        9,
        true,
        IpAddr::V6("2001:db8::10".parse().unwrap()),
        IpAddr::V6("2001:db8::200".parse().unwrap()),
        PROTO_TCP,
        49152,
        443,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(result.action, FilterAction::Discard);
}

// --- Gap 5: baseline evaluate_filter_counted hit-counter increment (v4 + v6) ---
#[test]
fn evaluate_filter_counted_increments_term_counter() {
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "counted".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "count-web".into(),
                protocols: vec!["tcp".into()],
                destination_ports: vec!["80".into()],
                action: "accept".into(),
                count: "web-hits".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
    );
    let result = evaluate_filter_counted(
        &state,
        "inet:counted",
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_TCP,
        40000,
        80,
        0,
        TermMatchExtra::default(),
        1400,
    );
    assert_eq!(result.action, FilterAction::Accept);
    let filter = state.filters.get("inet:counted").expect("counted filter");
    let term = filter.terms.first().expect("first term");
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(term.counter.packets(), 1);
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(term.counter.bytes(), 1400);

    // A non-matching packet (wrong port) must not bump the counter.
    let miss = evaluate_filter_counted(
        &state,
        "inet:counted",
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_TCP,
        40000,
        443,
        0,
        TermMatchExtra::default(),
        1400,
    );
    assert_eq!(miss.action, FilterAction::Accept);
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(term.counter.packets(), 1);
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(term.counter.bytes(), 1400);
    // #14656: counters are coalesced per-thread in every build; flush before asserting.
}

#[test]
fn evaluate_filter_counted_increments_term_counter_ipv6() {
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "counted6".into(),
            family: "inet6".into(),
            terms: vec![FirewallTermSnapshot {
                name: "count-web".into(),
                protocols: vec!["tcp".into()],
                destination_ports: vec!["80".into()],
                action: "accept".into(),
                count: "web-hits-v6".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
    );
    let result = evaluate_filter_counted(
        &state,
        "inet6:counted6",
        IpAddr::V6("2001:db8::1".parse().unwrap()),
        IpAddr::V6("2001:db8::2".parse().unwrap()),
        PROTO_TCP,
        40000,
        80,
        0,
        TermMatchExtra::default(),
        1500,
    );
    assert_eq!(result.action, FilterAction::Accept);
    let filter = state.filters.get("inet6:counted6").expect("counted filter");
    let term = filter.terms.first().expect("first term");
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(term.counter.packets(), 1);
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(term.counter.bytes(), 1500);
    // #14656: counters are coalesced per-thread in every build; flush before asserting.
}

// --- Gap 6: evaluate_interface_filter_non_routing_counted PBR-reject behavior ---
#[test]
fn interface_filter_non_routing_counted_defers_pbr_term() {
    let ifaces = vec![crate::InterfaceSnapshot {
        name: "reth1.0".into(),
        ifindex: 12,
        filter_input_v4: "mixed-pbr".into(),
        ..Default::default()
    }];
    let state = parse_filter_state(
        &[FirewallFilterSnapshot {
            name: "mixed-pbr".into(),
            family: "inet".into(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "route-to-blue".into(),
                    protocols: vec!["tcp".into()],
                    destination_ports: vec!["5201".into()],
                    action: "accept".into(),
                    count: "pbr-hits".into(),
                    routing_instance: "blue".into(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "plain-deny".into(),
                    protocols: vec!["udp".into()],
                    destination_ports: vec!["53".into()],
                    action: "discard".into(),
                    count: "dns-hits".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
        &[],
        &ifaces,
        "",
        "",
    )
    .expect("filter state compiles");

    // A packet that matches the routing-instance term must short-circuit to
    // the default (route-lookup wins) and must NOT increment that term's
    // counter — the non-routing evaluator returns before recording.
    let pbr = evaluate_interface_filter_non_routing_counted(
        &state,
        12,
        false,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_TCP,
        40000,
        5201,
        0,
        TermMatchExtra::default(),
        1400,
        NonRoutingCountPolicy::Always,
        None,
    );
    assert_eq!(pbr.action, FilterAction::Accept);
    // #5444: FilterResult.routing_instance is Option<Arc<str>>; the non-routing
    // evaluator resets it to None (it defers PBR to the routing-instance eval).
    assert!(pbr.routing_instance.is_none());
    let filter = state.iface_filter_v4_fast.get(&12).expect("input filter");
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(filter.terms[0].counter.packets(), 0);

    // A packet matching the plain (non-routing) term gets its action and a
    // counter bump as normal.
    let plain = evaluate_interface_filter_non_routing_counted(
        &state,
        12,
        false,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_UDP,
        40000,
        53,
        0,
        TermMatchExtra::default(),
        500,
        NonRoutingCountPolicy::Always,
        None,
    );
    assert_eq!(plain.action, FilterAction::Discard);
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(filter.terms[1].counter.packets(), 1);
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(filter.terms[1].counter.bytes(), 500);
    // #14656: counters are coalesced per-thread in every build; flush before asserting.
}

// --- Gap 7: FilterState-keyed tx_selection dispatch wrappers ---
#[test]
fn interface_filter_tx_selection_wrappers_dispatch_and_default() {
    let ifaces = vec![crate::InterfaceSnapshot {
        name: "reth0.80".into(),
        ifindex: 7,
        filter_input_v4: "tx-in".into(),
        filter_output_v4: "tx-out".into(),
        ..Default::default()
    }];
    let state = parse_filter_state(
        &[
            FirewallFilterSnapshot {
                name: "tx-in".into(),
                family: "inet".into(),
                terms: vec![FirewallTermSnapshot {
                    name: "classify-in".into(),
                    protocols: vec!["tcp".into()],
                    destination_ports: vec!["5201".into()],
                    action: "accept".into(),
                    forwarding_class: "iperf-a".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            FirewallFilterSnapshot {
                name: "tx-out".into(),
                family: "inet".into(),
                terms: vec![FirewallTermSnapshot {
                    name: "classify-out".into(),
                    protocols: vec!["tcp".into()],
                    destination_ports: vec!["5202".into()],
                    action: "accept".into(),
                    forwarding_class: "iperf-b".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        &[],
        &ifaces,
        "",
        "",
    )
    .expect("filter state compiles");

    let input = evaluate_interface_filter_tx_selection_counted(
        &state,
        7,
        false,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_TCP,
        40000,
        5201,
        0,
        TermMatchExtra::default(),
        1400,
    );
    assert_eq!(input.action, FilterAction::Accept);
    assert_eq!(input.forwarding_class, Some("iperf-a"));

    let output = evaluate_interface_output_filter_tx_selection_counted(
        &state,
        7,
        false,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_TCP,
        40000,
        5202,
        0,
        TermMatchExtra::default(),
        1400,
    );
    assert_eq!(output.action, FilterAction::Accept);
    assert_eq!(output.forwarding_class, Some("iperf-b"));

    // No filter bound to an unrelated ifindex returns the default.
    let none_in = evaluate_interface_filter_tx_selection_counted(
        &state,
        99,
        false,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_TCP,
        40000,
        5201,
        0,
        TermMatchExtra::default(),
        1400,
    );
    assert_eq!(none_in.action, FilterAction::Accept);
    assert_eq!(none_in.forwarding_class, None);
}

// --- Gap 8: thin accessor predicates (grouped, table-driven) ---
#[test]
fn thin_accessor_predicates() {
    // Two separate input ifindices so the TX-selection and DSCP-match
    // accessors are cross-checked: ifindex 21 is TX-selection-only (a
    // forwarding-class term, no DSCP match), ifindex 22 is DSCP-only (a DSCP
    // match, no forwarding class). An accessor that consulted the wrong set
    // (aliasing bug) would flip on one of the cross-negative assertions
    // below. ifindex 23 carries a DSCP-match output filter.
    let ifaces = vec![
        crate::InterfaceSnapshot {
            name: "reth1.0".into(),
            ifindex: 21,
            filter_input_v4: "tx-only-in".into(),
            ..Default::default()
        },
        crate::InterfaceSnapshot {
            name: "reth1.1".into(),
            ifindex: 22,
            filter_input_v4: "dscp-only-in".into(),
            ..Default::default()
        },
        crate::InterfaceSnapshot {
            name: "reth1.2".into(),
            ifindex: 23,
            filter_output_v4: "dscp-out".into(),
            ..Default::default()
        },
    ];
    let state = parse_filter_state(
        &[
            FirewallFilterSnapshot {
                name: "tx-only-in".into(),
                family: "inet".into(),
                terms: vec![FirewallTermSnapshot {
                    name: "classify".into(),
                    protocols: vec!["tcp".into()],
                    action: "accept".into(),
                    forwarding_class: "iperf-a".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            FirewallFilterSnapshot {
                name: "dscp-only-in".into(),
                family: "inet".into(),
                terms: vec![FirewallTermSnapshot {
                    name: "match-ef".into(),
                    dscp_values: vec![46],
                    action: "accept".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            FirewallFilterSnapshot {
                name: "dscp-out".into(),
                family: "inet".into(),
                terms: vec![FirewallTermSnapshot {
                    name: "match-ef".into(),
                    dscp_values: vec![46],
                    action: "accept".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        &[],
        &ifaces,
        "",
        "",
    )
    .expect("filter state compiles");

    // #6236 PR-1: the per-ifindex `interface_filter_affects_tx_selection`
    // helper and its dead `iface_filter_v*_affects_tx_selection` sets are
    // removed. The retained family-wide aggregate carries the same fact: an
    // inet input filter affects TX selection (v4), none does for inet6.
    assert!(filter_state_has_input_tx_selection(&state, false));
    assert!(!filter_state_has_input_tx_selection(&state, true));

    // DSCP-match accessor reads the DSCP set, NOT the TX-selection set:
    // true on the DSCP-only ifindex, false on the TX-only ifindex.
    assert!(interface_input_filter_has_dscp_match(&state, 22, false));
    assert!(!interface_input_filter_has_dscp_match(&state, 21, false));
    assert!(!interface_input_filter_has_dscp_match(&state, 22, true));
    assert!(interface_output_filter_has_dscp_match(&state, 23, false));
    assert!(!interface_output_filter_has_dscp_match(&state, 23, true));
    // No filter bound to an unrelated ifindex.
    assert!(!interface_input_filter_has_dscp_match(&state, 99, false));
    assert!(!state.iface_filter_v4_fast.contains_key(&99));
}

// --- Gap 8b: a DSCP-match-only filter does not imply TX selection ---
#[test]
fn dscp_only_filter_does_not_imply_tx_selection() {
    // #6350 (#6236 PR-1 follow-up): the `thin_accessor_predicates` rewrite
    // deleted the per-ifindex `!interface_filter_affects_tx_selection(&state,
    // 22, false)` negative when the dead helper was removed. Restore that
    // guarantee at the retained family-wide accessor: a filter whose ONLY
    // modifier is a DSCP *match* (`from dscp`) — NO forwarding-class
    // classification, NO `then dscp` rewrite, NO counter / log /
    // three-color-policer / terminal action — must NOT flip the input
    // tx-selection aggregate. `affects_tx_selection` keys strictly on
    // forwarding-class or dscp_rewrite (compiler.rs), so a from-dscp match
    // sets `has_dscp_match_terms` but leaves tx-selection untouched. Make it
    // the ONLY input filter so the family-wide aggregate reflects it alone.
    let ifaces = vec![crate::InterfaceSnapshot {
        name: "reth1.0".into(),
        ifindex: 41,
        filter_input_v4: "dscp-only-in".into(),
        ..Default::default()
    }];
    let state = parse_filter_state(
        &[FirewallFilterSnapshot {
            name: "dscp-only-in".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "match-ef".into(),
                dscp_values: vec![46],
                action: "accept".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
        &ifaces,
        "",
        "",
    )
    .expect("filter state compiles");

    // The DSCP-only input filter must NOT imply tx-selection for either
    // family. If the compiler ever mis-classified a DSCP-bearing filter as
    // tx-selecting (e.g. keying `affects_tx_selection` on dscp_match_enabled),
    // the v4 assertion goes RED.
    assert!(
        !filter_state_has_input_tx_selection(&state, false),
        "a DSCP-match-only input filter must not imply v4 tx-selection"
    );
    assert!(
        !filter_state_has_input_tx_selection(&state, true),
        "no inet6 input filter is present"
    );
    // Sanity: the filter IS bound and IS a DSCP-match filter, proving the
    // negatives above are about tx-selection classification, not a missing
    // filter bind that would trivially make every accessor false.
    assert!(interface_input_filter_has_dscp_match(&state, 41, false));
    assert_eq!(
        state.iface_filter_v4_fast.get(&41).map(|f| f.name.as_str()),
        Some("dscp-only-in")
    );
}

// --- Gap 9: cached-vs-runtime baseline parity for a plain (no-policer) term ---
#[test]
fn cached_and_runtime_tx_selection_agree_on_plain_term() {
    let ifaces = vec![crate::InterfaceSnapshot {
        name: "reth0.80".into(),
        ifindex: 30,
        filter_input_v4: "parity".into(),
        ..Default::default()
    }];
    let state = parse_filter_state(
        &[FirewallFilterSnapshot {
            name: "parity".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "classify".into(),
                protocols: vec!["tcp".into()],
                destination_ports: vec!["5201".into()],
                action: "accept".into(),
                forwarding_class: "iperf-a".into(),
                dscp_rewrite: Some(46),
                log: true,
                syslog: false,
                reject_message_type: String::new(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
        &ifaces,
        "",
        "",
    )
    .expect("filter state compiles");
    let filter = state.iface_filter_v4_fast.get(&30).expect("input filter");
    let src = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

    let runtime = evaluate_filter_ref_tx_selection_runtime_counted(
        filter,
        src,
        dst,
        PROTO_TCP,
        40000,
        5201,
        0,
        TermMatchExtra::default(),
        0,
        1,
    );
    let cached =
        evaluate_filter_ref_tx_selection_cached(filter, src, dst, PROTO_TCP, 40000, 5201, 0);

    // A term with no three-color policer must yield identical action,
    // forwarding-class, DSCP rewrite, and log-match identity on both paths.
    assert_eq!(runtime.action, cached.action);
    assert_eq!(runtime.action, FilterAction::Accept);
    assert_eq!(runtime.forwarding_class, cached.forwarding_class.as_deref());
    assert_eq!(runtime.forwarding_class, Some("iperf-a"));
    assert_eq!(runtime.dscp_rewrite, cached.dscp_rewrite);
    assert_eq!(runtime.dscp_rewrite, Some(46));
    assert_eq!(runtime.log_match, cached.log_match);
    assert!(runtime.log_match.is_some());
    assert!(!runtime.policer_drop);
}

// ===========================================================================
// #2362 per-packet L4 match conditions (tcp-flags / is-fragment / icmp-type /
// icmp-code). These were parsed by the Go compiler but dropped on the wire and
// absent from the Rust matcher, so a term matched broader than authored. The
// tests below exercise the runtime match predicate directly: a packet matching
// the condition triggers the term action; one that does not (wrong flags / not
// a fragment / wrong icmp-type / wrong protocol) falls through to the default.
// ===========================================================================

// Build a one-term filter carrying explicit per-packet conditions, then a
// trailing accept-all term so a non-match is observably Accept.
fn per_packet_filter(
    family: &str,
    proto: &str,
    tcp_flags: Option<u8>,
    is_fragment: bool,
    icmp_type: Option<u8>,
    icmp_code: Option<u8>,
) -> Vec<FirewallFilterSnapshot> {
    vec![FirewallFilterSnapshot {
        name: "pp".into(),
        family: family.into(),
        terms: vec![
            FirewallTermSnapshot {
                name: "match".into(),
                protocols: if proto.is_empty() {
                    vec![]
                } else {
                    vec![proto.into()]
                },
                action: "discard".into(),
                tcp_flags,
                is_fragment,
                // #2545: icmp-type / icmp-code are multi-value on the wire. The
                // helper still takes an Option for call-site brevity; map
                // Some(v) -> single-element set, None -> empty (no constraint).
                icmp_types: icmp_type.into_iter().collect(),
                icmp_codes: icmp_code.into_iter().collect(),
                ..Default::default()
            },
            FirewallTermSnapshot {
                name: "rest".into(),
                action: "accept".into(),
                ..Default::default()
            },
        ],
        ..Default::default()
    }]
}

fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

fn extra_tcp(flags: u8) -> TermMatchExtra<'static> {
    TermMatchExtra {
        tcp_flags: flags,
        // A real (first/atomic) TCP segment has an L4 header — the matcher
        // gates tcp-flags on l4_present (#2362 fold A).
        l4_present: true,
        flex_l3: None,
        ..Default::default()
    }
}

#[test]
fn tcp_flags_term_matches_syn_only() {
    // tcp-flags syn then discard: SYN(0x02) is dropped, a pure ACK forwards.
    let state = make_filter_state(
        &per_packet_filter("inet", "tcp", Some(0x02), false, None, None),
        &[],
    );
    let syn = evaluate_filter(
        &state,
        "inet:pp",
        v4(10, 0, 0, 1),
        v4(10, 0, 0, 2),
        PROTO_TCP,
        1000,
        22,
        0,
        extra_tcp(0x02),
    );
    assert_eq!(
        syn.action,
        FilterAction::Discard,
        "SYN must match tcp-flags syn"
    );
    let ack = evaluate_filter(
        &state,
        "inet:pp",
        v4(10, 0, 0, 1),
        v4(10, 0, 0, 2),
        PROTO_TCP,
        1000,
        22,
        0,
        extra_tcp(0x10),
    );
    assert_eq!(
        ack.action,
        FilterAction::Accept,
        "pure ACK must NOT match tcp-flags syn"
    );
    // SYN+ACK has SYN set -> still matches (Junos `tcp-flags syn` semantics).
    let synack = evaluate_filter(
        &state,
        "inet:pp",
        v4(10, 0, 0, 1),
        v4(10, 0, 0, 2),
        PROTO_TCP,
        1000,
        22,
        0,
        extra_tcp(0x12),
    );
    assert_eq!(
        synack.action,
        FilterAction::Discard,
        "SYN+ACK has SYN set -> matches"
    );
}

#[test]
fn tcp_flags_term_requires_all_listed_flags() {
    // tcp-flags (syn & ack) folded to mask 0x12: only a segment with BOTH set matches.
    let state = make_filter_state(
        &per_packet_filter("inet", "tcp", Some(0x12), false, None, None),
        &[],
    );
    let synack = evaluate_filter(
        &state,
        "inet:pp",
        v4(10, 0, 0, 1),
        v4(10, 0, 0, 2),
        PROTO_TCP,
        1000,
        80,
        0,
        extra_tcp(0x12),
    );
    assert_eq!(synack.action, FilterAction::Discard);
    let syn = evaluate_filter(
        &state,
        "inet:pp",
        v4(10, 0, 0, 1),
        v4(10, 0, 0, 2),
        PROTO_TCP,
        1000,
        80,
        0,
        extra_tcp(0x02),
    );
    assert_eq!(
        syn.action,
        FilterAction::Accept,
        "SYN alone lacks ACK -> no match"
    );
}

#[test]
fn tcp_flags_term_forbidden_mask_excludes_negated_flag() {
    // #3076: `tcp-flags "syn & !ack"` -> required SYN(0x02), forbidden ACK(0x10).
    // A bare SYN matches; a SYN+ACK does NOT (ACK is forbidden); a pure ACK does
    // NOT (SYN missing). Before #3076 the `!ack` half was dropped on the wire, so
    // a SYN+ACK wrongly matched (the term fired regardless of the ACK bit).
    let filter = vec![FirewallFilterSnapshot {
        name: "pp".into(),
        family: "inet".into(),
        terms: vec![
            FirewallTermSnapshot {
                name: "match".into(),
                protocols: vec!["tcp".into()],
                action: "discard".into(),
                tcp_flags: Some(0x02),
                tcp_flags_forbidden: Some(0x10),
                tcp_flags_unparseable: false,
                icmp_type_unrepresentable: false,
                icmp_code_unrepresentable: false,
                dscp_match_unrepresentable: false,
                ports_unrepresentable: false,
                address_unrepresentable: false,
                ..Default::default()
            },
            FirewallTermSnapshot {
                name: "rest".into(),
                action: "accept".into(),
                ..Default::default()
            },
        ],
        ..Default::default()
    }];
    let state = make_filter_state(&filter, &[]);
    let eval = |flags: u8| {
        evaluate_filter(
            &state,
            "inet:pp",
            v4(10, 0, 0, 1),
            v4(10, 0, 0, 2),
            PROTO_TCP,
            1000,
            22,
            0,
            extra_tcp(flags),
        )
        .action
    };
    assert_eq!(
        eval(0x02),
        FilterAction::Discard,
        "bare SYN must match syn & !ack"
    );
    assert_eq!(
        eval(0x12),
        FilterAction::Accept,
        "SYN+ACK must NOT match syn & !ack (ACK forbidden) — pre-#3076 fail-open"
    );
    assert_eq!(
        eval(0x10),
        FilterAction::Accept,
        "pure ACK must NOT match syn & !ack (SYN required)"
    );
}

#[test]
fn tcp_flags_term_forbidden_only_mask() {
    // #3076: a pure-negation `!rst` -> required None, forbidden RST(0x04). Any TCP
    // segment without RST matches; one with RST does not.
    let filter = vec![FirewallFilterSnapshot {
        name: "pp".into(),
        family: "inet".into(),
        terms: vec![
            FirewallTermSnapshot {
                name: "match".into(),
                protocols: vec!["tcp".into()],
                action: "discard".into(),
                tcp_flags: None,
                tcp_flags_forbidden: Some(0x04),
                tcp_flags_unparseable: false,
                icmp_type_unrepresentable: false,
                icmp_code_unrepresentable: false,
                dscp_match_unrepresentable: false,
                ports_unrepresentable: false,
                address_unrepresentable: false,
                ..Default::default()
            },
            FirewallTermSnapshot {
                name: "rest".into(),
                action: "accept".into(),
                ..Default::default()
            },
        ],
        ..Default::default()
    }];
    let state = make_filter_state(&filter, &[]);
    let eval = |flags: u8| {
        evaluate_filter(
            &state,
            "inet:pp",
            v4(10, 0, 0, 1),
            v4(10, 0, 0, 2),
            PROTO_TCP,
            1000,
            22,
            0,
            extra_tcp(flags),
        )
        .action
    };
    assert_eq!(
        eval(0x02),
        FilterAction::Discard,
        "SYN (no RST) matches !rst"
    );
    assert_eq!(
        eval(0x04),
        FilterAction::Accept,
        "RST set must NOT match !rst"
    );
}

#[test]
fn tcp_flags_term_does_not_match_non_tcp() {
    // A tcp-flags term must never match a UDP packet even if the (meaningless)
    // tcp_flags byte happens to carry the bits.
    let state = make_filter_state(
        &per_packet_filter("inet", "", Some(0x02), false, None, None),
        &[],
    );
    let udp = evaluate_filter(
        &state,
        "inet:pp",
        v4(10, 0, 0, 1),
        v4(10, 0, 0, 2),
        PROTO_UDP,
        1000,
        53,
        0,
        extra_tcp(0x02),
    );
    assert_eq!(
        udp.action,
        FilterAction::Accept,
        "UDP must not match a tcp-flags term"
    );
}

#[test]
fn is_fragment_term_spares_non_fragments() {
    let state = make_filter_state(&per_packet_filter("inet", "", None, true, None, None), &[]);
    let frag = TermMatchExtra {
        is_fragment: true,
        ..Default::default()
    };
    let dropped = evaluate_filter(
        &state,
        "inet:pp",
        v4(10, 0, 0, 1),
        v4(10, 0, 0, 2),
        PROTO_UDP,
        1000,
        53,
        0,
        frag,
    );
    assert_eq!(
        dropped.action,
        FilterAction::Discard,
        "a fragment must match is-fragment"
    );
    let whole = evaluate_filter(
        &state,
        "inet:pp",
        v4(10, 0, 0, 1),
        v4(10, 0, 0, 2),
        PROTO_UDP,
        1000,
        53,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(
        whole.action,
        FilterAction::Accept,
        "a non-fragment must NOT match is-fragment"
    );
}

#[test]
fn icmp_type_term_matches_only_that_type_v4() {
    // icmp-type 8 (echo-request) then discard must NOT collapse to drop-all-ICMP.
    let state = make_filter_state(
        &per_packet_filter("inet", "icmp", None, false, Some(8), None),
        &[],
    );
    let echo = TermMatchExtra {
        icmp_type: 8,
        l4_present: true,
        flex_l3: None,
        ..Default::default()
    };
    let drop = evaluate_filter(
        &state,
        "inet:pp",
        v4(10, 0, 0, 1),
        v4(10, 0, 0, 2),
        PROTO_ICMP,
        0,
        0,
        0,
        echo,
    );
    assert_eq!(
        drop.action,
        FilterAction::Discard,
        "echo-request must match icmp-type 8"
    );
    let reply = TermMatchExtra {
        icmp_type: 0,
        l4_present: true,
        flex_l3: None,
        ..Default::default()
    };
    let pass = evaluate_filter(
        &state,
        "inet:pp",
        v4(10, 0, 0, 1),
        v4(10, 0, 0, 2),
        PROTO_ICMP,
        0,
        0,
        0,
        reply,
    );
    assert_eq!(
        pass.action,
        FilterAction::Accept,
        "echo-reply (type 0) must NOT match icmp-type 8"
    );
}

#[test]
fn icmp_type_term_matches_icmpv6() {
    // icmp-type 128 (ICMPv6 echo-request) on an inet6 filter.
    let state = make_filter_state(
        &per_packet_filter("inet6", "icmpv6", None, false, Some(128), None),
        &[],
    );
    let v6 = |s: &str| IpAddr::V6(s.parse::<Ipv6Addr>().unwrap());
    let echo = TermMatchExtra {
        icmp_type: 128,
        l4_present: true,
        flex_l3: None,
        ..Default::default()
    };
    let drop = evaluate_filter(
        &state,
        "inet6:pp",
        v6("2001:db8::1"),
        v6("2001:db8::2"),
        PROTO_ICMPV6,
        0,
        0,
        0,
        echo,
    );
    assert_eq!(drop.action, FilterAction::Discard);
    let na = TermMatchExtra {
        icmp_type: 136,
        l4_present: true,
        flex_l3: None,
        ..Default::default()
    };
    let pass = evaluate_filter(
        &state,
        "inet6:pp",
        v6("2001:db8::1"),
        v6("2001:db8::2"),
        PROTO_ICMPV6,
        0,
        0,
        0,
        na,
    );
    assert_eq!(
        pass.action,
        FilterAction::Accept,
        "neighbor-advert (136) must NOT match icmp-type 128"
    );
}

#[test]
fn icmp_code_term_narrows_within_type() {
    // icmp-type 3 code 4 (frag-needed) — code 0 must not match.
    let state = make_filter_state(
        &per_packet_filter("inet", "icmp", None, false, Some(3), Some(4)),
        &[],
    );
    let frag_needed = TermMatchExtra {
        icmp_type: 3,
        icmp_code: 4,
        l4_present: true,
        flex_l3: None,
        ..Default::default()
    };
    let drop = evaluate_filter(
        &state,
        "inet:pp",
        v4(10, 0, 0, 1),
        v4(10, 0, 0, 2),
        PROTO_ICMP,
        0,
        0,
        0,
        frag_needed,
    );
    assert_eq!(drop.action, FilterAction::Discard);
    let net_unreach = TermMatchExtra {
        icmp_type: 3,
        icmp_code: 0,
        l4_present: true,
        flex_l3: None,
        ..Default::default()
    };
    let pass = evaluate_filter(
        &state,
        "inet:pp",
        v4(10, 0, 0, 1),
        v4(10, 0, 0, 2),
        PROTO_ICMP,
        0,
        0,
        0,
        net_unreach,
    );
    assert_eq!(
        pass.action,
        FilterAction::Accept,
        "code 0 must NOT match icmp-code 4"
    );
}

#[test]
fn icmp_term_does_not_match_non_icmp() {
    let state = make_filter_state(
        &per_packet_filter("inet", "", None, false, Some(8), None),
        &[],
    );
    // A TCP packet whose byte happens to equal 8 must not match an icmp-type term.
    // l4_present: true so this proves the PROTOCOL gate, not the l4-absence gate.
    let tcp = TermMatchExtra {
        tcp_flags: 0x02,
        icmp_type: 8,
        l4_present: true,
        flex_l3: None,
        ..Default::default()
    };
    let pass = evaluate_filter(
        &state,
        "inet:pp",
        v4(10, 0, 0, 1),
        v4(10, 0, 0, 2),
        PROTO_TCP,
        1000,
        80,
        0,
        tcp,
    );
    assert_eq!(
        pass.action,
        FilterAction::Accept,
        "TCP must not match an icmp-type term"
    );
}

#[test]
fn per_packet_match_action_applies_with_count() {
    // The term action AND its count side-effect apply on a per-packet match.
    let filters = vec![FirewallFilterSnapshot {
        name: "c".into(),
        family: "inet".into(),
        terms: vec![FirewallTermSnapshot {
            name: "syn".into(),
            protocols: vec!["tcp".into()],
            action: "discard".into(),
            count: "syns".into(),
            tcp_flags: Some(0x02),
            ..Default::default()
        }],
        ..Default::default()
    }];
    let state = make_filter_state(&filters, &[]);
    let r = evaluate_filter_counted(
        &state,
        "inet:c",
        v4(10, 0, 0, 1),
        v4(10, 0, 0, 2),
        PROTO_TCP,
        1000,
        22,
        0,
        extra_tcp(0x02),
        1500,
    );
    assert_eq!(r.action, FilterAction::Discard);
    let filter = state.filters.get("inet:c").expect("filter");
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(filter.terms[0].counter.packets(), 1);
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(filter.terms[0].counter.bytes(), 1500);
    // A non-matching ACK must NOT bump the counter.
    let _ = evaluate_filter_counted(
        &state,
        "inet:c",
        v4(10, 0, 0, 1),
        v4(10, 0, 0, 2),
        PROTO_TCP,
        1000,
        22,
        0,
        extra_tcp(0x10),
        1500,
    );
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(filter.terms[0].counter.packets(), 1);
    // #14656: counters are coalesced per-thread in every build; flush before asserting.
}

#[test]
fn per_packet_match_marks_filter_cache_sensitive() {
    // A filter carrying any per-packet L4 match term must be flagged so the
    // flow-cache declines (path (b), #1431/#2362) and the on-session re-eval
    // gate fires.
    let filters = per_packet_filter("inet", "tcp", Some(0x02), false, None, None);
    let interfaces = [crate::InterfaceSnapshot {
        ifindex: 7,
        filter_input_v4: "pp".into(),
        ..Default::default()
    }];
    let state =
        parse_filter_state(&filters, &[], &interfaces, "", "").expect("filter state compiles");
    // #6236 PR-2B: read the `has_per_packet_l4_match_terms` flag off the fast
    // map (the `iface_filter_v4_has_per_packet_l4_match` set is deleted).
    assert!(
        state
            .iface_filter_v4_fast
            .get(&7)
            .is_some_and(|f| f.has_per_packet_l4_match_terms),
        "interface input filter with a tcp-flags term must be marked per-packet-L4 cache-sensitive"
    );
    assert!(interface_input_filter_has_per_packet_l4_match(
        &state, 7, false
    ));
    let filter = state.iface_filter_v4_fast.get(&7).expect("filter");
    assert!(filter.has_per_packet_l4_match_terms);
}

// #2362 / #1961-class wire round-trip: a Go-encoded FirewallTermSnapshot with
// the new fields must decode into the Rust DTO with the same values. Guards the
// one-sided-field decode-failure (whole-snapshot abort -> no transit) class.
#[test]
fn firewall_term_snapshot_per_packet_fields_round_trip() {
    let json = r#"{
        "name": "syn-only",
        "protocols": ["tcp"],
        "action": "discard",
        "tcp_flags": 2,
        "is_fragment": true,
        "icmp_types": [8, 13],
        "icmp_codes": [0]
    }"#;
    let term: FirewallTermSnapshot = serde_json::from_str(json).expect("decode");
    assert_eq!(term.tcp_flags, Some(2));
    assert!(term.is_fragment);
    // #2545: icmp-type / icmp-code are multi-value sets on the wire.
    assert_eq!(term.icmp_types, vec![8, 13]);
    assert_eq!(term.icmp_codes, vec![0]);
    // Absent fields default to empty/None/false (forward/backward compat).
    let minimal: FirewallTermSnapshot =
        serde_json::from_str(r#"{"name":"x","action":"accept"}"#).expect("decode minimal");
    assert_eq!(minimal.tcp_flags, None);
    assert!(!minimal.is_fragment);
    assert!(minimal.icmp_types.is_empty());
    assert!(minimal.icmp_codes.is_empty());
}

// #2362 fold A (Copilot): the L4-present gate. Forcing the icmp byte to 0 for a
// non-first fragment is NOT sufficient, because 0 is a valid icmp-type
// (echo-reply) and a valid icmp-code — a value-only check would still match
// `from { icmp-type 0 }` / `from { icmp-code 0 }`. The matcher MUST key off
// extra.l4_present (false for a non-first fragment) so those terms fail closed,
// while is-fragment (L3-derived) STILL matches. These fail if the gate reverts
// to the value-0 sentinel.
#[test]
fn non_first_fragment_does_not_match_icmp_type_zero() {
    let state = make_filter_state(
        &per_packet_filter("inet", "icmp", None, false, Some(0), None),
        &[],
    );
    // What term_match_extra_from_frame produces for a non-first ICMP fragment:
    // l4_present false, icmp bytes forced 0, is_fragment true.
    let frag = TermMatchExtra {
        l4_present: false,
        flex_l3: None,
        icmp_type: 0,
        is_fragment: true,
        ..Default::default()
    };
    let r = evaluate_filter(
        &state,
        "inet:pp",
        v4(10, 0, 0, 1),
        v4(10, 0, 0, 2),
        PROTO_ICMP,
        0,
        0,
        0,
        frag,
    );
    assert_eq!(
        r.action,
        FilterAction::Accept,
        "a non-first fragment (no L4 header) must NOT match `icmp-type 0` (#2362 fold A)"
    );
    // Anti-over-gate: a real echo-reply (type 0, l4_present) DOES match.
    let echo_reply = TermMatchExtra {
        l4_present: true,
        flex_l3: None,
        icmp_type: 0,
        ..Default::default()
    };
    let r2 = evaluate_filter(
        &state,
        "inet:pp",
        v4(10, 0, 0, 1),
        v4(10, 0, 0, 2),
        PROTO_ICMP,
        0,
        0,
        0,
        echo_reply,
    );
    assert_eq!(
        r2.action,
        FilterAction::Discard,
        "a real echo-reply (icmp-type 0, L4 present) MUST match `icmp-type 0`"
    );
}

#[test]
fn non_first_fragment_does_not_match_icmp_code_zero() {
    let state = make_filter_state(
        &per_packet_filter("inet", "icmp", None, false, None, Some(0)),
        &[],
    );
    let frag = TermMatchExtra {
        l4_present: false,
        flex_l3: None,
        icmp_code: 0,
        is_fragment: true,
        ..Default::default()
    };
    let r = evaluate_filter(
        &state,
        "inet:pp",
        v4(10, 0, 0, 1),
        v4(10, 0, 0, 2),
        PROTO_ICMP,
        0,
        0,
        0,
        frag,
    );
    assert_eq!(
        r.action,
        FilterAction::Accept,
        "a non-first fragment must NOT match `icmp-code 0` (#2362 fold A)"
    );
    let real = TermMatchExtra {
        l4_present: true,
        flex_l3: None,
        icmp_code: 0,
        ..Default::default()
    };
    let r2 = evaluate_filter(
        &state,
        "inet:pp",
        v4(10, 0, 0, 1),
        v4(10, 0, 0, 2),
        PROTO_ICMP,
        0,
        0,
        0,
        real,
    );
    assert_eq!(
        r2.action,
        FilterAction::Discard,
        "a real ICMP packet with code 0 (L4 present) MUST match `icmp-code 0`"
    );
}

// #3008 (meta sibling of #2449): end-to-end matcher proof for the meta-only
// TX-selection path. `term_match_extra_from_meta` cannot read the ICMP type/code
// (no frame), so for an ICMP-family packet it emits `l4_present: false` with
// `icmp_type/icmp_code = 0`. The matcher MUST treat that exactly like a non-first
// fragment: the `icmp-type 0` / `icmp-code 0` terms fail closed. A genuinely-
// known type/code 0 (l4_present true, e.g. the frame path on a full echo-reply)
// MUST still match. Pre-fix the meta helper stamped l4_present=true, so these
// terms false-matched every meta-only ICMP packet.
#[test]
fn meta_only_icmp_does_not_match_icmp_type_zero_but_known_type_does() {
    let state = make_filter_state(
        &per_packet_filter("inet", "icmp", None, false, Some(0), None),
        &[],
    );
    // What the fixed `term_match_extra_from_meta` produces for a meta-only ICMP
    // packet: l4_present FALSE (type/code unknown), icmp bytes 0, not a fragment.
    let meta_icmp = TermMatchExtra {
        l4_present: false,
        flex_l3: None,
        icmp_type: 0,
        is_fragment: false,
        ..Default::default()
    };
    let r = evaluate_filter(
        &state,
        "inet:pp",
        v4(10, 0, 0, 1),
        v4(10, 0, 0, 2),
        PROTO_ICMP,
        0,
        0,
        0,
        meta_icmp,
    );
    assert_eq!(
        r.action,
        FilterAction::Accept,
        "a meta-only ICMP packet (real type unknown) must NOT match `icmp-type 0` (#3008)"
    );
    // A genuinely-known echo-reply (type 0, L4 parsed) DOES match.
    let known = TermMatchExtra {
        l4_present: true,
        flex_l3: None,
        icmp_type: 0,
        ..Default::default()
    };
    let r2 = evaluate_filter(
        &state,
        "inet:pp",
        v4(10, 0, 0, 1),
        v4(10, 0, 0, 2),
        PROTO_ICMP,
        0,
        0,
        0,
        known,
    );
    assert_eq!(
        r2.action,
        FilterAction::Discard,
        "a packet with a genuinely-known icmp-type 0 (L4 present) MUST still match (#3008)"
    );
}

#[test]
fn non_first_fragment_still_matches_is_fragment() {
    // The is-fragment term is L3-derived and NOT gated by l4_present.
    let state = make_filter_state(&per_packet_filter("inet", "", None, true, None, None), &[]);
    let frag = TermMatchExtra {
        l4_present: false,
        flex_l3: None,
        is_fragment: true,
        ..Default::default()
    };
    let r = evaluate_filter(
        &state,
        "inet:pp",
        v4(10, 0, 0, 1),
        v4(10, 0, 0, 2),
        PROTO_ICMP,
        0,
        0,
        0,
        frag,
    );
    assert_eq!(
        r.action,
        FilterAction::Discard,
        "a non-first fragment IS a fragment — is-fragment must still match (#2362 fold A)"
    );
}

// #2545: icmp-type / icmp-code are multi-value SET membership (match-ANY). A
// term `from { icmp-type 8; icmp-type 13; } then discard` must drop a packet of
// EITHER type, leave a third type untouched, and an empty set must match any.
// Build a filter with a multi-element icmp-type set directly on the snapshot.
fn icmp_type_set_filter(types: Vec<u8>) -> Vec<FirewallFilterSnapshot> {
    vec![FirewallFilterSnapshot {
        name: "pp".into(),
        family: "inet".into(),
        terms: vec![
            FirewallTermSnapshot {
                name: "match".into(),
                protocols: vec!["icmp".into()],
                action: "discard".into(),
                icmp_types: types,
                ..Default::default()
            },
            FirewallTermSnapshot {
                name: "rest".into(),
                action: "accept".into(),
                ..Default::default()
            },
        ],
        ..Default::default()
    }]
}

#[test]
fn icmp_type_multi_value_matches_any_in_set_2545() {
    let state = make_filter_state(&icmp_type_set_filter(vec![8, 13]), &[]);
    let eval = |t: u8| {
        evaluate_filter(
            &state,
            "inet:pp",
            v4(10, 0, 0, 1),
            v4(10, 0, 0, 2),
            PROTO_ICMP,
            0,
            0,
            0,
            TermMatchExtra {
                icmp_type: t,
                l4_present: true,
                flex_l3: None,
                ..Default::default()
            },
        )
        .action
    };
    // Either configured type matches (match-ANY).
    assert_eq!(eval(8), FilterAction::Discard, "type 8 in set must drop");
    assert_eq!(eval(13), FilterAction::Discard, "type 13 in set must drop");
    // A third type does NOT match — the earlier value was NOT dropped by the
    // last-write-wins scalar bug.
    assert_eq!(
        eval(0),
        FilterAction::Accept,
        "type 0 (not in {{8,13}}) must NOT match"
    );
}

#[test]
fn icmp_type_empty_set_matches_any_2545() {
    // An EMPTY icmp-type set means the criterion is unconstrained: the term
    // (protocol icmp, discard) matches any ICMP type.
    let state = make_filter_state(&icmp_type_set_filter(vec![]), &[]);
    let r = evaluate_filter(
        &state,
        "inet:pp",
        v4(10, 0, 0, 1),
        v4(10, 0, 0, 2),
        PROTO_ICMP,
        0,
        0,
        0,
        TermMatchExtra {
            icmp_type: 42,
            l4_present: true,
            flex_l3: None,
            ..Default::default()
        },
    );
    assert_eq!(
        r.action,
        FilterAction::Discard,
        "empty icmp-type set must leave the type unconstrained (match any)"
    );
}

// #2399 (032-16): a snapshot/version-drift term carrying a NON-EMPTY but
// unrecognized action string must fail CLOSED (discard), never silently permit.
// The Go commit gate (validateFilterActionsStrict) rejects an unknown `then`
// token before it can be persisted, so a non-empty unknown action can only
// reach the dataplane via a mixed-version snapshot — and for a firewall filter
// that must deny, not accept. MUST FAIL if parse_term's non-empty arm reverts
// to FilterAction::Accept.
#[test]
fn unknown_nonempty_action_fails_closed_discard() {
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "drift".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "future-action".into(),
                protocols: vec!["tcp".into()],
                // An action a future/peer version understands but this one does
                // not. Today's code silently treated this as Accept.
                action: "future-permit".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
    );
    let r = evaluate_filter(
        &state,
        "inet:drift",
        v4(10, 0, 0, 1),
        v4(10, 0, 0, 2),
        PROTO_TCP,
        12345,
        80,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(
        r.action,
        FilterAction::Discard,
        "an unknown non-empty filter action must fail closed (discard), not accept"
    );
}

// #14632: an EMPTY action with no authored `next term` is a modifier-only
// term: its nonterminating actions carry an implicit accept, so it
// TERMINATES as Accept (never falls through, never becomes a deny). The
// distinguishing later-discard cell is
// `modifier_only_term_implicit_accept_14632`. MUST FAIL if the empty-string
// arm is folded into the fail-closed default.
#[test]
fn empty_action_falls_through_to_accept() {
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "fallthrough".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "count-only".into(),
                protocols: vec!["tcp".into()],
                count: "c1".into(),
                // No terminating action, no authored next term — empty string.
                action: String::new(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
    );
    let filter = state.filters.get("inet:fallthrough").expect("filter");
    assert!(
        !filter.terms[0].continue_term,
        "modifier-only term must terminate (implicit accept), not fall through (#14632)"
    );
    let r = evaluate_filter(
        &state,
        "inet:fallthrough",
        v4(10, 0, 0, 1),
        v4(10, 0, 0, 2),
        PROTO_TCP,
        12345,
        80,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(
        r.action,
        FilterAction::Accept,
        "an empty (modifier-only) action must terminate as implicit Accept (#14632)"
    );
}

// ============================================================
// #2400 (codex 032-18 / 032-19): all-malformed firewall-filter
// addresses/ports must FAIL CLOSED (match nothing), never degrade to
// match-any (fail-open filter broadening). A `discard` term scoped to
// an all-malformed address/port set must NOT become discard-all.
//
// The fail-on-revert pivot: the filter's implicit (no-term-match) action
// is Accept (see evaluate_filter docstring). So a single `discard` term
// scoped to bad addresses/ports yields Accept when the term correctly
// matches NOTHING, and Discard if it wrongly broadens to match-any.
// ============================================================

/// One `discard` term scoped to an all-malformed source-address list. The fix
/// makes the term match nothing -> the packet falls through to implicit Accept.
/// REVERT (empty parsed list -> match-any) makes the term match every packet ->
/// Discard, failing this assert.
#[test]
fn term_2400_all_malformed_source_address_fails_closed_v4() {
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "scoped-discard".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "drop-bad-src".into(),
                // Every entry is unparseable as an IP/CIDR.
                source_addresses: vec!["not-an-ip".into(), "10.0.0.0/99".into()],
                action: "discard".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
    );
    let result = evaluate_filter(
        &state,
        "inet:scoped-discard",
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)),
        PROTO_TCP,
        12345,
        443,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(
        result.action,
        FilterAction::Accept,
        "all-malformed source-address must fail CLOSED (term matches nothing -> \
         implicit accept); a match-any regression would Discard"
    );
}

/// Same for destination-address.
#[test]
fn term_2400_all_malformed_destination_address_fails_closed_v4() {
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "scoped-discard".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "drop-bad-dst".into(),
                destination_addresses: vec!["garbage".into(), "999.1.2.3".into()],
                action: "discard".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
    );
    let result = evaluate_filter(
        &state,
        "inet:scoped-discard",
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)),
        PROTO_TCP,
        12345,
        443,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(
        result.action,
        FilterAction::Accept,
        "all-malformed destination-address must fail CLOSED"
    );
}

/// v6 sibling: all-malformed source-address in an inet6 filter.
#[test]
fn term_2400_all_malformed_source_address_fails_closed_v6() {
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "scoped-discard6".into(),
            family: "inet6".into(),
            terms: vec![FirewallTermSnapshot {
                name: "drop-bad-src6".into(),
                source_addresses: vec!["xyzzy".into(), "2001:db8::/200".into()],
                action: "discard".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
    );
    let result = evaluate_filter(
        &state,
        "inet6:scoped-discard6",
        IpAddr::V6("2001:db8::10".parse().unwrap()),
        IpAddr::V6("2001:db8::200".parse().unwrap()),
        PROTO_TCP,
        12345,
        443,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(
        result.action,
        FilterAction::Accept,
        "all-malformed inet6 source-address must fail CLOSED"
    );
}

/// v6 sibling of the destination-address fail-closed test: all-malformed
/// destination-address in an inet6 filter must match nothing (fail closed).
/// REVERT of the v6 dest fail-closed path makes the term broaden to match-any
/// -> Discard, failing this assert.
#[test]
fn term_2400_all_malformed_destination_address_fails_closed_v6() {
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "scoped-discard6".into(),
            family: "inet6".into(),
            terms: vec![FirewallTermSnapshot {
                name: "drop-bad-dst6".into(),
                destination_addresses: vec!["plugh".into(), "fe80::/200".into()],
                action: "discard".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
    );
    let result = evaluate_filter(
        &state,
        "inet6:scoped-discard6",
        IpAddr::V6("2001:db8::10".parse().unwrap()),
        IpAddr::V6("2001:db8::200".parse().unwrap()),
        PROTO_TCP,
        12345,
        443,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(
        result.action,
        FilterAction::Accept,
        "all-malformed inet6 destination-address must fail CLOSED"
    );
}

/// All-malformed source-port set -> fail closed.
#[test]
fn term_2400_all_malformed_source_port_fails_closed() {
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "scoped-discard".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "drop-bad-sport".into(),
                // Unparseable port specs: a name not in the table, an out-of-range
                // number, and an inverted range.
                source_ports: vec!["nonsense".into(), "70000".into(), "100-50".into()],
                action: "discard".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
    );
    let result = evaluate_filter(
        &state,
        "inet:scoped-discard",
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)),
        PROTO_TCP,
        40000,
        443,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(
        result.action,
        FilterAction::Accept,
        "all-malformed source-port must fail CLOSED (term matches nothing); a \
         PortMatcher::Any regression would Discard"
    );
}

/// All-malformed destination-port set -> fail closed.
#[test]
fn term_2400_all_malformed_destination_port_fails_closed() {
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "scoped-discard".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "drop-bad-dport".into(),
                destination_ports: vec!["bogus".into(), "0".into()],
                action: "discard".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
    );
    let result = evaluate_filter(
        &state,
        "inet:scoped-discard",
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)),
        PROTO_TCP,
        40000,
        443,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(
        result.action,
        FilterAction::Accept,
        "all-malformed destination-port must fail CLOSED"
    );
}

/// A bare-host match address (no /prefix) scopes correctly: the matching host
/// hits the term, a different host does not (anti-over-restrict + anti-fail-open
/// at once). IpNet::parse rejects a bare IP, so this exercises the bare-IP
/// fallback to /32.
#[test]
fn term_2400_bare_host_source_address_scopes_correctly() {
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "scoped-discard".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "drop-one-host".into(),
                source_addresses: vec!["203.0.113.7".into()], // bare host, no /32
                action: "discard".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
    );
    // The configured host is dropped.
    let hit = evaluate_filter(
        &state,
        "inet:scoped-discard",
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)),
        PROTO_TCP,
        12345,
        443,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(
        hit.action,
        FilterAction::Discard,
        "bare-host source-address must match the configured host (bare-IP /32 fallback)"
    );
    // A different host is NOT dropped (falls through to implicit accept).
    let miss = evaluate_filter(
        &state,
        "inet:scoped-discard",
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 8)),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)),
        PROTO_TCP,
        12345,
        443,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(
        miss.action,
        FilterAction::Accept,
        "a non-configured host must NOT match the bare-host-scoped term"
    );
}

/// Anti-over-restrict: a VALID UNSCOPED discard term (no address/port) still
/// matches everything. The constrained flags must not narrow a genuinely
/// unscoped term.
#[test]
fn term_2400_valid_unscoped_term_still_matches_all() {
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "unscoped".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "drop-all".into(),
                // no source/destination addresses, no ports.
                action: "discard".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
    );
    let result = evaluate_filter(
        &state,
        "inet:unscoped",
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)),
        PROTO_TCP,
        12345,
        443,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(
        result.action,
        FilterAction::Discard,
        "a valid unscoped term must still match all traffic (no over-restriction)"
    );
}

/// Anti-over-restrict: a VALID SCOPED term matches only its address and port,
/// and falls through (accept) for everything else.
#[test]
fn term_2400_valid_scoped_term_matches_only_its_scope() {
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "scoped".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "drop-net-port".into(),
                source_addresses: vec!["203.0.113.0/24".into()],
                protocols: vec!["tcp".into()],
                destination_ports: vec!["443".into()],
                action: "discard".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
    );
    // In-scope: matches -> discard.
    let in_scope = evaluate_filter(
        &state,
        "inet:scoped",
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 50)),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)),
        PROTO_TCP,
        12345,
        443,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(
        in_scope.action,
        FilterAction::Discard,
        "in-scope must match"
    );
    // Wrong port: out of scope -> accept.
    let wrong_port = evaluate_filter(
        &state,
        "inet:scoped",
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 50)),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)),
        PROTO_TCP,
        12345,
        80,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(
        wrong_port.action,
        FilterAction::Accept,
        "a valid scoped term must NOT match a packet outside its port scope"
    );
    // Wrong source: out of scope -> accept.
    let wrong_src = evaluate_filter(
        &state,
        "inet:scoped",
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)),
        PROTO_TCP,
        12345,
        443,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(
        wrong_src.action,
        FilterAction::Accept,
        "a valid scoped term must NOT match a packet outside its address scope"
    );
}

/// Composition with #2362 (tcp-flags) and #2399 (action) intact: a term that
/// mixes a VALID scope with a tcp-flags constraint matches only the in-scope
/// SYN packet, and an all-malformed address with the same tcp-flags still fails
/// closed (does not broaden to match-any-SYN).
#[test]
fn term_2400_composes_with_2362_tcp_flags() {
    // Valid scope + tcp-flags syn -> matches the in-scope SYN.
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "syn-scoped".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "drop-syn-from-net".into(),
                source_addresses: vec!["203.0.113.0/24".into()],
                tcp_flags: Some(0x02), // SYN
                action: "discard".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
    );
    let syn_extra = TermMatchExtra {
        tcp_flags: 0x02,
        l4_present: true,
        flex_l3: None,
        ..Default::default()
    };
    let in_scope_syn = evaluate_filter(
        &state,
        "inet:syn-scoped",
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 50)),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)),
        PROTO_TCP,
        12345,
        443,
        0,
        syn_extra,
    );
    assert_eq!(
        in_scope_syn.action,
        FilterAction::Discard,
        "valid scope + tcp-flags must still match the in-scope SYN (#2362 intact)"
    );

    // All-malformed address + the same tcp-flags -> fail closed even for a SYN.
    let bad_state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "syn-bad".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "drop-syn-bad-src".into(),
                source_addresses: vec!["not-an-ip".into()],
                tcp_flags: Some(0x02),
                action: "discard".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
    );
    let bad_syn = evaluate_filter(
        &bad_state,
        "inet:syn-bad",
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 50)),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)),
        PROTO_TCP,
        12345,
        443,
        0,
        syn_extra,
    );
    assert_eq!(
        bad_syn.action,
        FilterAction::Accept,
        "all-malformed address + tcp-flags must fail CLOSED, not broaden to match-any-SYN"
    );
}

/// A term mixing one VALID and one malformed address keeps the valid scope
/// (the malformed entry is dropped, the term stays constrained and matches the
/// valid prefix only). This guards against an over-correction that would fail
/// the whole term closed when ANY entry is bad.
#[test]
fn term_2400_partial_malformed_address_keeps_valid_scope() {
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "partial".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "drop-mixed".into(),
                source_addresses: vec!["203.0.113.0/24".into(), "garbage".into()],
                action: "discard".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
    );
    let in_valid = evaluate_filter(
        &state,
        "inet:partial",
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 50)),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)),
        PROTO_TCP,
        12345,
        443,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(
        in_valid.action,
        FilterAction::Discard,
        "the surviving valid prefix must still match (partial-malformed != all-malformed)"
    );
}

// =====================================================================
// #2505: firewall-filter protocol resolution uses the SHARED, normalizing
// resolver (ip_proto::proto_number) and fails CLOSED on an unresolvable
// token in a non-empty list. The pre-fix local parse_protocol recognized
// only tcp/udp/icmp/icmpv6/gre/ospf/ipip + bare numeric and silently
// dropped everything else; an all-dropped list disabled the protocol match
// so a `from protocol esp; then discard` term matched EVERY protocol
// (fail-WIDE).
// =====================================================================

// Build a single-term `discard` filter scoped to one `from protocol` token,
// returning the compiled FilterState result (Ok or the integrity Err).
fn filter_for_protocol(token: &str) -> Result<FilterState, SnapshotIntegrityError> {
    parse_filter_state(
        &[FirewallFilterSnapshot {
            name: "f".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "scoped".into(),
                protocols: vec![token.into()],
                action: "discard".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
        &[],
        "",
        "",
    )
}

// Assert a token resolves to a protocol-SCOPED term: the term discards ITS
// protocol and ACCEPTS (no match) a different one — proving the protocol
// match is enabled and not a fail-wide match-all.
fn assert_scoped_to(token: &str, want_proto: u8) {
    let state = filter_for_protocol(token)
        .unwrap_or_else(|e| panic!("token {token:?} should resolve, got {e}"));
    let term = state
        .filters
        .get("inet:f")
        .expect("filter compiled")
        .terms
        .first()
        .expect("one term");
    assert!(
        term.protocol_match_enabled,
        "token {token:?} must enable the protocol match (else the term is fail-wide match-all)"
    );

    // The scoped protocol is discarded.
    let hit = evaluate_filter(
        &state,
        "inet:f",
        v4(10, 0, 0, 1),
        v4(10, 0, 0, 2),
        want_proto,
        0,
        0,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(
        hit.action,
        FilterAction::Discard,
        "token {token:?} (proto {want_proto}) must be discarded by its own term"
    );

    // A DIFFERENT protocol must NOT match (proves it is not match-all).
    let other = if want_proto == PROTO_TCP {
        PROTO_UDP
    } else {
        PROTO_TCP
    };
    let miss = evaluate_filter(
        &state,
        "inet:f",
        v4(10, 0, 0, 1),
        v4(10, 0, 0, 2),
        other,
        0,
        0,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(
        miss.action,
        FilterAction::Accept,
        "token {token:?} term must NOT match a different protocol ({other}) — that would be fail-wide"
    );
}

#[test]
fn protocol_2505_named_protocols_resolve_scoped() {
    // The protocols the Go commit gate accepts but the stale local parser
    // dropped. Each must resolve to its IANA number AND produce a scoped term.
    assert_scoped_to("esp", 50);
    assert_scoped_to("ah", 51);
    assert_scoped_to("sctp", 132);
    assert_scoped_to("vrrp", 112);
    assert_scoped_to("igmp", 2);
    assert_scoped_to("pim", 103);
    assert_scoped_to("egp", 8);
}

#[test]
fn protocol_3393_ipv6_resolves_scoped() {
    // #3393 RED-on-revert guard: `from protocol ipv6` reaches the snapshot
    // VERBATIM as the name "ipv6" (filters.go emits term.Protocols unresolved,
    // unlike the application/NAT paths that pre-canonicalize to a number). The
    // Go filter commit gate (filterProtocolResolvable) accepts "ipv6" since
    // appid.ProtocolNumber("ipv6")==41 was closed, so proto_number — the Rust
    // mirror — must resolve it to 41 too. Without the "ipv6" arm this errors
    // with UnrepresentableFilterProtocol (commit/apply drift). Reverting the
    // ip_proto.rs arm makes this fail.
    assert_scoped_to("ipv6", 41);
    assert_scoped_to("IPv6", 41);
    assert_scoped_to(" ipv6 ", 41);
}

#[test]
fn protocol_2505_normalization_uppercase_and_whitespace() {
    // The stale local parser did not trim/lowercase. The shared resolver does,
    // matching the Go gate's strings.TrimSpace + ToLower.
    assert_scoped_to("GRE", 47);
    assert_scoped_to(" icmp ", PROTO_ICMP);
    assert_scoped_to("Esp", 50);
}

#[test]
fn carrier_16134_protocol_zero_is_exact_hopopt_not_wildcard() {
    // #16134 (c): "0" is a real exact protocol (HOPOPT) — the term enables
    // its protocol match and discards protocol-0 traffic only; it must not
    // collapse to the empty-list unconstrained shape.
    assert_scoped_to("0", 0);
    // Non-canonical numerics the Go SSOT rejects ("+6") fail the whole
    // snapshot closed, never decode to TCP. Reverting proto_number's
    // digit-only guard to `parse::<u8>()` flips this RED.
    let err = filter_for_protocol("+6")
        .expect_err("a non-canonical numeric protocol must fail the build closed");
    assert!(
        matches!(
            err,
            SnapshotIntegrityError::UnrepresentableFilterProtocol { .. }
        ),
        "expected UnrepresentableFilterProtocol, got {err:?}"
    );
}

#[test]
fn protocol_2505_junos_aliases_resolve() {
    // Gate<->dataplane parity: filterProtocolResolvable accepts these junos-*
    // aliases and they reach the snapshot VERBATIM (compileFilterFrom does no
    // alias resolution), so proto_number must resolve them too.
    assert_scoped_to("junos-tcp-any", PROTO_TCP);
    assert_scoped_to("junos-udp-any", PROTO_UDP);
    assert_scoped_to("junos-ping", PROTO_ICMP);
    assert_scoped_to("junos-gre", 47);
    assert_scoped_to("junos-ospf", 89);
    assert_scoped_to("junos-ip-in-ip", 4);
}

#[test]
fn filter_protocol_accept_set_subset_of_resolver() {
    // Contract guard (#3393): EVERY named token the Go firewall-filter commit
    // gate (config.filterProtocolResolvable, pkg/config/
    // compiler_validate_strict.go) accepts MUST resolve through proto_number,
    // because a filter's `from protocol <token>` reaches this snapshot path
    // VERBATIM (filters.go emits term.Protocols with no name->number
    // canonicalization). A token the gate accepts but proto_number cannot
    // resolve commits in Go yet fails snapshot compilation here with
    // UnrepresentableFilterProtocol — commit/apply drift (the #1961 / #3393
    // class). The numeric-token arm (0..=255) is covered separately.
    //
    // CAVEAT: this list is a HARDCODED mirror of the filterProtocolResolvable
    // named set — it is NOT a mechanical cross-language enumeration. The loop
    // only exercises the tokens written below, so it CANNOT notice a protocol
    // newly ADDED to that Go gate; this array MUST be updated in lockstep with
    // filterProtocolResolvable (and with proto_number above). The lockstep is
    // enforced on the Go side by pkg/config TestFilterProtocolNamedSetMatchesRustMirror,
    // which parses the named set out of BOTH this array and the Go gate source
    // and fails if they diverge — keep that pin green when editing either list.
    for token in [
        "tcp",
        "junos-tcp-any",
        "udp",
        "junos-udp-any",
        "icmp",
        "junos-icmp-all",
        "junos-ping",
        "icmpv6",
        "icmp6",
        "icmp-v6",
        "junos-icmp6-all",
        "junos-pingv6",
        "gre",
        "junos-gre",
        "ospf",
        "junos-ospf",
        "junos-ip-in-ip",
        "junos-ipip",
        "ipip",
        "ipv6",
        "egp",
        "igmp",
        "pim",
        "ah",
        "esp",
        "sctp",
        "vrrp",
    ] {
        assert!(
            proto_number(token).is_some(),
            "filterProtocolResolvable accepts {token:?} but proto_number does not \
             resolve it — Go commit-accept vs Rust-apply drift (#3393)"
        );
    }
}

// Build a single-term `discard` filter carrying the #3367
// `tcp_flags_unparseable` wire marker, returning the compiled FilterState
// result (Ok or the integrity Err).
fn filter_with_tcp_flags_unparseable(
    family: &str,
    unparseable: bool,
) -> Result<FilterState, SnapshotIntegrityError> {
    parse_filter_state(
        &[FirewallFilterSnapshot {
            name: "f".into(),
            family: family.into(),
            terms: vec![FirewallTermSnapshot {
                name: "flagged".into(),
                protocols: vec!["tcp".into()],
                tcp_flags_unparseable: unparseable,
                action: "discard".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
        &[],
        "",
        "",
    )
}

#[test]
fn tcp_flags_unparseable_marker_fails_closed_not_match_all() {
    // #3367 RED-on-revert: a filter term carrying the `tcp_flags_unparseable`
    // wire marker (the Go control plane could not parse the tcp-flags
    // expression) must reject the WHOLE snapshot — NOT compile into a term with
    // no tcp-flags constraint. Pre-fix the Go builder logged + left both masks
    // nil, and this compiler ignored the marker, so the term matched EVERY TCP
    // segment (a `then discard` term that should drop only a specific flag combo
    // would discard ALL TCP — fail-WIDE). Reverting the parse_term guard returns
    // Ok here, so this is non-tautological.
    let err = filter_with_tcp_flags_unparseable("inet", true)
        .expect_err("an unparseable tcp-flags marker must fail the build closed");
    match err {
        SnapshotIntegrityError::UnrepresentableFilterTCPFlags {
            family,
            filter,
            term,
        } => {
            assert_eq!(family, "inet");
            assert_eq!(filter, "f");
            assert_eq!(term, "flagged");
        }
        other => panic!("expected UnrepresentableFilterTCPFlags, got {other:?}"),
    }

    // A term WITHOUT the marker compiles fine (proves the guard is keyed on the
    // marker, not on every TCP-scoped term).
    filter_with_tcp_flags_unparseable("inet", false)
        .expect("a term without the unparseable marker must compile");
}

#[test]
fn tcp_flags_unparseable_error_names_the_family_for_reused_filter_names() {
    // Filter names can be reused across families; the diagnostic must name the
    // family carrying the unparseable marker.
    let err = filter_with_tcp_flags_unparseable("inet6", true)
        .expect_err("an unparseable tcp-flags marker must fail the build closed");
    match err {
        SnapshotIntegrityError::UnrepresentableFilterTCPFlags { family, .. } => {
            assert_eq!(family, "inet6");
        }
        other => panic!("expected UnrepresentableFilterTCPFlags, got {other:?}"),
    }
}

// =====================================================================
// #3723: firewall-filter CROSS-FIELD satisfiability backstop. A term whose
// resolved protocol constraint is PRESENT but incompatible with a
// co-configured L4 predicate (a port on a non-port-bearing protocol,
// tcp-flags on a non-TCP protocol, or icmp-type/code on a non-ICMP protocol)
// is a NEVER-MATCH. Because a filter falls through to the implicit ACCEPT on
// no-match, a `then discard`/`reject` term over such a pair silently fails
// OPEN. The Go commit gate (validateFilterCrossFieldStrict) is the primary
// defense; parse_filter_state is the helper-boundary backstop that rejects the
// whole snapshot (fail closed) for a leniently-loaded / drifted snapshot.
// =====================================================================

// Build a single-term `discard` filter with an arbitrary cross-field shape.
fn crossfield_filter(
    family: &str,
    protocols: Vec<String>,
    dst_ports: Vec<String>,
    tcp_flags: Option<u8>,
    icmp_types: Vec<u8>,
) -> Result<FilterState, SnapshotIntegrityError> {
    crossfield_filter_full(family, protocols, dst_ports, vec![], tcp_flags, None, icmp_types, vec![])
}

// Full-shape variant for #14445: source/destination except lists, forbidden
// tcp-flags half, and icmp codes.
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
fn crossfield_filter_full(
    family: &str,
    protocols: Vec<String>,
    dst_ports: Vec<String>,
    dst_ports_except: Vec<String>,
    tcp_flags: Option<u8>,
    tcp_flags_forbidden: Option<u8>,
    icmp_types: Vec<u8>,
    icmp_codes: Vec<u8>,
) -> Result<FilterState, SnapshotIntegrityError> {
    parse_filter_state(
        &[FirewallFilterSnapshot {
            name: "f".into(),
            family: family.into(),
            terms: vec![FirewallTermSnapshot {
                name: "x".into(),
                protocols,
                destination_ports: dst_ports,
                destination_ports_except: dst_ports_except,
                tcp_flags,
                tcp_flags_forbidden,
                icmp_types,
                icmp_codes,
                action: "discard".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
        &[],
        "",
        "",
    )
}

#[test]
fn filter_next_header_ext_14633_inet6_rejected_inet_compiles() {
    // #14633: an inet6 term whose protocol is an extension-header value
    // (43 = Routing) can never match — the walk resolves the chain to
    // its terminal protocol. Must fail closed; same value under inet
    // is an ordinary IPv4 protocol number and compiles.
    let err = crossfield_filter("inet6", vec!["43".into()], vec![], None, vec![])
        .expect_err("inet6 next-header 43 must fail the build closed");
    match err {
        SnapshotIntegrityError::UnsatisfiableFilterCrossField {
            family,
            predicate,
            protocol,
            ..
        } => {
            assert_eq!(family, "inet6");
            assert_eq!(predicate, "next-header-extension");
            assert_eq!(protocol, 43);
        }
        other => panic!("expected UnsatisfiableFilterCrossField, got {other:?}"),
    }
    crossfield_filter("inet", vec!["43".into()], vec![], None, vec![])
        .expect("inet protocol 43 compiles");
    crossfield_filter("inet6", vec!["tcp".into()], vec![], None, vec![])
        .expect("inet6 terminal protocol compiles");
}

#[test]
fn filter_crossfield_3723_port_on_nonport_protocol_rejected() {
    // H01: a destination-port on a non-port-bearing protocol (gre) is a
    // never-match. The backstop rejects the whole snapshot rather than compile a
    // silently-inert discard. Reverting the parse_term guard returns Ok here, so
    // this is non-tautological.
    let err = crossfield_filter("inet", vec!["gre".into()], vec!["80".into()], None, vec![])
        .expect_err("a port on gre must fail the build closed");
    match err {
        SnapshotIntegrityError::UnsatisfiableFilterCrossField {
            family,
            filter,
            term,
            predicate,
            protocol,
        } => {
            assert_eq!(family, "inet");
            assert_eq!(filter, "f");
            assert_eq!(term, "x");
            assert_eq!(predicate, "port");
            assert_eq!(protocol, crate::ip_proto::PROTO_GRE);
        }
        other => panic!("expected UnsatisfiableFilterCrossField, got {other:?}"),
    }
}

#[test]
fn filter_crossfield_3723_tcpflags_on_nontcp_rejected() {
    // H02: tcp-flags on a non-TCP protocol (udp — port-bearing but NOT TCP) is a
    // never-match.
    let err = crossfield_filter("inet", vec!["udp".into()], vec![], Some(0x02), vec![])
        .expect_err("tcp-flags on udp must fail the build closed");
    match err {
        SnapshotIntegrityError::UnsatisfiableFilterCrossField {
            predicate, protocol, ..
        } => {
            assert_eq!(predicate, "tcp-flags");
            assert_eq!(protocol, PROTO_UDP);
        }
        other => panic!("expected UnsatisfiableFilterCrossField, got {other:?}"),
    }
}

#[test]
fn filter_crossfield_3723_icmp_on_nonicmp_rejected() {
    // H03: an icmp-type on a non-ICMP protocol (tcp) is a never-match.
    let err = crossfield_filter("inet", vec!["tcp".into()], vec![], None, vec![8])
        .expect_err("icmp-type on tcp must fail the build closed");
    match err {
        SnapshotIntegrityError::UnsatisfiableFilterCrossField {
            predicate, protocol, ..
        } => {
            assert_eq!(predicate, "icmp-type/code");
            assert_eq!(protocol, PROTO_TCP);
        }
        other => panic!("expected UnsatisfiableFilterCrossField, got {other:?}"),
    }
}

#[test]
fn filter_crossfield_3723_mixed_list_rejected() {
    // M01: a mixed protocol list [tcp gre] with a port only enforces on tcp and
    // silently never-matches gre. The backstop rejects on the incompatible gre.
    let err = crossfield_filter(
        "inet",
        vec!["tcp".into(), "gre".into()],
        vec!["80".into()],
        None,
        vec![],
    )
    .expect_err("a mixed port-bearing/non-port list with a port must fail closed");
    match err {
        SnapshotIntegrityError::UnsatisfiableFilterCrossField {
            predicate, protocol, ..
        } => {
            assert_eq!(predicate, "port");
            assert_eq!(protocol, crate::ip_proto::PROTO_GRE);
        }
        other => panic!("expected UnsatisfiableFilterCrossField, got {other:?}"),
    }
}

#[test]
fn filter_crossfield_3723_family_named_for_reused_names() {
    // Filter names can be reused across families; the diagnostic must name the
    // family carrying the never-match term (M02: next-header lowers into
    // protocols, so an inet6 esp+port term hits the same backstop).
    let err = crossfield_filter("inet6", vec!["esp".into()], vec!["80".into()], None, vec![])
        .expect_err("an inet6 port-on-esp term must fail closed");
    match err {
        SnapshotIntegrityError::UnsatisfiableFilterCrossField { family, .. } => {
            assert_eq!(family, "inet6");
        }
        other => panic!("expected UnsatisfiableFilterCrossField, got {other:?}"),
    }
}

#[test]
fn filter_crossfield_3723_satisfiable_compiles() {
    // Positive controls — a satisfiable same-protocol term must still compile.
    crossfield_filter("inet", vec!["tcp".into()], vec!["22".into()], None, vec![])
        .expect("tcp + port compiles");
    crossfield_filter("inet", vec!["udp".into()], vec!["53".into()], None, vec![])
        .expect("udp + port compiles");
    crossfield_filter("inet", vec!["tcp".into()], vec![], Some(0x02), vec![])
        .expect("tcp + tcp-flags compiles");
    crossfield_filter("inet", vec!["icmp".into()], vec![], None, vec![8])
        .expect("icmp + icmp-type compiles");
    crossfield_filter(
        "inet",
        vec!["tcp".into(), "udp".into()],
        vec!["80".into()],
        None,
        vec![],
    )
    .expect("a fully port-bearing mixed list compiles");
}

#[test]
fn filter_crossfamily_icmp_15045_rejected_and_controls_compile() {
    // #15045 (A05-01): inet6 + proto 1 (icmp) + icmp-type, and inet + proto
    // 58 (icmpv6) + icmp-type, are never-matches: the family's packets carry
    // the other ICMP number. The backstop must fail the snapshot closed.
    // RED on revert of the family-aware icmp arm.
    for (family, proto_tok, proto_num, types) in [
        ("inet6", "icmp", 1u8, vec![128u8]),
        ("inet6", "1", 1u8, vec![128u8]),
        ("inet", "icmpv6", 58u8, vec![8u8]),
        ("inet", "58", 58u8, vec![8u8]),
    ] {
        let err = crossfield_filter(family, vec![proto_tok.into()], vec![], None, types)
            .expect_err("cross-family ICMP term must fail the build closed (#15045)");
        match err {
            SnapshotIntegrityError::UnsatisfiableFilterCrossField {
                family: fam,
                predicate,
                protocol,
                ..
            } => {
                assert_eq!(fam, family);
                assert_eq!(predicate, "icmp-type/code");
                assert_eq!(protocol, proto_num);
            }
            other => panic!("expected UnsatisfiableFilterCrossField, got {other:?}"),
        }
    }
    // Mixed list naming both ICMP numbers in one family still fails (the
    // sibling number can never match).
    let err = crossfield_filter(
        "inet6",
        vec!["icmp".into(), "icmpv6".into()],
        vec![],
        None,
        vec![128],
    )
    .expect_err("inet6 [icmp icmpv6] + icmp-type must fail closed (#15045)");
    match err {
        SnapshotIntegrityError::UnsatisfiableFilterCrossField {
            predicate,
            protocol,
            ..
        } => {
            assert_eq!(predicate, "icmp-type/code");
            assert_eq!(protocol, 1);
        }
        other => panic!("expected UnsatisfiableFilterCrossField, got {other:?}"),
    }
    // Controls: family-correct ICMP compiles, incl. icmp-code shape.
    crossfield_filter("inet6", vec!["icmpv6".into()], vec![], None, vec![128])
        .expect("inet6 + icmpv6 + icmp-type compiles");
    crossfield_filter("inet6", vec!["58".into()], vec![], None, vec![128])
        .expect("inet6 + 58 + icmp-type compiles");
    crossfield_filter_full(
        "inet6",
        vec!["icmpv6".into()],
        vec![],
        vec![],
        None,
        None,
        vec![128],
        vec![0],
    )
    .expect("inet6 + icmpv6 + icmp-type/code compiles");
    crossfield_filter("inet", vec!["icmp".into()], vec![], None, vec![8])
        .expect("inet + icmp + icmp-type compiles");
    crossfield_filter("inet", vec!["1".into()], vec![], None, vec![8])
        .expect("inet + 1 + icmp-type compiles");
    // Wrong-family protocol WITHOUT an icmp predicate stays out of scope.
    crossfield_filter("inet6", vec!["icmp".into()], vec![], None, vec![])
        .expect("inet6 + icmp without icmp-type compiles");
    crossfield_filter("inet", vec!["icmpv6".into()], vec![], None, vec![])
        .expect("inet + icmpv6 without icmp-type compiles");
}

#[test]
fn filter_crossfield_3723_no_protocol_is_enforceable() {
    // A port / tcp-flags / icmp predicate with NO protocol is legitimate and
    // enforceable for a FILTER (the matcher matches the port on whatever
    // port-bearing packet arrives, and the tcp-flags/icmp arms self-gate on the
    // packet protocol). The backstop must NOT reject these.
    crossfield_filter("inet", vec![], vec!["80".into()], None, vec![])
        .expect("port with no protocol is enforceable");
    crossfield_filter("inet", vec![], vec![], Some(0x02), vec![])
        .expect("tcp-flags with no protocol is enforceable");
    crossfield_filter("inet", vec![], vec![], None, vec![8])
        .expect("icmp-type with no protocol is enforceable");
}

// =====================================================================
// #14445 (DR19-H1): a NO-protocol term combining disjoint L4 families
// (ports/tcp-flags with icmp-type/code) is a never-match. The backstop
// must reject it even though protocols is empty; each predicate ALONE
// with no protocol, and ports+tcp-flags together, must still compile.
// =====================================================================

#[test]
fn filter_disjoint_noproto_14445_port_icmp_rejected() {
    let err = crossfield_filter("inet", vec![], vec!["80".into()], None, vec![8])
        .expect_err("no-protocol port+icmp-type must fail the build closed");
    match err {
        SnapshotIntegrityError::UnsatisfiableFilterCrossField {
            family,
            filter,
            term,
            predicate,
            protocol,
        } => {
            assert_eq!(family, "inet");
            assert_eq!(filter, "f");
            assert_eq!(term, "x");
            assert_eq!(predicate, "port+icmp-type/code");
            assert_eq!(protocol, 0);
        }
        other => panic!("expected UnsatisfiableFilterCrossField, got {other:?}"),
    }
}

#[test]
fn filter_disjoint_noproto_14445_except_and_code_rejected() {
    let err = crossfield_filter_full(
        "inet",
        vec![],
        vec![],
        vec!["80".into()],
        None,
        None,
        vec![8],
        vec![],
    )
    .expect_err("no-protocol port-except+icmp-type must fail closed");
    match err {
        SnapshotIntegrityError::UnsatisfiableFilterCrossField { predicate, protocol, .. } => {
            assert_eq!(predicate, "port+icmp-type/code");
            assert_eq!(protocol, 0);
        }
        other => panic!("expected UnsatisfiableFilterCrossField, got {other:?}"),
    }
    let err = crossfield_filter_full(
        "inet6",
        vec![],
        vec!["80".into()],
        vec![],
        None,
        None,
        vec![128],
        vec![0],
    )
    .expect_err("no-protocol port+icmp-code must fail closed");
    match err {
        SnapshotIntegrityError::UnsatisfiableFilterCrossField { family, predicate, .. } => {
            assert_eq!(family, "inet6");
            assert_eq!(predicate, "port+icmp-type/code");
        }
        other => panic!("expected UnsatisfiableFilterCrossField, got {other:?}"),
    }
}

#[test]
fn filter_disjoint_noproto_14445_tcpflags_icmp_rejected() {
    let err = crossfield_filter("inet", vec![], vec![], Some(0x02), vec![8])
        .expect_err("no-protocol tcp-flags+icmp-type must fail the build closed");
    match err {
        SnapshotIntegrityError::UnsatisfiableFilterCrossField { predicate, protocol, .. } => {
            assert_eq!(predicate, "tcp-flags+icmp-type/code");
            assert_eq!(protocol, 0);
        }
        other => panic!("expected UnsatisfiableFilterCrossField, got {other:?}"),
    }
    let err = crossfield_filter_full(
        "inet",
        vec![],
        vec![],
        vec![],
        None,
        Some(0x10),
        vec![8],
        vec![],
    )
    .expect_err("no-protocol forbidden-flags+icmp-type must fail closed");
    match err {
        SnapshotIntegrityError::UnsatisfiableFilterCrossField { predicate, .. } => {
            assert_eq!(predicate, "tcp-flags+icmp-type/code");
        }
        other => panic!("expected UnsatisfiableFilterCrossField, got {other:?}"),
    }
}

#[test]
fn filter_disjoint_noproto_14445_single_and_joint_tcp_compile() {
    crossfield_filter("inet", vec![], vec!["80".into()], None, vec![])
        .expect("port alone with no protocol compiles");
    crossfield_filter("inet", vec![], vec![], Some(0x02), vec![])
        .expect("tcp-flags alone with no protocol compiles");
    crossfield_filter("inet", vec![], vec![], None, vec![8])
        .expect("icmp-type alone with no protocol compiles");
    crossfield_filter("inet", vec![], vec!["80".into()], Some(0x02), vec![])
        .expect("port+tcp-flags with no protocol compiles");
}

// =====================================================================
// #15258 (A89-01): `is-fragment` (trailing fragments only since #14631)
// is disjoint from every L4 predicate — a trailing fragment has no L4
// header, so ports/except, tcp-flags and icmp-type/code can never be
// satisfied on the same packet. The backstop must reject the combined
// shape with predicate "is-fragment+l4"; is-fragment alone and
// is-fragment+protocol tcp must still compile.
// =====================================================================

fn crossfield_filter_fragment(
    family: &str,
    protocols: Vec<String>,
    dst_ports: Vec<String>,
    tcp_flags: Option<u8>,
    icmp_types: Vec<u8>,
) -> Result<FilterState, SnapshotIntegrityError> {
    parse_filter_state(
        &[FirewallFilterSnapshot {
            name: "f".into(),
            family: family.into(),
            terms: vec![FirewallTermSnapshot {
                name: "x".into(),
                protocols,
                destination_ports: dst_ports,
                tcp_flags,
                icmp_types,
                is_fragment: true,
                action: "discard".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
        &[],
        "",
        "",
    )
}

#[test]
fn filter_is_fragment_l4_15258_rejected() {
    for (family, ports, flags, types) in [
        ("inet", vec!["80".to_string()], None, vec![]),
        ("inet", vec![], Some(0x02), vec![]),
        ("inet", vec![], None, vec![8u8]),
        ("inet6", vec!["80".to_string()], None, vec![]),
    ] {
        let err = crossfield_filter_fragment(family, vec![], ports, flags, types)
            .expect_err("is-fragment + L4 predicate must fail the build closed (#15258)");
        match err {
            SnapshotIntegrityError::UnsatisfiableFilterCrossField { predicate, .. } => {
                assert_eq!(predicate, "is-fragment+l4");
            }
            other => panic!("expected UnsatisfiableFilterCrossField, got {other:?}"),
        }
    }
}

#[test]
fn filter_is_fragment_alone_15258_compiles() {
    crossfield_filter_fragment("inet", vec![], vec![], None, vec![])
        .expect("is-fragment alone compiles");
    crossfield_filter_fragment("inet", vec!["tcp".into()], vec![], None, vec![])
        .expect("is-fragment + protocol tcp compiles");
}

#[test]
fn filter_crossfield_3723_never_match_fails_open_at_runtime() {
    // L06 runtime guard: FABRICATE the never-match term the backstop normally
    // prevents (protocol gre + destination-port 80) and prove it matches NOTHING,
    // documenting the fail-OPEN #3723 closes — the operator's `then discard` is
    // dead and the traffic is admitted by the implicit accept. Built by cloning a
    // valid gre discard term (compiled without a port) and overriding the port
    // fields, so it exercises the REAL matcher (engine/matching.rs) end to end.
    let state = filter_for_protocol("gre").expect("gre discard term compiles");
    let base = state
        .filters
        .get("inet:f")
        .expect("filter compiled")
        .terms
        .first()
        .expect("one term")
        .clone();
    let never = FilterTerm {
        dest_ports: PortMatcher::Single(80),
        dest_port_constrained: true,
        counter: Arc::new(FilterTermCounter::default()),
        ..base
    };
    let mut filter: Filter = (**state.filters.get("inet:f").unwrap()).clone();
    filter.terms = vec![never];
    let mut st = FilterState::default();
    st.filters.insert("inet:f".into(), Arc::new(filter));

    // A GRE packet carries no L4 ports (dst_port 0): protocol matches gre, but
    // port 0 != 80 -> no match -> Accept (the discard never fires).
    let gre = evaluate_filter(
        &st,
        "inet:f",
        v4(10, 0, 0, 1),
        v4(10, 0, 0, 2),
        crate::ip_proto::PROTO_GRE,
        0,
        0,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(
        gre.action,
        FilterAction::Accept,
        "gre+port term never matches a gre packet (port 0) — the discard fails OPEN"
    );

    // A TCP:80 packet: protocol gre != tcp -> no match -> Accept.
    let tcp = evaluate_filter(
        &st,
        "inet:f",
        v4(10, 0, 0, 1),
        v4(10, 0, 0, 2),
        PROTO_TCP,
        1000,
        80,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(
        tcp.action,
        FilterAction::Accept,
        "gre+port term never matches a tcp:80 packet (protocol mismatch) — the discard fails OPEN"
    );
}

#[test]
fn protocol_2505_unresolvable_fails_closed_not_match_all() {
    // A non-empty list with an unresolvable token must reject the whole
    // snapshot (fail closed), NOT silently drop it into an empty match-all
    // term.
    let err = filter_for_protocol("bogusproto")
        .expect_err("an unresolvable protocol token must fail the build closed");
    match err {
        SnapshotIntegrityError::UnrepresentableFilterProtocol {
            family,
            filter,
            term,
            token,
        } => {
            assert_eq!(family, "inet");
            assert_eq!(filter, "f");
            assert_eq!(term, "scoped");
            assert_eq!(token, "bogusproto");
        }
        other => panic!("expected UnrepresentableFilterProtocol, got {other:?}"),
    }
}

#[test]
fn protocol_2505_error_names_the_family_for_reused_filter_names() {
    // Filter names can be reused across families. When the inet6 copy carries
    // the unresolvable token, the diagnostic must name family inet6 (not just
    // the ambiguous filter name) so the operator can find the offending filter.
    let bad_term = || FirewallTermSnapshot {
        name: "scoped".into(),
        protocols: vec!["bogusproto".into()],
        action: "discard".into(),
        ..Default::default()
    };
    let good_term = || FirewallTermSnapshot {
        name: "ok".into(),
        protocols: vec!["tcp".into()],
        action: "discard".into(),
        ..Default::default()
    };
    let err = parse_filter_state(
        &[
            FirewallFilterSnapshot {
                name: "dup".into(),
                family: "inet".into(),
                terms: vec![good_term()],
                ..Default::default()
            },
            FirewallFilterSnapshot {
                name: "dup".into(),
                family: "inet6".into(),
                terms: vec![bad_term()],
                ..Default::default()
            },
        ],
        &[],
        &[],
        "",
        "",
    )
    .expect_err("the inet6 filter's unresolvable token must fail the build closed");
    match err {
        SnapshotIntegrityError::UnrepresentableFilterProtocol {
            family,
            filter,
            term,
            token,
        } => {
            assert_eq!(family, "inet6", "the error must name the inet6 family");
            assert_eq!(filter, "dup");
            assert_eq!(term, "scoped");
            assert_eq!(token, "bogusproto");
        }
        other => panic!("expected UnrepresentableFilterProtocol, got {other:?}"),
    }
}

#[test]
fn protocol_2505_empty_list_is_unconstrained() {
    // An EMPTY input protocol list legitimately means "no protocol
    // constraint" — protocol_match_enabled=false, NOT an error.
    let state = parse_filter_state(
        &[FirewallFilterSnapshot {
            name: "f".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "any-proto".into(),
                protocols: vec![],
                action: "discard".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
        &[],
        "",
        "",
    )
    .expect("empty protocol list is not an error");
    let term = state
        .filters
        .get("inet:f")
        .expect("filter compiled")
        .terms
        .first()
        .expect("one term");
    assert!(
        !term.protocol_match_enabled,
        "an empty protocol list must leave the protocol match disabled (match-any constraint)"
    );
}

// Build a single-term `discard` filter carrying one of the #3406 unrepresentable
// wire markers, returning the compiled FilterState result (Ok or the integrity
// Err). The closure mutates a default term so each test sets exactly one marker.
fn filter_with_marked_term(
    family: &str,
    mark: impl FnOnce(&mut FirewallTermSnapshot),
) -> Result<FilterState, SnapshotIntegrityError> {
    let mut term = FirewallTermSnapshot {
        name: "marked".into(),
        action: "discard".into(),
        ..Default::default()
    };
    mark(&mut term);
    parse_filter_state(
        &[FirewallFilterSnapshot {
            name: "f".into(),
            family: family.into(),
            terms: vec![term],
            ..Default::default()
        }],
        &[],
        &[],
        "",
        "",
    )
}

#[test]
fn icmp_type_unrepresentable_marker_fails_closed_not_match_all() {
    // #3406 RED-on-revert: a term carrying the `icmp_type_unrepresentable` wire
    // marker (the Go control plane could not resolve a `from icmp-type` token to a
    // byte in 0..255) must reject the WHOLE snapshot — NOT compile into a term with
    // no ICMP constraint. Pre-#3406 the Go builder dropped the unresolved token; an
    // all-unresolvable list emitted an empty `icmp_types` vec, which this matcher
    // reads as "no constraint" → the term matched EVERY ICMP packet (a `then
    // discard` term that should drop only one type would discard ALL ICMP —
    // fail-WIDE). Reverting the parse_term guard returns Ok here.
    let err = filter_with_marked_term("inet", |t| t.icmp_type_unrepresentable = true)
        .expect_err("an unrepresentable icmp-type marker must fail the build closed");
    match err {
        SnapshotIntegrityError::UnrepresentableFilterICMP {
            family,
            filter,
            term,
            dimension,
        } => {
            assert_eq!(family, "inet");
            assert_eq!(filter, "f");
            assert_eq!(term, "marked");
            assert_eq!(dimension, "icmp-type");
        }
        other => panic!("expected UnrepresentableFilterICMP, got {other:?}"),
    }
    // A term WITHOUT the marker compiles fine (the guard is keyed on the marker).
    filter_with_marked_term("inet", |_| {})
        .expect("a term without the marker must compile");
}

#[test]
fn icmp_code_unrepresentable_marker_fails_closed() {
    // Sibling of the icmp-type guard for the code dimension; names inet6 to prove
    // the family is carried (filter names can be reused across families).
    let err = filter_with_marked_term("inet6", |t| t.icmp_code_unrepresentable = true)
        .expect_err("an unrepresentable icmp-code marker must fail the build closed");
    match err {
        SnapshotIntegrityError::UnrepresentableFilterICMP {
            family, dimension, ..
        } => {
            assert_eq!(family, "inet6");
            assert_eq!(dimension, "icmp-code");
        }
        other => panic!("expected UnrepresentableFilterICMP, got {other:?}"),
    }
}

#[test]
fn dscp_match_unrepresentable_marker_fails_closed_not_match_all() {
    // #3406 RED-on-revert: the `dscp_match_unrepresentable` marker (an unresolvable
    // `from dscp` MATCH token) must reject the whole snapshot. Pre-#3406 the Go
    // builder dropped the bad token; an all-unresolvable list left `dscp_values`
    // empty, which this matcher reads as "no DSCP constraint" → match all DSCPs
    // (fail-WIDE).
    let err = filter_with_marked_term("inet", |t| t.dscp_match_unrepresentable = true)
        .expect_err("an unrepresentable from-dscp match marker must fail the build closed");
    match err {
        SnapshotIntegrityError::UnrepresentableFilterDSCP {
            family,
            filter,
            term,
        } => {
            assert_eq!(family, "inet");
            assert_eq!(filter, "f");
            assert_eq!(term, "marked");
        }
        other => panic!("expected UnrepresentableFilterDSCP, got {other:?}"),
    }
}

#[test]
fn ports_unrepresentable_marker_fails_closed_not_narrowed() {
    // #6459 RED-on-revert: a term carrying the `ports_unrepresentable` wire
    // marker (the Go control plane could not resolve one of the term's
    // `{source,destination}-port[-except]` tokens, e.g. `[ ssh bogussvc ]`)
    // must reject the WHOLE snapshot — NOT compile a matcher over only the
    // surviving subset. Pre-fix the compiler dropped the unresolvable token
    // PER-TOKEN (`filter_map(parse_port_spec)`), so a partially-unresolvable
    // list on a `then discard`/`reject` term silently enforced a NARROWER port
    // set than the operator wrote: traffic to the dropped ports fell through
    // to the implicit accept (fail-OPEN). The term below carries a SURVIVING
    // port ("22") alongside the marker, so reverting the parse_term guard
    // returns Ok here (non-tautological).
    let err = filter_with_marked_term("inet", |t| {
        t.destination_ports = vec!["22".into(), "bogussvc".into()];
        t.ports_unrepresentable = true;
    })
    .expect_err("an unrepresentable ports marker must fail the build closed");
    match err {
        SnapshotIntegrityError::UnrepresentableFilterPorts {
            family,
            filter,
            term,
        } => {
            assert_eq!(family, "inet");
            assert_eq!(filter, "f");
            assert_eq!(term, "marked");
        }
        other => panic!("expected UnrepresentableFilterPorts, got {other:?}"),
    }
    // A term WITHOUT the marker compiles fine (the guard is keyed on the
    // marker, not on every port-scoped term).
    filter_with_marked_term("inet", |t| {
        t.destination_ports = vec!["22".into()];
    })
    .expect("a term without the marker must compile");
}

#[test]
fn ports_unrepresentable_error_names_the_family_for_reused_filter_names() {
    // Filter names can be reused across families; the diagnostic must name the
    // family carrying the marker.
    let err = filter_with_marked_term("inet6", |t| t.ports_unrepresentable = true)
        .expect_err("an unrepresentable ports marker must fail the build closed");
    match err {
        SnapshotIntegrityError::UnrepresentableFilterPorts { family, .. } => {
            assert_eq!(family, "inet6");
        }
        other => panic!("expected UnrepresentableFilterPorts, got {other:?}"),
    }
}

#[test]
fn address_unrepresentable_marker_fails_closed_not_narrowed() {
    // #6463 RED-on-revert: a term carrying the `address_unrepresentable` wire
    // marker (the Go control plane classified one of the term's literal
    // `from source-address` / `destination-address` tokens as not a parseable
    // IP/CIDR, e.g. `[ 10.0.0.0/8 garbage.example ]`) must reject the WHOLE
    // snapshot — NOT compile a matcher over only the surviving prefixes.
    // Pre-fix `parse_address` dropped the malformed token PER-TOKEN (its
    // `Err(_)` arm pushed nothing), so a partially-malformed list on a `then
    // discard`/`reject` term silently enforced a NARROWER address set than the
    // operator wrote: a host in the dropped range fell through to the implicit
    // accept (fail-OPEN). The term below carries a SURVIVING prefix alongside
    // the marker, so reverting the parse_term guard returns Ok here
    // (non-tautological).
    let err = filter_with_marked_term("inet", |t| {
        t.source_addresses = vec!["10.0.0.0/8".into(), "garbage.example".into()];
        t.address_unrepresentable = true;
    })
    .expect_err("an unrepresentable address marker must fail the build closed");
    match err {
        SnapshotIntegrityError::UnrepresentableFilterAddress {
            family,
            filter,
            term,
        } => {
            assert_eq!(family, "inet");
            assert_eq!(filter, "f");
            assert_eq!(term, "marked");
        }
        other => panic!("expected UnrepresentableFilterAddress, got {other:?}"),
    }
    // A term WITHOUT the marker compiles fine (the guard is keyed on the
    // marker, not on every address-scoped term).
    filter_with_marked_term("inet", |t| {
        t.source_addresses = vec!["10.0.0.0/8".into()];
    })
    .expect("a term without the marker must compile");
}

#[test]
fn address_zone_scoped_marker_fails_closed_not_dropped_10011() {
    // #10011 RED-on-revert: the Go filter classifier rejects `%zone` because
    // parse_address cannot represent an IPv6 scope. The tolerant Go path keeps
    // the raw token beside a surviving prefix and sets this marker; the Rust
    // preflight must reject the WHOLE snapshot rather than parse the prefix and
    // silently drop `fe80::1%eth0` per-token.
    let err = filter_with_marked_term("inet6", |t| {
        t.source_addresses = vec!["2001:db8::/32".into(), "fe80::1%eth0".into()];
        t.address_unrepresentable = true;
    })
    .expect_err("a zone-scoped address marker must fail the build closed");
    match err {
        SnapshotIntegrityError::UnrepresentableFilterAddress {
            family,
            filter,
            term,
        } => {
            assert_eq!(family, "inet6");
            assert_eq!(filter, "f");
            assert_eq!(term, "marked");
        }
        other => panic!("expected UnrepresentableFilterAddress, got {other:?}"),
    }
}

#[test]
fn from_unrepresentable_marker_fails_closed_not_widened() {
    // #9875 RED-on-revert: a term carrying the `from_unrepresentable` wire
    // marker (the term's `from` block carried a match leaf the dataplane does
    // NOT enforce — term.UnknownFrom, #3307 — or a value-bearing leaf written
    // with NO operand — term.ValuelessFrom, #8480) must reject the WHOLE
    // snapshot — NOT compile a matcher over only the surviving match set.
    // Pre-fix the Go builder emitted the surviving set, byte-identical to a
    // term authored without the leaf: an accept term over-permitted and a
    // discard/reject term over-dropped. The term below carries a SURVIVING
    // constraint (protocol tcp) alongside the marker, so reverting the
    // parse_term guard returns Ok here (non-tautological).
    let err = filter_with_marked_term("inet", |t| {
        t.protocols = vec!["tcp".into()];
        t.from_unrepresentable = true;
    })
    .expect_err("an unrepresentable from marker must fail the build closed");
    match err {
        SnapshotIntegrityError::UnrepresentableFilterFrom {
            family,
            filter,
            term,
        } => {
            assert_eq!(family, "inet");
            assert_eq!(filter, "f");
            assert_eq!(term, "marked");
        }
        other => panic!("expected UnrepresentableFilterFrom, got {other:?}"),
    }
    // A term WITHOUT the marker compiles fine (the guard is keyed on the
    // marker, not on every from-scoped term).
    filter_with_marked_term("inet", |t| {
        t.protocols = vec!["tcp".into()];
    })
    .expect("a term without the marker must compile");
}

#[test]
fn from_unrepresentable_error_names_the_family_for_reused_filter_names() {
    // Filter names can be reused across families; the diagnostic must name the
    // family carrying the marker.
    let err = filter_with_marked_term("inet6", |t| t.from_unrepresentable = true)
        .expect_err("an unrepresentable from marker must fail the build closed");
    match err {
        SnapshotIntegrityError::UnrepresentableFilterFrom { family, .. } => {
            assert_eq!(family, "inet6");
        }
        other => panic!("expected UnrepresentableFilterFrom, got {other:?}"),
    }
}

// #14446 helper: single-term filter with explicit address scope.
fn filter_with_address_scope(
    family: &str,
    source: Vec<String>,
    dest: Vec<String>,
    source_except: bool,
    dest_except: bool,
    constrained: bool,
) -> Result<FilterState, SnapshotIntegrityError> {
    let term = FirewallTermSnapshot {
        name: "scoped".into(),
        action: "discard".into(),
        source_addresses: source,
        destination_addresses: dest,
        source_except,
        destination_except: dest_except,
        source_constrained: constrained,
        destination_constrained: constrained,
        ..Default::default()
    };
    parse_filter_state(
        &[FirewallFilterSnapshot {
            name: "f".into(),
            family: family.into(),
            terms: vec![term],
            ..Default::default()
        }],
        &[],
        &[],
        "",
        "",
    )
}

#[test]
fn cross_family_address_scope_14446_rejects_wrong_family_only() {
    for (family, src, dst, sexc, dexc) in [
        ("inet6", vec!["10.0.0.0/8".to_string()], vec![], false, false),
        ("inet6", vec!["10.0.0.0/8".to_string()], vec![], true, false),
        ("inet6", vec![], vec!["10.0.0.0/8".to_string()], false, false),
        ("inet6", vec![], vec!["10.0.0.0/8".to_string()], false, true),
        ("inet", vec!["2001:db8::/32".to_string()], vec![], false, false),
        ("inet", vec![], vec!["2001:db8::/32".to_string()], false, true),
    ] {
        let err = filter_with_address_scope(family, src, dst, sexc, dexc, true)
            .expect_err("wrong-family-only constrained scope must fail the snapshot closed");
        match err {
            SnapshotIntegrityError::CrossFamilyFilterAddressScope {
                family: fam,
                filter,
                term,
                direction,
            } => {
                assert_eq!(fam, family);
                assert_eq!(filter, "f");
                assert_eq!(term, "scoped");
                assert!(direction == "source" || direction == "destination");
            }
            other => panic!("expected CrossFamilyFilterAddressScope, got {other:?}"),
        }
    }
}

#[test]
fn cross_family_address_scope_14446_controls_compile() {
    filter_with_address_scope("inet6", vec!["2001:db8::/32".into()], vec![], false, false, true)
        .expect("matched v6 scope under inet6 must compile");
    filter_with_address_scope("inet", vec!["10.0.0.0/8".into()], vec![], false, false, true)
        .expect("matched v4 scope under inet must compile");
    filter_with_address_scope(
        "inet6",
        vec!["10.0.0.0/8".into(), "2001:db8::/32".into()],
        vec![],
        false,
        false,
        true,
    )
    .expect("mixed scope under inet6 must compile");
    filter_with_address_scope("inet6", vec![], vec![], false, false, false)
        .expect("unconstrained direction must compile");
    filter_with_address_scope("inet6", vec![], vec![], false, false, true)
        .expect("defined-empty constrained scope must compile");
}

#[test]
fn filter_parse_port_spec_rejects_signed_6477() {
    // #6477 RED-on-revert: the filter-side port parser must reject a
    // non-canonical SIGNED token. Rust's u16 FromStr accepts a leading '+'
    // ("+80" -> Ok(80)), so the pre-fix `.parse::<u16>()` built Single(80) and
    // enforced it — while the Go commit gate, the Go capability gate, and the
    // policy-side Rust parser (parse_port_u16, #3606) all reject the token.
    // One of four port parsers being more lenient violates the #3606 agreement
    // invariant. A rejected token yields ZERO ranges: the direction stays
    // constrained (port_is_real) with PortMatcher::Any, so the matcher fails
    // the term closed (matches nothing) rather than enforcing 80. Reverting
    // the shared-helper routing restores Single(80) here — RED.
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "f".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "signed".into(),
                protocols: vec!["tcp".into()],
                destination_ports: vec!["+80".into()],
                action: "discard".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
    );
    let term = state
        .filters
        .get("inet:f")
        .expect("filter compiled")
        .terms
        .first()
        .expect("one term");
    assert!(
        term.dest_port_constrained,
        "a non-empty port token keeps the direction constrained"
    );
    assert!(
        matches!(term.dest_ports, PortMatcher::Any),
        "'+80' must be rejected (zero ranges -> PortMatcher::Any, fail closed); \
         a Single(80) here means the signed token was enforced (#6477)"
    );
    // Range endpoints are signed-checked too (mirrors the #3606 policy-side
    // pins): a signed low or high must reject the whole spec.
    for spec in ["+80-90", "80-+90"] {
        let state = make_filter_state(
            &[FirewallFilterSnapshot {
                name: "f".into(),
                family: "inet".into(),
                terms: vec![FirewallTermSnapshot {
                    name: "signed-range".into(),
                    protocols: vec!["tcp".into()],
                    destination_ports: vec![spec.into()],
                    action: "discard".into(),
                    ..Default::default()
                }],
                ..Default::default()
            }],
            &[],
        );
        let term = state
            .filters
            .get("inet:f")
            .expect("filter compiled")
            .terms
            .first()
            .expect("one term");
        assert!(
            matches!(term.dest_ports, PortMatcher::Any),
            "{spec:?} must be rejected (signed endpoint); a range here means a \
             signed endpoint was enforced (#6477)"
        );
    }
}

#[test]
fn dscp_rewrite_out_of_range_fails_closed_not_masked() {
    // #3715 RED-on-revert (Bug A): a `then dscp` REWRITE wire value outside the
    // 0..=63 6-bit range must reject the whole snapshot — NOT be masked into a
    // different valid code point. Pre-fix `parse_term` computed
    // `snap.dscp_rewrite.map(|v| v & 0x3f)`, so 110 & 0x3f == 46 (EF): a corrupt
    // byte actively marked traffic with a code point the operator never authored.
    // Reverting the preflight range check (and restoring the mask) makes this
    // compile Ok with dscp_rewrite == Some(46).
    let err = filter_with_marked_term("inet", |t| t.dscp_rewrite = Some(110))
        .expect_err("an out-of-range dscp rewrite must fail the build closed");
    match err {
        SnapshotIntegrityError::FilterDSCPOutOfRange {
            family,
            filter,
            term,
            dimension,
            value,
        } => {
            assert_eq!(family, "inet");
            assert_eq!(filter, "f");
            assert_eq!(term, "marked");
            assert_eq!(dimension, "rewrite");
            assert_eq!(value, 110, "the error must carry the raw offending byte, not 110 & 0x3f");
        }
        other => panic!("expected FilterDSCPOutOfRange, got {other:?}"),
    }
    // A rewrite at the top of the valid range (63) still compiles verbatim.
    let ok = filter_with_marked_term("inet", |t| t.dscp_rewrite = Some(63))
        .expect("a valid 0..=63 dscp rewrite must compile");
    assert_eq!(
        ok.filters
            .get("inet:f")
            .expect("filter compiled")
            .terms
            .first()
            .expect("one term")
            .dscp_rewrite,
        Some(63),
        "a valid rewrite must be carried verbatim (no masking)"
    );
}

#[test]
fn dscp_match_out_of_range_fails_closed_not_dropped() {
    // #3715 RED-on-revert (Bug B): a `from dscp` MATCH wire value >= 64 must reject
    // the whole snapshot. Pre-fix `build_u6_match_bitmap` silently SKIPPED any value
    // >= 64 (its `value < 64` guard) while `dscp_match_enabled` stayed true — a term
    // carrying [46, 64] appeared to match two selectors but silently matched only EF
    // (fail-WIDE / silently-wrong). Reverting the preflight range check makes this
    // compile Ok with the 64 dropped from the bitmap. inet6 names the family to
    // prove it is carried (filter names can be reused across families).
    let err = filter_with_marked_term("inet6", |t| t.dscp_values = vec![46, 64])
        .expect_err("an out-of-range dscp match value must fail the build closed");
    match err {
        SnapshotIntegrityError::FilterDSCPOutOfRange {
            family,
            dimension,
            value,
            ..
        } => {
            assert_eq!(family, "inet6");
            assert_eq!(dimension, "match");
            assert_eq!(value, 64, "the error must carry the first out-of-range value");
        }
        other => panic!("expected FilterDSCPOutOfRange, got {other:?}"),
    }
    // The boundary value 63 is in range; a fully in-range match set compiles and
    // keeps the DSCP match enabled.
    let ok = filter_with_marked_term("inet", |t| t.dscp_values = vec![0, 46, 63])
        .expect("a fully in-range dscp match set must compile");
    let term = ok
        .filters
        .get("inet:f")
        .expect("filter compiled")
        .terms
        .first()
        .expect("one term");
    assert!(
        term.dscp_match_enabled,
        "an in-range dscp match set must keep the DSCP match enabled"
    );
}

#[test]
fn flex_match_oversized_width_fails_closed_not_truncated() {
    // #3406 RED-on-revert: a present flex_match whose byte `length` is outside
    // 1..=4 (the value/mask wire fields are u32) must reject the whole snapshot.
    // Pre-#3406 the Go builder capped an oversized width to 4 and still emitted the
    // term, so only the truncated 4-byte window was compared and the match
    // BROADENED (fail-open); the matcher's `flex_enabled` derivation would also
    // silently disable an out-of-range flex (no constraint = match-any). Reverting
    // the parse_term guard returns Ok with the flex silently disabled.
    let err = filter_with_marked_term("inet", |t| {
        t.flex_match = Some(FlexMatchSnapshot {
            offset: 0,
            length: 5, // 5 bytes — exceeds the u32 wire value
            value: 0x1,
            mask: 0xFFFF_FFFF,
            match_start: String::new(),
        });
    })
    .expect_err("an oversized flex-match width must fail the build closed");
    match err {
        SnapshotIntegrityError::UnrepresentableFilterFlexMatch {
            family,
            filter,
            term,
            length,
        } => {
            assert_eq!(family, "inet");
            assert_eq!(filter, "f");
            assert_eq!(term, "marked");
            assert_eq!(length, 5);
        }
        other => panic!("expected UnrepresentableFilterFlexMatch, got {other:?}"),
    }

    // A representable 1..=4-byte flex compiles fine (the guard is keyed on the
    // out-of-range length, not on every flex term).
    filter_with_marked_term("inet", |t| {
        t.flex_match = Some(FlexMatchSnapshot {
            offset: 0,
            length: 4,
            value: 0x1,
            mask: 0xFFFF_FFFF,
            match_start: String::new(),
        });
    })
    .expect("a representable 4-byte flex must compile");
}

// #3296: an interface hook naming a filter NOT present in the compiled table
// must reject the whole snapshot (fail closed / preflight preserves prior
// good state), NOT leave the per-interface fast-path empty and fall through to
// the default Accept. This is the fail-on-revert canary: deleting the `else`
// arm in compiler.rs that raises MissingFilterRef turns the missing reference
// back into a silent Accept and flips these asserts.
#[test]
fn missing_filter_ref_3296_input_v4_rejects_not_accepts() {
    let ifaces = vec![crate::InterfaceSnapshot {
        name: "ge-0/0/0.0".into(),
        ifindex: 5,
        // typo: the defined filter is WAN_BLOCK; the hook names WAN-BLOCK
        filter_input_v4: "WAN-BLOCK".into(),
        ..Default::default()
    }];
    let err = parse_filter_state(
        &[FirewallFilterSnapshot {
            name: "WAN_BLOCK".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "deny-all".into(),
                action: "discard".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
        &ifaces,
        "",
        "",
    )
    .expect_err("a missing input filter reference must fail the build closed");
    match err {
        SnapshotIntegrityError::MissingFilterRef {
            interface,
            family,
            direction,
            filter,
        } => {
            assert_eq!(interface, "ge-0/0/0.0");
            assert_eq!(family, "inet");
            assert_eq!(direction, "input");
            assert_eq!(filter, "WAN-BLOCK");
        }
        other => panic!("expected MissingFilterRef, got {other:?}"),
    }
}

#[test]
fn missing_filter_ref_3296_output_v6_rejects_not_accepts() {
    // The output path is independently fail-open (no needs_tx_eval flag set
    // for a missing ref), so it must be covered too.
    let ifaces = vec![crate::InterfaceSnapshot {
        name: "ge-0/0/0.0".into(),
        ifindex: 5,
        filter_output_v6: "egress6-ghost".into(),
        ..Default::default()
    }];
    let err = parse_filter_state(&[], &[], &ifaces, "", "")
        .expect_err("a missing output v6 filter reference must fail the build closed");
    assert!(
        matches!(
            err,
            SnapshotIntegrityError::MissingFilterRef { ref direction, ref family, .. }
                if direction == "output" && family == "inet6"
        ),
        "expected MissingFilterRef output/inet6, got {err:?}"
    );
}

#[test]
fn missing_filter_ref_3296_lo0_input_rejects_not_accepts() {
    // lo0 host-bound filter (the protect-RE lockout hook) names a filter not
    // in the table → must reject, not silently leave lo0_filter_v4_fast None
    // (which falls through to Accept).
    let err = parse_filter_state(&[], &[], &[], "protect-re-typo", "")
        .expect_err("a missing lo0 input filter reference must fail the build closed");
    assert!(
        matches!(
            err,
            SnapshotIntegrityError::MissingFilterRef { ref interface, ref filter, .. }
                if interface == "lo0" && filter == "protect-re-typo"
        ),
        "expected MissingFilterRef lo0/protect-re-typo, got {err:?}"
    );
}

#[test]
fn defined_filter_ref_3296_compiles_cleanly() {
    // The positive control: a hook whose referenced filter IS defined must
    // compile (the gate only rejects DANGLING references).
    let ifaces = vec![crate::InterfaceSnapshot {
        name: "ge-0/0/0.0".into(),
        ifindex: 5,
        filter_input_v4: "WAN_BLOCK".into(),
        ..Default::default()
    }];
    let state = parse_filter_state(
        &[FirewallFilterSnapshot {
            name: "WAN_BLOCK".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "deny-all".into(),
                action: "discard".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
        &ifaces,
        "",
        "",
    )
    .expect("a defined filter reference must compile cleanly");
    assert!(
        state.iface_filter_v4_fast.contains_key(&5),
        "the resolved filter must be installed on the interface fast path"
    );
}

// Go->Rust fixture: the exact #2505 reproduction — `from protocol esp; then
// discard` must discard ONLY ESP, not all protocols. This is the fail-on-
// revert canary: restoring the stale local parse_protocol (which drops esp)
// turns the term into a match-all and BOTH of these asserts flip.
#[test]
fn protocol_2505_esp_discard_fixture_scopes_only_esp() {
    let state = filter_for_protocol("esp").expect("esp resolves");
    // ESP (proto 50) is discarded.
    let esp = evaluate_filter(
        &state,
        "inet:f",
        v4(10, 0, 0, 1),
        v4(10, 0, 0, 2),
        50,
        0,
        0,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(esp.action, FilterAction::Discard, "ESP must be discarded");
    // TCP is NOT discarded — the bug made this Discard (match-all).
    let tcp = evaluate_filter(
        &state,
        "inet:f",
        v4(10, 0, 0, 1),
        v4(10, 0, 0, 2),
        PROTO_TCP,
        12345,
        443,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(
        tcp.action,
        FilterAction::Accept,
        "TCP must NOT be discarded by a `from protocol esp` term — fail-wide regression (#2505)"
    );
}

// === #2506: source/destination-prefix-list expansion + `except` inversion ===
//
// The Go control plane resolves a `from source-prefix-list NAME [except]`
// reference to explicit CIDRs and sets the per-direction `source_except` /
// `destination_except` flag. These tests pin the Rust matcher half: a positive
// prefix set scopes the term to those prefixes; an `except` set inverts the
// membership so the term matches every address NOT in the set. They fail on a
// matcher that ignores the except flag (the inverted term would match the
// listed prefixes instead of excluding them — exactly the dropped-scope bug).

#[test]
fn prefix_list_positive_scopes_term_to_listed_addrs() {
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "f".into(),
            family: "inet".into(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "scoped-discard".into(),
                    source_addresses: vec!["10.0.0.0/24".into()],
                    action: "discard".into(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "default-accept".into(),
                    action: "accept".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
        &[],
    );
    // A source IN the prefix is discarded.
    let r = evaluate_filter(
        &state,
        "inet:f",
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
        IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1)),
        PROTO_TCP,
        1000,
        80,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(
        r.action,
        FilterAction::Discard,
        "in-prefix source must hit the scoped discard"
    );
    // A source OUT of the prefix falls through to accept.
    let r = evaluate_filter(
        &state,
        "inet:f",
        IpAddr::V4(Ipv4Addr::new(172, 16, 0, 5)),
        IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1)),
        PROTO_TCP,
        1000,
        80,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(
        r.action,
        FilterAction::Accept,
        "out-of-prefix source must NOT hit the scoped discard"
    );
}

#[test]
fn prefix_list_except_inverts_membership() {
    // `from destination-prefix-list internal except; then discard` — discard
    // everything EXCEPT destinations in 10.0.0.0/8.
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "f".into(),
            family: "inet".into(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "except-discard".into(),
                    destination_addresses: vec!["10.0.0.0/8".into()],
                    destination_except: true,
                    action: "discard".into(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "default-accept".into(),
                    action: "accept".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
        &[],
    );
    // A dest IN the except list is NOT discarded (falls through to accept).
    let r = evaluate_filter(
        &state,
        "inet:f",
        IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)),
        PROTO_TCP,
        1000,
        80,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(
        r.action,
        FilterAction::Accept,
        "a dest INSIDE the except list must be EXCLUDED from the discard (#2506) — \
         a matcher ignoring `except` would wrongly discard it"
    );
    // A dest OUTSIDE the except list IS discarded.
    let r = evaluate_filter(
        &state,
        "inet:f",
        IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        PROTO_TCP,
        1000,
        80,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(
        r.action,
        FilterAction::Discard,
        "a dest OUTSIDE the except list must be discarded (match-all-except)"
    );
}

#[test]
fn prefix_list_except_inverts_membership_v6() {
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "f6".into(),
            family: "inet6".into(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "except-discard".into(),
                    source_addresses: vec!["2001:db8::/32".into()],
                    source_except: true,
                    action: "discard".into(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "default-accept".into(),
                    action: "accept".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
        &[],
    );
    // Source inside the except set -> accepted (excluded from discard).
    let r = evaluate_filter(
        &state,
        "inet6:f6",
        "2001:db8::1".parse().unwrap(),
        "2001:db8::2".parse().unwrap(),
        PROTO_TCP,
        1000,
        80,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(r.action, FilterAction::Accept);
    // Source outside the except set -> discarded.
    let r = evaluate_filter(
        &state,
        "inet6:f6",
        "2001:dead::1".parse().unwrap(),
        "2001:db8::2".parse().unwrap(),
        PROTO_TCP,
        1000,
        80,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(r.action, FilterAction::Discard);
}

// === #2506 (Copilot): empty-resolution prefix-list scope must NOT fail open ===
//
// A `from source-prefix-list X` whose X is defined-but-empty (passes the strict
// gate) OR unresolved on the lenient/peer-sync path resolves to ZERO prefixes.
// The Go control plane still sets source_constrained=true (the operator wrote a
// scope), so the matcher must NOT collapse to match-any:
//   - positive (no except), empty -> match NOTHING (fail-closed).
//   - except, empty -> match ALL (Junos "not in {}").
// These fail on a matcher that derives `constrained` from the resolved list
// length, or whose empty guard returns a hardcoded false.

#[test]
fn empty_positive_prefix_list_scope_matches_nothing() {
    // `from source-prefix-list X; then discard` with X empty: constrained but
    // zero prefixes, no except -> the discard term must match NO source, so a
    // packet falls through to the default accept (it is NOT discarded).
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "f".into(),
            family: "inet".into(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "empty-scope-discard".into(),
                    source_addresses: vec![], // X resolved empty
                    source_constrained: true, // but a scope WAS specified
                    action: "discard".into(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "default-accept".into(),
                    action: "accept".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
        &[],
    );
    let r = evaluate_filter(
        &state,
        "inet:f",
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)),
        IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1)),
        PROTO_TCP,
        1000,
        80,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(
        r.action,
        FilterAction::Accept,
        "an empty positive prefix-list scope must match NOTHING (fail-closed) — \
         a matcher that collapses empty-constrained to match-any would DISCARD \
         this packet (#2506 Copilot)"
    );
}

#[test]
fn empty_positive_prefix_list_scope_accept_does_not_match_all() {
    // The fail-OPEN sibling: `from source-prefix-list X; then accept` with X
    // empty must NOT accept everything. A packet must NOT be accepted by this
    // term (it falls through to the terminal discard).
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "f".into(),
            family: "inet".into(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "empty-scope-accept".into(),
                    source_addresses: vec![],
                    source_constrained: true,
                    action: "accept".into(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "default-discard".into(),
                    action: "discard".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
        &[],
    );
    let r = evaluate_filter(
        &state,
        "inet:f",
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)),
        IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1)),
        PROTO_TCP,
        1000,
        80,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(
        r.action,
        FilterAction::Discard,
        "an empty positive prefix-list scope must NOT accept all traffic \
         (fail-open) — the packet must fall through to the terminal discard (#2506)"
    );
}

#[test]
fn empty_except_prefix_list_scope_matches_all() {
    // `from source-prefix-list X except; then discard` with X empty: "discard
    // sources NOT in {}" = discard ALL. A packet must be discarded.
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "f".into(),
            family: "inet".into(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "empty-except-discard".into(),
                    source_addresses: vec![], // X resolved empty
                    source_except: true,
                    source_constrained: true,
                    action: "discard".into(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "default-accept".into(),
                    action: "accept".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
        &[],
    );
    let r = evaluate_filter(
        &state,
        "inet:f",
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)),
        IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1)),
        PROTO_TCP,
        1000,
        80,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(
        r.action,
        FilterAction::Discard,
        "an empty `except` prefix-list scope must match ALL (sources not in {{}} = \
         all) — the matcher's empty guard must return `except` (#2506)"
    );
}

// #5097: the source_except POLARITY the Go control plane lowers for an
// UNRESOLVED sole `except` prefix-list is load-bearing at the matcher. This
// pairs the two snapshots to prove it:
//   - FIXED lowering (source_except=true, empty, constrained) -> the matcher's
//     empty-except guard returns `except` = match ALL, so a discard term drops
//     the packet (fail CLOSED).
//   - BUGGY lowering (source_except=false, empty, constrained) -> the empty
//     positive guard returns false = match NOTHING, so the discard term matches
//     no packet and traffic falls through to the terminal accept (fail OPEN).
// The Go fix flips the emitted flag from the second shape to the first; this
// test locks the matcher contract the fix depends on.
//
// FAIL-ON-REVERT: revert the `crate::prefix::nets_match` empty guard from
// `return except` to a hardcoded `return false` (the pre-#2506 collapse) and the
// FIXED-lowering assertion below flips Discard -> Accept and goes RED.
#[test]
fn unresolved_sole_except_polarity_is_load_bearing_5097() {
    let src = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
    let dst = IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1));

    // FIXED (#5097) lowering: unresolved sole except -> except=true, empty,
    // constrained. Discard term must match ALL -> packet discarded (fail closed).
    let fixed = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "f".into(),
            family: "inet".into(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "unresolved-except-discard".into(),
                    source_addresses: vec![], // unresolved -> no prefixes
                    source_except: true,      // ...but polarity preserved
                    source_constrained: true,
                    action: "discard".into(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "default-accept".into(),
                    action: "accept".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
        &[],
    );
    let r = evaluate_filter(
        &fixed, "inet:f", src, dst, PROTO_TCP, 1000, 80, 0, TermMatchExtra::default(),
    );
    assert_eq!(
        r.action,
        FilterAction::Discard,
        "the FIXED #5097 lowering (unresolved sole except -> except=true) must \
         match ALL and DISCARD (fail closed); a matcher whose empty-except guard \
         returns match-none reintroduces the fail-OPEN"
    );

    // BUGGY (pre-#5097) lowering: the `continue` dropped the polarity, emitting
    // except=false. Empty positive scope matches NOTHING, so the discard term
    // never fires and the packet falls through to the terminal accept (fail
    // OPEN). This asserts the flag — not the empty list — decides the outcome.
    let buggy = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "f".into(),
            family: "inet".into(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "lost-polarity-discard".into(),
                    source_addresses: vec![],
                    source_except: false, // #5097 bug: polarity lost
                    source_constrained: true,
                    action: "discard".into(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "default-accept".into(),
                    action: "accept".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
        &[],
    );
    let r = evaluate_filter(
        &buggy, "inet:f", src, dst, PROTO_TCP, 1000, 80, 0, TermMatchExtra::default(),
    );
    assert_eq!(
        r.action,
        FilterAction::Accept,
        "the BUGGY pre-#5097 lowering (except=false) matches NOTHING -> the \
         discard never fires -> fail OPEN. Proves source_except is load-bearing."
    );
}

#[test]
fn except_v4_list_does_not_constrain_v6_packet() {
    // Cross-family: `from source-prefix-list X except` where X is v4-only. For a
    // v6 packet, the v6 vec is empty but the direction is constrained + except,
    // so the empty guard returns `except` = true: a v6 source is trivially "not
    // in" a v4 list -> the except term matches it. A v4 source inside X does NOT
    // match (it IS in the except set); a v4 source outside X matches.
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "f".into(),
            family: "inet".into(), // family label is the filter's; terms carry both
            terms: vec![
                FirewallTermSnapshot {
                    name: "v4-except-discard".into(),
                    source_addresses: vec!["10.0.0.0/8".into()],
                    source_except: true,
                    source_constrained: true,
                    action: "discard".into(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "default-accept".into(),
                    action: "accept".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
        &[],
    );
    // v6 packet: matches the except term (not in the v4 list) -> discarded.
    let r = evaluate_filter(
        &state,
        "inet:f",
        "2001:db8::1".parse().unwrap(),
        "2001:db8::2".parse().unwrap(),
        PROTO_TCP,
        1000,
        80,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(
        r.action,
        FilterAction::Discard,
        "a v6 source is 'not in' a v4-only except list -> the except term must \
         match it (the v4 list does not constrain v6) (#2506)"
    );
    // v4 source INSIDE the except list -> NOT discarded (it IS in the set).
    let r = evaluate_filter(
        &state,
        "inet:f",
        IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)),
        IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1)),
        PROTO_TCP,
        1000,
        80,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(r.action, FilterAction::Accept);
    // v4 source OUTSIDE the except list -> discarded.
    let r = evaluate_filter(
        &state,
        "inet:f",
        IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1)),
        PROTO_TCP,
        1000,
        80,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(r.action, FilterAction::Discard);
}

// ---------------------------------------------------------------------------
// #2544 as narrowed by #14632: firewall-filter fall-through is ONLY the
// authored `then next term` (Action == "", next_term == true). Such a term
// APPLIES its modifiers and FALLS THROUGH to the next term. A modifier-only
// term (only count/log/forwarding-class/policer/dscp, next_term == false)
// instead TERMINATES as Accept — Junos nonterminating actions carry an
// implicit accept (see `modifier_only_term_implicit_accept_14632` below).
// ---------------------------------------------------------------------------

#[test]
fn fallthrough_explicit_next_term_reaches_later_discard() {
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "ft".into(),
            family: "inet".into(),
            terms: vec![
                // term1: matches the test 5-tuple, `then next term` (no
                // terminating action) -> must fall through.
                FirewallTermSnapshot {
                    name: "count-then-next".into(),
                    protocols: vec!["tcp".into()],
                    destination_ports: vec!["80".into()],
                    action: String::new(),
                    next_term: true,
                    count: "ft-hits".into(),
                    ..Default::default()
                },
                // term2: same match, discards.
                FirewallTermSnapshot {
                    name: "drop-web".into(),
                    protocols: vec!["tcp".into()],
                    destination_ports: vec!["80".into()],
                    action: "discard".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
        &[],
    );
    let r = evaluate_filter_counted(
        &state,
        "inet:ft",
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_TCP,
        40000,
        80,
        0,
        TermMatchExtra::default(),
        1400,
    );
    // Fell through term1 (Accept on master) and was discarded by term2.
    assert_eq!(r.action, FilterAction::Discard);
    // Modifier (count) on the fall-through term still applied.
    let filter = state.filters.get("inet:ft").expect("filter");
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(filter.terms[0].counter.packets(), 1);
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(filter.terms[0].counter.bytes(), 1400);
    // #14656: counters are coalesced per-thread in every build; flush before asserting.
}

#[test]
fn modifier_only_term_implicit_accept_14632() {
    // #14632 acceptance cell: a modifier-only term (`then count bgp;`,
    // empty action, NO authored next_term) ahead of a final discard must
    // TERMINATE as Accept for tcp/179 — Junos nonterminating actions carry
    // an implicit accept. Only authored `next term` falls through.
    // FAIL-ON-REVERT: restoring
    // `continue_term: snap.action.is_empty() && ...` makes this Discard.
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "mo".into(),
            family: "inet".into(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "count-bgp".into(),
                    protocols: vec!["tcp".into()],
                    destination_ports: vec!["179".into()],
                    action: String::new(),
                    next_term: false, // modifier-only, no authored `next term`
                    count: "bgp".into(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "drop-rest".into(),
                    protocols: vec!["tcp".into()],
                    action: "discard".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
        &[],
    );
    let filter = state.filters.get("inet:mo").expect("filter");
    assert!(
        !filter.terms[0].continue_term,
        "modifier-only term must NOT compile to fall-through (#14632 implicit accept)"
    );
    let r = evaluate_filter_counted(
        &state,
        "inet:mo",
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_TCP,
        40000,
        179,
        0,
        TermMatchExtra::default(),
        1400,
    );
    assert_eq!(
        r.action,
        FilterAction::Accept,
        "modifier-only `then count bgp;` must implicitly accept tcp/179, not fall through to discard (#14632)"
    );
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    // The count modifier still fired before terminating.
    assert_eq!(filter.terms[0].counter.packets(), 1);
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(filter.terms[0].counter.bytes(), 1400);
    // #14656: counters are coalesced per-thread in every build; flush before asserting.
}

#[test]
fn fallthrough_terminal_term_still_returns_immediately() {
    // A terminating term (accept) must NOT over-continue: a matching accept term
    // returns Accept even though a later discard term also matches.
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "term".into(),
            family: "inet".into(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "accept-web".into(),
                    protocols: vec!["tcp".into()],
                    destination_ports: vec!["80".into()],
                    action: "accept".into(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "drop-web".into(),
                    protocols: vec!["tcp".into()],
                    destination_ports: vec!["80".into()],
                    action: "discard".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
        &[],
    );
    let r = evaluate_filter(
        &state,
        "inet:term",
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_TCP,
        40000,
        80,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(r.action, FilterAction::Accept);
}

#[test]
fn fallthrough_no_later_match_uses_default_accept_with_modifiers() {
    // term1 matches and falls through (count); term2 does NOT match. With no
    // terminating term reached, the implicit default Accept applies, but the
    // fall-through modifier (count) still fired.
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "ftd".into(),
            family: "inet".into(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "count-next".into(),
                    protocols: vec!["tcp".into()],
                    destination_ports: vec!["80".into()],
                    action: String::new(),
                    next_term: true,
                    count: "ftd-hits".into(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "drop-telnet".into(),
                    protocols: vec!["tcp".into()],
                    destination_ports: vec!["23".into()],
                    action: "discard".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
        &[],
    );
    let r = evaluate_filter_counted(
        &state,
        "inet:ftd",
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_TCP,
        40000,
        80,
        0,
        TermMatchExtra::default(),
        1400,
    );
    assert_eq!(r.action, FilterAction::Accept);
    let filter = state.filters.get("inet:ftd").expect("filter");
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(filter.terms[0].counter.packets(), 1);
    // #14656: counters are coalesced per-thread in every build; flush before asserting.
}

#[test]
fn fallthrough_tx_selection_applies_forwarding_class_then_discards() {
    // TX-selection path: a fall-through term sets a forwarding-class and falls
    // through; a later term discards. The forwarding-class modifier is applied
    // (accumulated) AND the terminal discard is honored.
    let ifaces = vec![crate::InterfaceSnapshot {
        name: "reth0.80".into(),
        ifindex: 7,
        filter_output_v4: "tx-ft".into(),
        ..Default::default()
    }];
    let state = parse_filter_state(
        &[FirewallFilterSnapshot {
            name: "tx-ft".into(),
            family: "inet".into(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "fc-next".into(),
                    protocols: vec!["tcp".into()],
                    destination_ports: vec!["80".into()],
                    action: String::new(),
                    next_term: true,
                    forwarding_class: "expedited".into(),
                    count: "tx-ft-hits".into(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "drop-web".into(),
                    protocols: vec!["tcp".into()],
                    destination_ports: vec!["80".into()],
                    action: "discard".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
        &[],
        &ifaces,
        "",
        "",
    )
    .expect("filter state compiles");
    let result = evaluate_interface_output_filter_tx_selection_counted(
        &state,
        7,
        false,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_TCP,
        40000,
        80,
        0,
        TermMatchExtra::default(),
        1514,
    );
    assert_eq!(result.action, FilterAction::Discard);
    assert_eq!(result.forwarding_class, Some("expedited"));
    let filter = state.filters.get("inet:tx-ft").expect("filter");
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(filter.terms[0].counter.packets(), 1);
    // #14656: counters are coalesced per-thread in every build; flush before asserting.
}

// ---------------------------------------------------------------------------
// #5142 (security, filter fail-open): a term carrying a REAL terminating action
// (discard/reject/accept) AND next_term=true is a contradiction. The runtime
// must FAIL CLOSED — the terminating deny MUST apply, the fall-through bit must
// NEVER suppress it (vSRX filter semantics). The Go commit gate rejects the
// contradiction, but the tolerant peer-sync path could still deliver such a
// snapshot, so the compiler treats a nonempty action as terminating regardless
// of next_term (continue_term := next_term && action.is_empty() &&
// routing_instance.is_empty(), #14632).
//
// FAIL-ON-REVERT: dropping the `action.is_empty()` conjunct (falling through
// on next_term alone) and the discard/reject asserts below go RED — the term
// falls through and the implicit default Accept survives (fail-OPEN).
// ---------------------------------------------------------------------------

#[test]
fn terminal_discard_with_next_term_still_discards_5142() {
    // A single term: `then discard` AND next_term=true (the #5142 contradiction
    // a mixed-version peer could deliver). The deny MUST apply — the fall-through
    // bit must not suppress it. There is no later term, so a fall-through would
    // return the implicit default Accept (the fail-OPEN bug).
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "deny".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "drop-web".into(),
                protocols: vec!["tcp".into()],
                destination_ports: vec!["80".into()],
                action: "discard".into(),
                next_term: true, // contradiction: terminal + fall-through
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
    );
    // The compiler must NOT mark a term with a real terminal action as a
    // fall-through, even though next_term is set.
    let filter = state.filters.get("inet:deny").expect("filter");
    assert!(
        !filter.terms[0].continue_term,
        "a term with a terminal action must terminate, not fall through (#5142)"
    );
    let r = evaluate_filter(
        &state,
        "inet:deny",
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_TCP,
        40000,
        80,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(
        r.action,
        FilterAction::Discard,
        "discard+next_term must apply the deny, not fall through to implicit Accept (#5142)"
    );
}

#[test]
fn terminal_reject_with_next_term_still_rejects_5142() {
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "deny".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "reject-web".into(),
                protocols: vec!["tcp".into()],
                destination_ports: vec!["80".into()],
                action: "reject".into(),
                next_term: true,
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
    );
    let r = evaluate_filter(
        &state,
        "inet:deny",
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_TCP,
        40000,
        80,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(
        r.action,
        FilterAction::Reject(RejectMessage::ADMIN_PROHIBITED),
        "reject+next_term must apply the deny, not fall through (#5142)"
    );
}

#[test]
fn terminal_discard_with_next_term_beats_later_accept_5142() {
    // A discard+next_term term ahead of an `accept` term for the same 5-tuple:
    // the fail-OPEN bug would fall through term0 and ACCEPT at term1. Fail-closed
    // the discard terminates at term0.
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "order".into(),
            family: "inet".into(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "drop-web".into(),
                    protocols: vec!["tcp".into()],
                    destination_ports: vec!["80".into()],
                    action: "discard".into(),
                    next_term: true,
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "accept-all".into(),
                    protocols: vec!["tcp".into()],
                    action: "accept".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
        &[],
    );
    let r = evaluate_filter(
        &state,
        "inet:order",
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_TCP,
        40000,
        80,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(r.action, FilterAction::Discard);
}

#[test]
fn modifier_only_next_term_still_falls_through_5142() {
    // The valid #2544/#3427 case must be UNCHANGED by the #5142 fix: a
    // modifier-only term (empty action) with next_term=true falls through and a
    // later discard term applies.
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "mo".into(),
            family: "inet".into(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "count-next".into(),
                    protocols: vec!["tcp".into()],
                    destination_ports: vec!["80".into()],
                    action: String::new(), // modifier-only — no terminal
                    next_term: true,
                    count: "mo-hits".into(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "drop-web".into(),
                    protocols: vec!["tcp".into()],
                    destination_ports: vec!["80".into()],
                    action: "discard".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
        &[],
    );
    let filter = state.filters.get("inet:mo").expect("filter");
    assert!(
        filter.terms[0].continue_term,
        "modifier-only next-term term must still fall through (#2544/#3427)"
    );
    let r = evaluate_filter(
        &state,
        "inet:mo",
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_TCP,
        40000,
        80,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(
        r.action,
        FilterAction::Discard,
        "modifier-only next-term must fall through to the later discard"
    );
}

// ---------------------------------------------------------------------------
// #2573: the cached TX-selection path must record EVERY matched `then count`
// term, not just the last. With #2544 fall-through a single packet can match
// two count terms on the same flow-cache key; the old single-Arc slot kept only
// the last, so the earlier fall-through count term was silently under-counted on
// the cached replay path (the uncached full-eval path counted both).
//
// FAIL-ON-REVERT: reverting `merge_matched_cached_modifiers` to
// `acc.counter = Some(term.counter.clone())` (last-only) makes the cached result
// carry one counter and replay increments only the terminal term — the
// `terms[0].counter` assert below then fails RED.
// ---------------------------------------------------------------------------

#[test]
fn cached_tx_selection_records_all_fallthrough_count_terms() {
    // Two fall-through `then count` terms both match the same 5-tuple, followed
    // by a terminating accept. The output filter is the TX-selection filter.
    let ifaces = vec![crate::InterfaceSnapshot {
        name: "reth0.80".into(),
        ifindex: 9,
        filter_output_v4: "multi-count".into(),
        ..Default::default()
    }];
    let state = parse_filter_state(
        &[FirewallFilterSnapshot {
            name: "multi-count".into(),
            family: "inet".into(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "count-a".into(),
                    protocols: vec!["tcp".into()],
                    destination_ports: vec!["80".into()],
                    action: String::new(),
                    next_term: true,
                    count: "count-a-hits".into(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "count-b".into(),
                    protocols: vec!["tcp".into()],
                    destination_ports: vec!["80".into()],
                    action: String::new(),
                    next_term: true,
                    count: "count-b-hits".into(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "accept-rest".into(),
                    protocols: vec!["tcp".into()],
                    destination_ports: vec!["80".into()],
                    action: "accept".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
        &[],
        &ifaces,
        "",
        "",
    )
    .expect("filter state compiles");

    let filter = state
        .iface_filter_out_v4_fast
        .get(&9)
        .expect("output filter present");
    // The compiler must mark the first two terms as fall-through count terms.
    assert!(filter.terms[0].continue_term && filter.terms[0].has_count);
    assert!(filter.terms[1].continue_term && filter.terms[1].has_count);

    let src = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let cached = evaluate_filter_ref_tx_selection_cached(filter, src, dst, PROTO_TCP, 40000, 80, 0);

    // The cached descriptor must carry BOTH matched count terms (deduped to 2).
    assert_eq!(
        cached.counters.len(),
        2,
        "cached TX-selection must record every matched `then count` term, not just the last"
    );
    assert_eq!(cached.action, FilterAction::Accept);

    // Replay exactly as the flow-cache hit path does: record each cached counter.
    cached.counters.for_each(|counter| {
        crate::filter::record_filter_counter(counter, 1500);
    });

    // #18825 (first-bad 780e97f955, #14932/#14656; same mechanism as #18821):
    // hit counters are coalesced per thread and become visible only on flush;
    // recording counter B switch-flushes A but leaves B pending, so flush
    // before reading the term counters back.
    crate::filter::flush_recorded_filter_counters();

    // BOTH fall-through count terms must have incremented on the cached replay.
    // Revert to last-only and terms[0] stays 0 -> this assert fails RED.
    assert_eq!(
        filter.terms[0].counter.packets(),
        1,
        "first fall-through count term must increment on the cached path"
    );
    assert_eq!(filter.terms[0].counter.bytes(), 1500);
    assert_eq!(
        filter.terms[1].counter.packets(),
        1,
        "second fall-through count term must increment on the cached path"
    );
    assert_eq!(filter.terms[1].counter.bytes(), 1500);
}

// ---------------------------------------------------------------------------
// #2616: a fall-through `then { log; next term; }` term followed by a terminal
// discard/reject must report the FINAL verdict (deny) in its RT_FLOW log action,
// not the Accept placeholder the fall-through term carries. Pre-fix the
// log_match action was term.action (Accept) — the event lied "permit" while the
// packet was denied. These FAIL on master (assert Discard/Reject, master
// returns Accept on log_match.action) and pass with normalize_log_match_action.
// ---------------------------------------------------------------------------

#[test]
fn fallthrough_log_action_follows_terminal_discard() {
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "lt".into(),
            family: "inet".into(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "log-first".into(),
                    protocols: vec!["tcp".into()],
                    destination_ports: vec!["443".into()],
                    action: String::new(),
                    next_term: true,
                    log: true,
                    syslog: false,
                    reject_message_type: String::new(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "deny-web".into(),
                    protocols: vec!["tcp".into()],
                    destination_ports: vec!["443".into()],
                    action: "discard".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
        &[],
    );
    let r = evaluate_filter(
        &state,
        "inet:lt",
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_TCP,
        40000,
        443,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(r.action, FilterAction::Discard);
    let lm = r
        .log_match
        .expect("fall-through log term must emit a log_match");
    // Identity is the fall-through logging term (term 0), but the action must be
    // the terminal verdict, NOT the Accept placeholder.
    assert_eq!(lm.term_id, 0);
    assert_eq!(
        lm.action,
        FilterAction::Discard,
        "RT_FLOW log action must follow the terminal verdict (#2616)"
    );
}

#[test]
fn fallthrough_log_action_follows_terminal_reject() {
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "lr".into(),
            family: "inet6".into(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "log-first".into(),
                    protocols: vec!["tcp".into()],
                    destination_ports: vec!["443".into()],
                    action: String::new(),
                    next_term: true,
                    log: true,
                    syslog: false,
                    reject_message_type: String::new(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "reject-web".into(),
                    protocols: vec!["tcp".into()],
                    destination_ports: vec!["443".into()],
                    action: "reject".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
        &[],
    );
    let r = evaluate_filter(
        &state,
        "inet6:lr",
        IpAddr::V6("2001:db8::1".parse().unwrap()),
        IpAddr::V6("2001:db8::2".parse().unwrap()),
        PROTO_TCP,
        40000,
        443,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(r.action, FilterAction::Reject(RejectMessage::ADMIN_PROHIBITED));
    let lm = r
        .log_match
        .expect("fall-through log term must emit a log_match");
    assert_eq!(
        lm.action,
        FilterAction::Reject(RejectMessage::ADMIN_PROHIBITED),
        "RT_FLOW log action must follow the terminal reject (#2616)"
    );
}

#[test]
fn fallthrough_log_action_terminating_log_term_unchanged() {
    // Regression guard: a terminating logging term still reports its OWN action
    // (here Accept) — normalization is a no-op because term.action == acc.action.
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "la".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "log-accept".into(),
                protocols: vec!["tcp".into()],
                destination_ports: vec!["443".into()],
                action: "accept".into(),
                log: true,
                syslog: false,
                reject_message_type: String::new(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
    );
    let r = evaluate_filter(
        &state,
        "inet:la",
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_TCP,
        40000,
        443,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(r.action, FilterAction::Accept);
    assert_eq!(r.log_match.expect("log_match").action, FilterAction::Accept);
}

// ---------------------------------------------------------------------------
// #2618: the log-only helper (evaluate_interface_filter_log_match) must share
// the full evaluator's latest-matched-logging-term semantics. With two matched
// `then { log; next term; }` terms, both the full evaluator and the log-only
// helper must point at the SECOND term, and (with a terminal discard) both must
// report the terminal action. Pre-fix the log-only helper returned the FIRST
// term and the placeholder Accept.
// ---------------------------------------------------------------------------

#[test]
fn log_only_helper_matches_full_evaluator_latest_term_and_action() {
    let state = make_filter_state_with_interfaces(
        &[FirewallFilterSnapshot {
            name: "two-log".into(),
            family: "inet".into(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "log-a".into(),
                    protocols: vec!["tcp".into()],
                    destination_ports: vec!["443".into()],
                    action: String::new(),
                    next_term: true,
                    log: true,
                    syslog: false,
                    reject_message_type: String::new(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "log-b".into(),
                    protocols: vec!["tcp".into()],
                    destination_ports: vec!["443".into()],
                    action: String::new(),
                    next_term: true,
                    log: true,
                    syslog: false,
                    reject_message_type: String::new(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "deny-web".into(),
                    protocols: vec!["tcp".into()],
                    destination_ports: vec!["443".into()],
                    action: "discard".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
        &[crate::InterfaceSnapshot {
            ifindex: 7,
            filter_input_v4: "two-log".into(),
            ..Default::default()
        }],
    );
    let src = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10));
    let dst = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20));

    let full = evaluate_interface_filter_counted(
        &state,
        7,
        false,
        src,
        dst,
        PROTO_TCP,
        49152,
        443,
        0,
        TermMatchExtra::default(),
        0,
    );
    let full_lm = full.log_match.expect("full evaluator log_match");

    let log_only = evaluate_interface_filter_log_match(
        &state,
        7,
        false,
        src,
        dst,
        PROTO_TCP,
        49152,
        443,
        0,
        TermMatchExtra::default(),
        true,
    )
    .expect("log-only helper log_match");

    // Latest-matched: term 1 (log-b), not the first matched logging term.
    assert_eq!(full_lm.term_id, 1);
    assert_eq!(log_only.term_id, full_lm.term_id);
    assert_eq!(log_only.filter_id, full_lm.filter_id);
    // Both report the terminal verdict (discard), not the placeholder Accept.
    assert_eq!(full.action, FilterAction::Discard);
    assert_eq!(full_lm.action, FilterAction::Discard);
    assert_eq!(log_only.action, FilterAction::Discard);
}

// ---------------------------------------------------------------------------
// #2619: the PBR (routing-instance) evaluator must preserve a fall-through
// `then { log; next term; }` term's log metadata seen BEFORE the
// routing-instance term. Pre-fix FilterRoutingInstanceResult carried only the
// routing-instance term's log; the earlier fall-through log was dropped.
// The accumulated log_match.action is normalized to the routing-instance term's
// own action (the verdict the packet receives on the PBR path, #2616).
// ---------------------------------------------------------------------------

#[test]
fn pbr_evaluator_preserves_fallthrough_log_before_routing_instance() {
    let state = make_filter_state_with_interfaces(
        &[FirewallFilterSnapshot {
            name: "pbr-log".into(),
            family: "inet".into(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "audit-pbr".into(),
                    protocols: vec!["tcp".into()],
                    destination_ports: vec!["5201".into()],
                    action: String::new(),
                    next_term: true,
                    log: true,
                    syslog: false,
                    reject_message_type: String::new(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "steer-blue".into(),
                    protocols: vec!["tcp".into()],
                    destination_ports: vec!["5201".into()],
                    action: "accept".into(),
                    routing_instance: "blue".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
        &[crate::InterfaceSnapshot {
            ifindex: 12,
            filter_input_v4: "pbr-log".into(),
            ..Default::default()
        }],
    );
    let result = evaluate_interface_filter_routing_instance_event_counted(
        &state,
        12,
        false,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_TCP,
        40000,
        5201,
        0,
        TermMatchExtra::default(),
        1400,
    )
    .expect("routing-instance override");
    assert_eq!(result.routing_instance, "blue");
    let lm = result
        .log_match
        .expect("fall-through log before routing-instance must be preserved (#2619)");
    // Identity is the fall-through audit term (term 0).
    assert_eq!(lm.term_id, 0);
    // Action follows the routing-instance term's verdict (Accept here).
    assert_eq!(lm.action, FilterAction::Accept);
}

#[test]
fn pbr_evaluator_log_on_routing_instance_term_itself() {
    // The routing-instance term carries `then log` directly (no fall-through
    // term ahead). log_match must point at it (latest matched wins).
    let state = make_filter_state_with_interfaces(
        &[FirewallFilterSnapshot {
            name: "pbr-self-log".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "steer-and-log".into(),
                protocols: vec!["tcp".into()],
                destination_ports: vec!["5201".into()],
                action: "accept".into(),
                log: true,
                syslog: false,
                reject_message_type: String::new(),
                routing_instance: "green".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[crate::InterfaceSnapshot {
            ifindex: 13,
            filter_input_v4: "pbr-self-log".into(),
            ..Default::default()
        }],
    );
    let result = evaluate_interface_filter_routing_instance_event_counted(
        &state,
        13,
        false,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_TCP,
        40000,
        5201,
        0,
        TermMatchExtra::default(),
        1400,
    )
    .expect("routing-instance override");
    assert_eq!(result.routing_instance, "green");
    let lm = result.log_match.expect("routing-instance term log");
    assert_eq!(lm.term_id, 0);
    assert_eq!(lm.action, FilterAction::Accept);
}

// ---------------------------------------------------------------------------
// #2620: counting on the PBR session-miss path must be EXACTLY ONCE per matched
// `then count` term, on every exit. The miss path runs TWO evaluators over the
// same interface filter — the non-routing precheck
// (`evaluate_interface_filter_non_routing_counted`) for the verdict, then, ONLY
// when the precheck returns Accept, the routing-instance evaluator
// (`evaluate_interface_filter_routing_instance_event_counted`, via
// `ingress_route_table_override`). On a non-Accept verdict the poll path
// `continue`s and the routing evaluator never runs.
//
// The precheck's counter ownership is selected by `NonRoutingCountPolicy`, which
// `evaluate_non_pbr_input_filter` derives as
// `OnlyTerminalNonAccept` when (routing_eval_follows && affects_route_lookup)
// else `Always`. The helper below mirrors that derivation so the tests exercise
// the SAME discriminator the dataplane uses.
//
// Cases covered:
//   1. Accept + routing-instance term  → counted once (routing eval).
//   2. terminal discard BEFORE the routing-instance term → counted once
//      (precheck; the routing eval never runs — finding 1 regression guard).
//   3. plain non-PBR filter            → counted once (precheck, Always).
//   4. session-HIT DSCP/L4 + PBR-affecting → counted once per packet (Always),
//      the routing evaluator is never invoked on that path (finding 3).
// ---------------------------------------------------------------------------

/// Mirror of `evaluate_non_pbr_input_filter`'s #2620 policy derivation so the
/// tests pick the precheck count policy from the same discriminator as the
/// dataplane.
fn miss_path_count_policy(
    state: &FilterState,
    ifindex: i32,
    is_v6: bool,
    routing_eval_follows: bool,
) -> NonRoutingCountPolicy {
    if routing_eval_follows && interface_filter_affects_route_lookup(state, ifindex, is_v6) {
        NonRoutingCountPolicy::OnlyTerminalNonAccept
    } else {
        NonRoutingCountPolicy::Always
    }
}

#[test]
fn pbr_miss_path_counts_fallthrough_term_exactly_once() {
    let state = make_filter_state_with_interfaces(
        &[FirewallFilterSnapshot {
            name: "pbr-count".into(),
            family: "inet".into(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "count-before-pbr".into(),
                    protocols: vec!["tcp".into()],
                    destination_ports: vec!["5201".into()],
                    action: String::new(),
                    next_term: true,
                    count: "pre-pbr".into(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "steer-blue".into(),
                    protocols: vec!["tcp".into()],
                    destination_ports: vec!["5201".into()],
                    action: "accept".into(),
                    routing_instance: "blue".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
        &[crate::InterfaceSnapshot {
            ifindex: 14,
            filter_input_v4: "pbr-count".into(),
            ..Default::default()
        }],
    );

    let src = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

    // Miss path, Accept verdict → routing evaluator follows. Policy resolves to
    // OnlyTerminalNonAccept: the precheck must NOT count on the Accept exit.
    let policy = miss_path_count_policy(&state, 14, false, true);
    assert_eq!(policy, NonRoutingCountPolicy::OnlyTerminalNonAccept);

    // Step 1 — non-routing precheck (verdict). The fall-through term matches but
    // the routing-instance term defers → default Accept; nothing counted here.
    let precheck = evaluate_interface_filter_non_routing_counted(
        &state,
        14,
        false,
        src,
        dst,
        PROTO_TCP,
        40000,
        5201,
        0,
        TermMatchExtra::default(),
        1400,
        policy,
        None,
    );
    assert_eq!(precheck.action, FilterAction::Accept);
    // #5444: FilterResult.routing_instance is Option<Arc<str>>; None on the
    // non-routing precheck (the PBR override rides FilterRoutingInstanceResult).
    assert!(precheck.routing_instance.is_none());

    // Step 2 — routing-instance evaluator (route override). It owns the count.
    let routing = evaluate_interface_filter_routing_instance_event_counted(
        &state,
        14,
        false,
        src,
        dst,
        PROTO_TCP,
        40000,
        5201,
        0,
        TermMatchExtra::default(),
        1400,
    )
    .expect("routing-instance override");
    assert_eq!(routing.routing_instance, "blue");

    // Counted EXACTLY ONCE (the routing evaluator), not twice. Pre-#2620 (the
    // precheck also counts) this reads 2.
    let filter = state.iface_filter_v4_fast.get(&14).expect("input filter");
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(
        filter.terms[0].counter.packets(),
        1,
        "pre-PBR fall-through count must increment exactly once on the Accept miss path (#2620)"
    );
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(
        filter.terms[0].counter.bytes(),
        1400,
        "byte counter must reflect a single packet"
    );
    // #14656: counters are coalesced per-thread in every build; flush before asserting.
    // #14656: counters are coalesced per-thread in every build; flush before asserting.
}

// #2620 finding 1: a terminal `discard`/`reject` term BEFORE the
// routing-instance term ends evaluation at the precheck; the poll path
// `continue`s and the routing evaluator NEVER runs. The earlier fall-through
// `then count` term must be counted by the precheck (exactly once), not dropped
// to zero. The coarse boolean gate (precheck count=false whenever the filter has
// any routing-instance term) under-counted this exit. Counter-factual guard: a
// gate that suppresses the count on this exit reads 0.
#[test]
fn pbr_miss_path_terminal_discard_before_routing_instance_counts_once() {
    let state = make_filter_state_with_interfaces(
        &[FirewallFilterSnapshot {
            name: "pbr-discard".into(),
            family: "inet".into(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "count-then-fall".into(),
                    // dport 5201 — matches the test packet; falls through.
                    protocols: vec!["tcp".into()],
                    destination_ports: vec!["5201".into()],
                    action: String::new(),
                    next_term: true,
                    count: "pre-discard".into(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    // Terminal discard that matches the SAME packet, BEFORE the
                    // routing-instance term below.
                    name: "deny".into(),
                    protocols: vec!["tcp".into()],
                    destination_ports: vec!["5201".into()],
                    action: "discard".into(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    // Routing-instance term — makes the filter route-lookup-
                    // affecting, but this packet never reaches it.
                    name: "steer-blue".into(),
                    protocols: vec!["udp".into()],
                    destination_ports: vec!["53".into()],
                    action: "accept".into(),
                    routing_instance: "blue".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
        &[crate::InterfaceSnapshot {
            ifindex: 15,
            filter_input_v4: "pbr-discard".into(),
            ..Default::default()
        }],
    );

    let src = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

    // The filter IS route-lookup-affecting, and the miss path's routing eval
    // would follow on an Accept — so the precheck uses OnlyTerminalNonAccept.
    let policy = miss_path_count_policy(&state, 15, false, true);
    assert_eq!(policy, NonRoutingCountPolicy::OnlyTerminalNonAccept);

    let precheck = evaluate_interface_filter_non_routing_counted(
        &state,
        15,
        false,
        src,
        dst,
        PROTO_TCP,
        40000,
        5201,
        0,
        TermMatchExtra::default(),
        1400,
        policy,
        None,
    );
    // Terminal discard → non-Accept verdict. The poll path `continue`s here;
    // ingress_route_table_override is NEVER called for this packet.
    assert_eq!(precheck.action, FilterAction::Discard);

    let filter = state.iface_filter_v4_fast.get(&15).expect("input filter");
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(
        filter.terms[0].counter.packets(),
        1,
        "pre-discard fall-through count must increment once on the terminal-discard exit (#2620 finding 1)"
    );
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(
        filter.terms[0].counter.bytes(),
        1400,
        "byte counter must reflect a single packet"
    );
    // #14656: counters are coalesced per-thread in every build; flush before asserting.
    // #14656: counters are coalesced per-thread in every build; flush before asserting.
}

// #2620: a plain non-PBR filter (no routing-instance term anywhere) — the
// routing evaluator returns early at the affects_route_lookup guard and counts
// nothing, so the precheck is the SOLE counter and the policy resolves to
// Always. A matched fall-through `then count` term is counted once.
#[test]
fn non_pbr_miss_path_counts_fallthrough_term_once() {
    let state = make_filter_state_with_interfaces(
        &[FirewallFilterSnapshot {
            name: "plain".into(),
            family: "inet".into(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "count-then-fall".into(),
                    protocols: vec!["tcp".into()],
                    destination_ports: vec!["5201".into()],
                    action: String::new(),
                    next_term: true,
                    count: "hits".into(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "accept".into(),
                    protocols: vec!["tcp".into()],
                    destination_ports: vec!["5201".into()],
                    action: "accept".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
        &[crate::InterfaceSnapshot {
            ifindex: 16,
            filter_input_v4: "plain".into(),
            ..Default::default()
        }],
    );

    let src = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

    // No routing-instance term → not route-lookup-affecting → Always.
    assert!(!interface_filter_affects_route_lookup(&state, 16, false));
    let policy = miss_path_count_policy(&state, 16, false, true);
    assert_eq!(policy, NonRoutingCountPolicy::Always);

    let precheck = evaluate_interface_filter_non_routing_counted(
        &state,
        16,
        false,
        src,
        dst,
        PROTO_TCP,
        40000,
        5201,
        0,
        TermMatchExtra::default(),
        1400,
        policy,
        None,
    );
    assert_eq!(precheck.action, FilterAction::Accept);

    let filter = state.iface_filter_v4_fast.get(&16).expect("input filter");
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(
        filter.terms[0].counter.packets(),
        1,
        "plain non-PBR fall-through count must increment once (precheck Always, #2620)"
    );
    // #14656: counters are coalesced per-thread in every build; flush before asserting.
    // #14656: counters are coalesced per-thread in every build; flush before asserting.
}

// #2620 finding 3: on the session-HIT DSCP/L4 re-eval path the routing
// evaluator is NEVER invoked (routing_eval_follows == false), so the precheck is
// the SOLE counter even when the filter is route-lookup-affecting. The policy
// resolves to Always so a matched fall-through `then count` term still counts
// per packet (pre-#2620 behavior), not zero.
#[test]
fn pbr_session_hit_path_counts_fallthrough_term_per_packet() {
    let state = make_filter_state_with_interfaces(
        &[FirewallFilterSnapshot {
            name: "pbr-hit".into(),
            family: "inet".into(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "count-then-fall".into(),
                    protocols: vec!["tcp".into()],
                    destination_ports: vec!["5201".into()],
                    action: String::new(),
                    next_term: true,
                    count: "hit-count".into(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "steer-blue".into(),
                    protocols: vec!["tcp".into()],
                    destination_ports: vec!["5201".into()],
                    action: "accept".into(),
                    routing_instance: "blue".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
        &[crate::InterfaceSnapshot {
            ifindex: 17,
            filter_input_v4: "pbr-hit".into(),
            ..Default::default()
        }],
    );

    let src = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

    // Route-lookup-affecting, BUT the session-hit path does not run the routing
    // evaluator → routing_eval_follows = false → Always (sole counter).
    assert!(interface_filter_affects_route_lookup(&state, 17, false));
    let policy = miss_path_count_policy(&state, 17, false, false);
    assert_eq!(policy, NonRoutingCountPolicy::Always);

    // Two session-hit packets → two counts (per-packet, pre-#2620 behavior). A
    // gate that suppresses the hit-path count for a PBR-affecting filter reads 0.
    for _ in 0..2 {
        let eval = evaluate_interface_filter_non_routing_counted(
            &state,
            17,
            false,
            src,
            dst,
            PROTO_TCP,
            40000,
            5201,
            0,
            TermMatchExtra::default(),
            1400,
            policy,
            None,
        );
        assert_eq!(eval.action, FilterAction::Accept);
    }

    let filter = state.iface_filter_v4_fast.get(&17).expect("input filter");
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(
        filter.terms[0].counter.packets(),
        2,
        "session-hit re-eval counts the fall-through term per packet (#2620 finding 3)"
    );
    // #14656: counters are coalesced per-thread in every build; flush before asserting.
    // #14656: counters are coalesced per-thread in every build; flush before asserting.
}

// ===================================================================
// #3077 flexible-match-range byte-offset match
// ===================================================================

// Build a one-term filter carrying a flexible-match-range constraint, then a
// trailing accept-all term so a non-match is observably Accept.
fn flex_filter(family: &str, proto: &str, flex: FlexMatchSnapshot) -> Vec<FirewallFilterSnapshot> {
    vec![FirewallFilterSnapshot {
        name: "fx".into(),
        family: family.into(),
        terms: vec![
            FirewallTermSnapshot {
                name: "match".into(),
                protocols: if proto.is_empty() {
                    vec![]
                } else {
                    vec![proto.into()]
                },
                action: "discard".into(),
                flex_match: Some(flex),
                ..Default::default()
            },
            FirewallTermSnapshot {
                name: "rest".into(),
                action: "accept".into(),
                ..Default::default()
            },
        ],
        ..Default::default()
    }]
}

// TermMatchExtra carrying an L3-header slice for the flex byte-offset read.
fn extra_flex(l3: &[u8]) -> TermMatchExtra<'_> {
    TermMatchExtra {
        l4_present: true,
        flex_l3: Some(l3),
        ..Default::default()
    }
}

#[test]
fn flex_match_matches_when_masked_bytes_equal_value() {
    // Match 2 bytes at L3 offset 0 (the IPv4 version/IHL + DSCP bytes), mask
    // 0xFFFF, expect 0x4500 (IPv4, IHL 5, DSCP 0). A packet whose first two L3
    // bytes are 0x45,0x00 matches and is discarded.
    let state = make_filter_state(
        &flex_filter(
            "inet",
            "tcp",
            FlexMatchSnapshot {
                offset: 0,
                length: 2,
                value: 0x4500,
                mask: 0xFFFF,
                match_start: String::new(),
            },
        ),
        &[],
    );
    let l3 = [0x45u8, 0x00, 0x00, 0x28, 0xde, 0xad];
    let hit = evaluate_filter(
        &state,
        "inet:fx",
        v4(10, 0, 0, 1),
        v4(10, 0, 0, 2),
        PROTO_TCP,
        1000,
        80,
        0,
        extra_flex(&l3),
    );
    assert_eq!(
        hit.action,
        FilterAction::Discard,
        "L3 bytes 0x4500 at offset 0 must match flex value 0x4500"
    );
}

#[test]
fn flex_match_does_not_match_when_bytes_differ() {
    // Same term, but the packet's first two L3 bytes are 0x46,0x00 — the masked
    // value 0x4600 != 0x4500, so the discard term must NOT match (the trailing
    // accept term wins). This is the #3077 fail-OPEN regression guard: before
    // the wire fix the flex constraint was dropped and EVERY packet matched the
    // discard term (matched too broadly).
    let state = make_filter_state(
        &flex_filter(
            "inet",
            "tcp",
            FlexMatchSnapshot {
                offset: 0,
                length: 2,
                value: 0x4500,
                mask: 0xFFFF,
                match_start: String::new(),
            },
        ),
        &[],
    );
    let l3 = [0x46u8, 0x00, 0x00, 0x28, 0xde, 0xad];
    let miss = evaluate_filter(
        &state,
        "inet:fx",
        v4(10, 0, 0, 1),
        v4(10, 0, 0, 2),
        PROTO_TCP,
        1000,
        80,
        0,
        extra_flex(&l3),
    );
    assert_eq!(
        miss.action,
        FilterAction::Accept,
        "L3 bytes 0x4600 must NOT match flex value 0x4500 (fail-open guard)"
    );
}

#[test]
fn flex_match_non_byte_aligned_12bit_field() {
    // #3203: a 12-bit field lowers (Go control plane) to length=2 (ceil(12/8)).
    // #14634: the Go snapshot builder MSB-aligns the field pair into the
    // 2-byte window (value 0xABC0, mask 0xFFF0) because the field starts at
    // the byte-offset (MSB-first). The matcher reads 2 bytes big-endian, ANDs
    // the mask, and compares. A packet whose TOP 12 bits equal 0xABC must
    // match regardless of the low 4 bits; one whose field differs must NOT.
    // Before #3203 the Go side truncated length to 1 byte (so this read only
    // the high byte) AND defaulted the mask to 0xFFFFFFFF (which a 2-byte
    // read could never satisfy) — both made a 12-bit match impossible
    // (silent fail-closed). Before #14634 the pair arrived right-aligned
    // (0x0ABC/0x0FFF) and the matcher compared the LOW 12 bits. These aligned
    // values are what the Go builder now emits; this test confirms they
    // select the intended field.
    let state = make_filter_state(
        &flex_filter(
            "inet",
            "tcp",
            FlexMatchSnapshot {
                offset: 0,
                length: 2,
                value: 0xABC0,
                mask: 0xFFF0,
                match_start: String::new(),
            },
        ),
        &[],
    );
    // Low nibble 0x1 is outside the 12-bit mask: 0xABC1 & 0xFFF0 == 0xABC0.
    let l3_hit = [0xABu8, 0xC1, 0x00, 0x00];
    let hit = evaluate_filter(
        &state,
        "inet:fx",
        v4(10, 0, 0, 1),
        v4(10, 0, 0, 2),
        PROTO_TCP,
        1000,
        80,
        0,
        extra_flex(&l3_hit),
    );
    assert_eq!(
        hit.action,
        FilterAction::Discard,
        "12-bit field 0xABC (bytes 0xAB,0xC1 masked 0xFFF0) must match"
    );
    // Field 0xABD != 0xABC -> the discard term must NOT match.
    let l3_miss = [0xABu8, 0xD0, 0x00, 0x00];
    let miss = evaluate_filter(
        &state,
        "inet:fx",
        v4(10, 0, 0, 1),
        v4(10, 0, 0, 2),
        PROTO_TCP,
        1000,
        80,
        0,
        extra_flex(&l3_miss),
    );
    assert_eq!(
        miss.action,
        FilterAction::Accept,
        "12-bit field 0xABD must NOT match flex value 0xABC"
    );
}

#[test]
fn flex_match_subbyte_4bit_reads_high_nibble_14634() {
    // #14634 decisive check (issue acceptance): `bit-length 4 byte-offset 0
    // range 4` (default mask, or explicit Junos match-mask 0xf) must discard
    // an IPv4 packet whose first byte is 0x45 — version nibble 4, IHL nibble
    // 5. The Go snapshot builder MSB-aligns the field pair into the 1-byte
    // window (value 0x40, mask 0xF0), so the matcher compares the HIGH
    // nibble. Pre-fix the pair arrived right-aligned (0x04/0x0F) and the
    // matcher compared the LOW (IHL) nibble: 0x45 missed and a packet whose
    // low nibble is 4 (0x54) wrongly matched.
    //
    // FAIL-ON-REVERT: right-align the pair (value 0x04, mask 0x0F, the
    // pre-#14634 lowering) and the 0x45 case flips to Accept while the 0x54
    // control flips to Discard.
    let state = make_filter_state(
        &flex_filter(
            "inet",
            "tcp",
            FlexMatchSnapshot {
                offset: 0,
                length: 1,
                value: 0x40,
                mask: 0xF0,
                match_start: String::new(),
            },
        ),
        &[],
    );
    // 0x45: version=4 (match), IHL=5.
    let l3_hit = [0x45u8, 0x00, 0x00, 0x00];
    let hit = evaluate_filter(
        &state,
        "inet:fx",
        v4(10, 0, 0, 1),
        v4(10, 0, 0, 2),
        PROTO_TCP,
        1000,
        80,
        0,
        extra_flex(&l3_hit),
    );
    assert_eq!(
        hit.action,
        FilterAction::Discard,
        "first byte 0x45 (version nibble 4) must match bit-length 4 range 4 (#14634)"
    );
    // 0x54: version=5, IHL=4 — the low-nibble control. Must NOT match.
    let l3_miss = [0x54u8, 0x00, 0x00, 0x00];
    let miss = evaluate_filter(
        &state,
        "inet:fx",
        v4(10, 0, 0, 1),
        v4(10, 0, 0, 2),
        PROTO_TCP,
        1000,
        80,
        0,
        extra_flex(&l3_miss),
    );
    assert_eq!(
        miss.action,
        FilterAction::Accept,
        "first byte 0x54 (low nibble 4, version 5) must NOT match bit-length 4 range 4 (#14634)"
    );
}

#[test]
fn flex_match_respects_mask() {
    // Mask 0x00FF over 2 bytes at offset 2: only the low byte matters. Value
    // 0x0028 matches any packet whose 4th L3 byte is 0x28 regardless of byte 3.
    let state = make_filter_state(
        &flex_filter(
            "inet",
            "",
            FlexMatchSnapshot {
                offset: 2,
                length: 2,
                value: 0x0028,
                mask: 0x00FF,
                match_start: String::new(),
            },
        ),
        &[],
    );
    let l3 = [0x45u8, 0x00, 0xff, 0x28];
    let hit = evaluate_filter(
        &state,
        "inet:fx",
        v4(10, 0, 0, 1),
        v4(10, 0, 0, 2),
        PROTO_TCP,
        1000,
        80,
        0,
        extra_flex(&l3),
    );
    assert_eq!(
        hit.action,
        FilterAction::Discard,
        "masked low byte 0x28 must match value 0x0028 with mask 0x00FF"
    );
    let l3_miss = [0x45u8, 0x00, 0xff, 0x29];
    let miss = evaluate_filter(
        &state,
        "inet:fx",
        v4(10, 0, 0, 1),
        v4(10, 0, 0, 2),
        PROTO_TCP,
        1000,
        80,
        0,
        extra_flex(&l3_miss),
    );
    assert_eq!(
        miss.action,
        FilterAction::Accept,
        "low byte 0x29 must not match"
    );
}

#[test]
fn flex_match_fails_closed_on_short_packet() {
    // The window (offset 4, length 4 -> bytes [4,8)) lies beyond a 6-byte L3
    // slice. The flex condition must be FALSE (term does not match) and must NOT
    // panic / read out of bounds. Fail-closed: the accept term wins.
    let state = make_filter_state(
        &flex_filter(
            "inet",
            "tcp",
            FlexMatchSnapshot {
                offset: 4,
                length: 4,
                value: 0,
                mask: 0,
                match_start: String::new(),
            },
        ),
        &[],
    );
    let l3 = [0x45u8, 0x00, 0x00, 0x28, 0xde, 0xad]; // only 6 bytes
    let res = evaluate_filter(
        &state,
        "inet:fx",
        v4(10, 0, 0, 1),
        v4(10, 0, 0, 2),
        PROTO_TCP,
        1000,
        80,
        0,
        extra_flex(&l3),
    );
    assert_eq!(
        res.action,
        FilterAction::Accept,
        "a packet too short for the flex window must fail closed (no match, no panic)"
    );
}

#[test]
fn flex_match_fails_closed_without_l3_slice() {
    // No L3 bytes available on this path (flex_l3 == None) — the flex term must
    // fail closed rather than silently passing (the pre-#3077 fail-open).
    let state = make_filter_state(
        &flex_filter(
            "inet",
            "tcp",
            FlexMatchSnapshot {
                offset: 0,
                length: 2,
                value: 0x4500,
                mask: 0xFFFF,
                match_start: String::new(),
            },
        ),
        &[],
    );
    let res = evaluate_filter(
        &state,
        "inet:fx",
        v4(10, 0, 0, 1),
        v4(10, 0, 0, 2),
        PROTO_TCP,
        1000,
        80,
        0,
        TermMatchExtra {
            l4_present: true,
            flex_l3: None,
            ..Default::default()
        },
    );
    assert_eq!(
        res.action,
        FilterAction::Accept,
        "no L3 slice => flex term fails closed (no match)"
    );
}

#[test]
fn term_without_flex_is_unaffected() {
    // A term carrying NO flex constraint behaves exactly as before: it matches
    // on its other criteria regardless of flex_l3. Here a protocol-only discard
    // term matches a TCP packet even though flex_l3 is None.
    let mut filters = flex_filter(
        "inet",
        "tcp",
        FlexMatchSnapshot {
            offset: 0,
            length: 2,
            value: 0x4500,
            mask: 0xFFFF,
            match_start: String::new(),
        },
    );
    // Strip the flex constraint from the discard term.
    filters[0].terms[0].flex_match = None;
    let state = make_filter_state(&filters, &[]);
    let res = evaluate_filter(
        &state,
        "inet:fx",
        v4(10, 0, 0, 1),
        v4(10, 0, 0, 2),
        PROTO_TCP,
        1000,
        80,
        0,
        TermMatchExtra {
            l4_present: true,
            flex_l3: None,
            ..Default::default()
        },
    );
    assert_eq!(
        res.action,
        FilterAction::Discard,
        "a term without flex-match matches on its other criteria, unaffected by flex_l3"
    );
}

#[test]
fn flex_match_marks_filter_cache_sensitive() {
    // A flex-constrained term reads raw packet bytes (not the 5-tuple), so the
    // filter MUST be flagged cache-sensitive so the flow-cache declines it
    // (#1431 / #3077). Mirrors the tcp-flags / icmp per-packet behavior.
    let state = make_filter_state(
        &flex_filter(
            "inet",
            "tcp",
            FlexMatchSnapshot {
                offset: 0,
                length: 2,
                value: 0x4500,
                mask: 0xFFFF,
                match_start: String::new(),
            },
        ),
        &[],
    );
    let filter = state.filters.get("inet:fx").expect("filter present");
    assert!(
        filter.has_per_packet_l4_match_terms,
        "a flex-match term must mark the filter cache-sensitive"
    );
}

// === #3232: flexible-match-range match-start layer-4 ===
//
// A `match-start layer-4` flex term must read its byte window relative to the
// L4/transport header (TermMatchExtra::flex_l4), NOT the L3 header. Before #3232
// the wire builder + Rust matcher ignored match-start and always read from the
// L3 base, so a layer-4 config silently matched the wrong bytes.

// TermMatchExtra carrying BOTH an L3 slice and a distinct L4 slice, so a test
// can prove the matcher reads from the correct base.
fn extra_flex_l3_l4<'a>(l3: &'a [u8], l4: &'a [u8]) -> TermMatchExtra<'a> {
    TermMatchExtra {
        l4_present: true,
        flex_l3: Some(l3),
        flex_l4: Some(l4),
        ..Default::default()
    }
}

#[test]
fn flex_match_layer4_matches_at_l4_offset() {
    // offset 0, length 2, value 0xABCD over the L4 header. The L3 bytes at the
    // same offset are 0x4500 (a real IPv4 version/IHL+DSCP), DIFFERENT from the
    // L4 bytes 0xABCD — so a match proves the read came from the L4 base.
    //
    // FAIL-ON-REVERT: make `flex_matches` ignore `flex_match_start` and always
    // read `flex_l3` (the pre-#3232 behavior); the L3 bytes 0x4500 != 0xABCD, so
    // the discard term no longer matches and the action flips to Accept -> RED.
    let state = make_filter_state(
        &flex_filter(
            "inet",
            "tcp",
            FlexMatchSnapshot {
                offset: 0,
                length: 2,
                value: 0xABCD,
                mask: 0xFFFF,
                match_start: "layer-4".into(),
            },
        ),
        &[],
    );
    let l3 = [0x45u8, 0x00, 0x00, 0x28, 0xde, 0xad];
    let l4 = [0xABu8, 0xCD, 0x00, 0x50]; // e.g. src port 0xABCD
    let hit = evaluate_filter(
        &state,
        "inet:fx",
        v4(10, 0, 0, 1),
        v4(10, 0, 0, 2),
        PROTO_TCP,
        1000,
        80,
        0,
        extra_flex_l3_l4(&l3, &l4),
    );
    assert_eq!(
        hit.action,
        FilterAction::Discard,
        "match-start layer-4 must read the L4 bytes 0xABCD, not the L3 bytes 0x4500"
    );
}

#[test]
fn flex_match_layer3_default_still_reads_l3_when_l4_differs() {
    // The layer-3 control for the test above: same packet, but match-start
    // layer-3 (default). The matcher must read the L3 bytes 0x4500 and IGNORE
    // the L4 bytes 0xABCD. Proves layer-3 is byte-identical to pre-#3232.
    let state = make_filter_state(
        &flex_filter(
            "inet",
            "tcp",
            FlexMatchSnapshot {
                offset: 0,
                length: 2,
                value: 0x4500,
                mask: 0xFFFF,
                match_start: String::new(), // layer-3 default
            },
        ),
        &[],
    );
    let l3 = [0x45u8, 0x00, 0x00, 0x28, 0xde, 0xad];
    let l4 = [0xABu8, 0xCD, 0x00, 0x50];
    let hit = evaluate_filter(
        &state,
        "inet:fx",
        v4(10, 0, 0, 1),
        v4(10, 0, 0, 2),
        PROTO_TCP,
        1000,
        80,
        0,
        extra_flex_l3_l4(&l3, &l4),
    );
    assert_eq!(
        hit.action,
        FilterAction::Discard,
        "match-start layer-3 (default) must read the L3 bytes 0x4500"
    );
}

#[test]
fn flex_match_layer4_fails_closed_without_l4_slice() {
    // match-start layer-4 but flex_l4 == None (a non-first fragment, or the
    // meta-only / deferred path). The term must FAIL CLOSED (no match) rather
    // than fall back to the L3 base. The L3 slice is present and would match if
    // the matcher wrongly read it.
    let state = make_filter_state(
        &flex_filter(
            "inet",
            "tcp",
            FlexMatchSnapshot {
                offset: 0,
                length: 2,
                value: 0x4500, // would match the L3 bytes if read from L3
                mask: 0xFFFF,
                match_start: "layer-4".into(),
            },
        ),
        &[],
    );
    let l3 = [0x45u8, 0x00, 0x00, 0x28, 0xde, 0xad];
    let res = evaluate_filter(
        &state,
        "inet:fx",
        v4(10, 0, 0, 1),
        v4(10, 0, 0, 2),
        PROTO_TCP,
        1000,
        80,
        0,
        TermMatchExtra {
            l4_present: true,
            flex_l3: Some(&l3),
            flex_l4: None,
            ..Default::default()
        },
    );
    assert_eq!(
        res.action,
        FilterAction::Accept,
        "match-start layer-4 with no L4 slice must fail closed, not read the L3 base"
    );
}

#[test]
fn flex_match_unsupported_start_fails_closed() {
    // #16849: a match-start the Go commit gate rejects (e.g. "payload")
    // must refuse the WHOLE snapshot — per-term match-nothing would let
    // a discard term's traffic fall through to the trailing accept.
    // Pre-#16849 it lowered to FlexMatchStart::Unsupported and merely
    // failed the term closed (the #3232 defense-in-depth, now superseded
    // by whole-snapshot refusal).
    let err = parse_filter_state(
        &flex_filter(
            "inet",
            "tcp",
            FlexMatchSnapshot {
                offset: 0,
                length: 2,
                value: 0x4500,
                mask: 0xFFFF,
                match_start: "payload".into(),
            },
        ),
        &[],
        &[],
        "",
        "",
    )
    .expect_err("an unsupported match-start must refuse the snapshot (#16849)");
    match err {
        SnapshotIntegrityError::UnrepresentableFilterFlexMatchStart { match_start, .. } => {
            assert_eq!(match_start, "payload");
        }
        other => panic!("expected UnrepresentableFilterFlexMatchStart, got {other:?}"),
    }
}

#[test]
fn flex_match_unrepresentable_sentinel_refuses_snapshot_16849() {
    // #16849 RED-on-revert: the Go builder's "unrepresentable" sentinel
    // (emitted for a value-less / out-of-width flex range on a discard
    // term) must refuse the WHOLE snapshot. Pre-fix it lowered to
    // FlexMatchStart::Unsupported and the term merely matched nothing,
    // so its traffic fell through to the trailing accept.
    let err = filter_with_marked_term("inet", |t| {
        t.flex_match = Some(FlexMatchSnapshot {
            offset: 0,
            length: 1,
            value: 0,
            mask: 0,
            match_start: "unrepresentable".into(),
        });
    })
    .expect_err("the unrepresentable sentinel must refuse the snapshot (#16849)");
    match err {
        SnapshotIntegrityError::UnrepresentableFilterFlexMatchStart {
            family,
            filter,
            term,
            match_start,
        } => {
            assert_eq!(family, "inet");
            assert_eq!(filter, "f");
            assert_eq!(term, "marked");
            assert_eq!(match_start, "unrepresentable");
        }
        other => panic!("expected UnrepresentableFilterFlexMatchStart, got {other:?}"),
    }
    // A representable layer-3 flex term still compiles.
    filter_with_marked_term("inet", |t| {
        t.flex_match = Some(FlexMatchSnapshot {
            offset: 0,
            length: 1,
            value: 0x11,
            mask: 0xFF,
            match_start: String::new(),
        });
    })
    .expect("a representable flex term must compile");
}

// === #3205 (agy-070 #08): port-except must FAIL CLOSED on an unresolved port ===
//
// A `destination-port-except <name>` whose name the dataplane cannot parse to a
// port range (e.g. an unresolved symbolic name that slipped past the Go commit
// gate on a tolerant load) leaves the port set constrained-but-empty
// (PortMatcher::Any). The except path must NOT invert that empty set into
// "match ALL ports" — that was the fail-OPEN hole where an `accept` term
// accepted every port, including the one it was meant to exclude.
//
// FAIL-ON-REVERT: restore `port_match`'s `return except` (the constrained+Any
// branch returning match-all for except) and the assertion below flips to
// Accept -> RED.
#[test]
fn destination_port_except_unresolved_fails_closed_3205() {
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "f".into(),
            family: "inet".into(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "accept-except-unresolved".into(),
                    protocols: vec!["tcp".into()],
                    // Unparseable token: non-empty (so the direction is
                    // constrained) but yields ZERO ranges -> PortMatcher::Any.
                    destination_ports_except: vec!["notaport".into()],
                    action: "accept".into(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "default-discard".into(),
                    action: "discard".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
        &[],
    );
    // A packet on ANY port must NOT be accepted by the broken except term; it
    // must fall through to the terminal discard (fail closed).
    let r = evaluate_filter(
        &state,
        "inet:f",
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_TCP,
        54321,
        12345,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(
        r.action,
        FilterAction::Discard,
        "an unresolved port-except (constrained + zero ranges) must NOT invert \
         to match-ALL — the accept term must match NOTHING and the packet must \
         fall through to the terminal discard (#3205 fail-open)"
    );
}

// === #3205: a RESOLVED named port-except still matches correctly ===
//
// The fail-closed change must not regress the normal path: a port-except whose
// name the dataplane DOES resolve (ssh -> 22) must except exactly that port and
// match every other port.
#[test]
fn destination_port_except_resolved_name_matches_3205() {
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "f".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "discard-except-ssh".into(),
                protocols: vec!["tcp".into()],
                destination_ports_except: vec!["ssh".into()], // resolves to 22
                action: "discard".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
    );
    // Port 22 IS excepted -> term does NOT match -> implicit accept.
    let r = evaluate_filter(
        &state,
        "inet:f",
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_TCP,
        54321,
        22,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(
        r.action,
        FilterAction::Accept,
        "port 22 (ssh) is in the resolved except list, must NOT match the discard term"
    );
    // Port 9999 is NOT excepted -> term matches -> discard.
    let r = evaluate_filter(
        &state,
        "inet:f",
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_TCP,
        54321,
        9999,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(
        r.action,
        FilterAction::Discard,
        "port 9999 is NOT excepted, must match the discard term"
    );
}

// === #3716: a snapshot carrying BOTH a positive and an except port list for
// one direction resolves POSITIVE-WINS at the Rust boundary ===
//
// The Go commit gate `validateFilterPortExceptStrict` (#3297) rejects a term
// that sets both `destination-port` and `destination-port-except`, so a
// committed config never reaches the dataplane in this shape. A hand-built /
// version-drifted / leniently-loaded snapshot still can, and the compiler
// (filter/compiler.rs) resolves it deterministically as POSITIVE-WINS: the
// positive list builds the matcher and the except list is IGNORED (the except
// inversion flag stays false). That is a deliberate NARROWING — the term
// matches only the positive ports, strictly tighter than the operator-authored
// except would have been — never a widening, so it is fail-safe at the Rust
// boundary even without a SnapshotIntegrityError.
//
// FAIL-ON-REVERT: change the compiler's selection to except-wins (make the
// except list win, or set the except flag, when both are present) and the
// port-9999 assertion below flips from Accept to Discard -> RED.
#[test]
fn port_both_positive_and_except_positive_wins_3716() {
    let state = make_filter_state(
        &[FirewallFilterSnapshot {
            name: "f".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "discard-both".into(),
                protocols: vec!["tcp".into()],
                // Both lists on the same direction (Junos-invalid; the #3297 Go
                // gate rejects it, so only a drifted snapshot lands here).
                // Positive wins: matcher = {22}, the except list is IGNORED.
                destination_ports: vec!["22".into()],
                destination_ports_except: vec!["443".into()],
                action: "discard".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
    );
    // Port 22 IS in the positive set -> the term matches -> discard.
    let r = evaluate_filter(
        &state,
        "inet:f",
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_TCP,
        54321,
        22,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(
        r.action,
        FilterAction::Discard,
        "positive-wins: port 22 is in the positive set, must match the discard term"
    );
    // Port 9999 is NOT in the positive set {22} -> no match -> implicit accept.
    // Under except-wins (match every port != 443) this would DISCARD -> RED.
    let r = evaluate_filter(
        &state,
        "inet:f",
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_TCP,
        54321,
        9999,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(
        r.action,
        FilterAction::Accept,
        "positive-wins: port 9999 is NOT in the positive set {{22}} and the except \
         list is IGNORED, so the term does NOT match — a revert to except-wins \
         (match every port except 443) would DISCARD this (#3716)"
    );
    // The (ignored) except entry 443 is also not in the positive set {22}, so it
    // too falls through to implicit accept — confirming the except list is dropped.
    let r = evaluate_filter(
        &state,
        "inet:f",
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_TCP,
        54321,
        443,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(
        r.action,
        FilterAction::Accept,
        "positive-wins: the except entry 443 is IGNORED; 443 is not in the positive \
         set {{22}} so the term does not match"
    );
}

// ---------------------------------------------------------------------------
// #6540: `then policer <name>` resolving to nothing must fail the snapshot
// closed, not forward unpoliced.
//
// Policer was the odd one out of three sibling reference mechanisms: filters
// raise MissingFilterRef, screen reports ScreenMissingProfileRef, and the
// policer reference had NO backstop at all — `three_color_policers.get(...)`
// yielded None and `apply_term_three_color_policer` no-opped the meter, with no
// Err, no warning and no counter.
//
// Reachability: the Go STRICT commit gate (#2217 Finding A) rejects a dangling
// policer reference, so these snapshots arrive only over the LENIENT path —
// Store.Load at boot or Store.SyncApply on HA peer-sync
// (opts.lenientFirewallRefs, #1960 no-brick), where that gate is downgraded to
// a warning. That is exactly the route these cells drive: a snapshot handed
// straight to the compiler without a strict commit in front of it.
// ---------------------------------------------------------------------------

/// Build a one-term filter whose `then policer` names `policer_name`, bound to
/// an interface input hook so the term actually compiles.
fn policer_ref_fixture_6540(
    policer_name: &str,
) -> (Vec<FirewallFilterSnapshot>, Vec<crate::InterfaceSnapshot>) {
    (
        vec![FirewallFilterSnapshot {
            name: "rl".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "limit".into(),
                action: "accept".into(),
                policer: policer_name.into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        vec![crate::InterfaceSnapshot {
            name: "ge-0/0/0.0".into(),
            ifindex: 11,
            filter_input_v4: "rl".into(),
            ..Default::default()
        }],
    )
}

/// RED-on-revert: delete `preflight_term_policer_ref` from `parse_term` and an
/// undefined policer reference compiles cleanly again, leaving the rate limit
/// unenforced. Asserts WHICH error fired and every field, so a different
/// fail-closed guard tripping for an unrelated reason cannot pass this cell.
#[test]
fn missing_policer_ref_6540_rejects_rather_than_forwarding_unpoliced() {
    let (filters, ifaces) = policer_ref_fixture_6540("no-such-policer");
    let err = parse_filter_state(&filters, &[], &ifaces, "", "")
        .expect_err("an undefined `then policer` reference must fail the snapshot closed");
    match err {
        SnapshotIntegrityError::MissingPolicerRef {
            family,
            filter,
            term,
            policer,
        } => {
            assert_eq!(family, "inet");
            assert_eq!(filter, "rl");
            assert_eq!(term, "limit");
            assert_eq!(policer, "no-such-policer");
        }
        other => panic!("expected MissingPolicerRef, got {other:?}"),
    }
}

/// Positive control: a reference satisfied by `firewall policer` compiles.
#[test]
fn defined_single_rate_policer_ref_6540_compiles() {
    let (filters, ifaces) = policer_ref_fixture_6540("rl-1m");
    let state = parse_filter_state(
        &filters,
        &[PolicerSnapshot {
            name: "rl-1m".into(),
            bandwidth_bps: 1_000_000,
            burst_bytes: 125_000,
            discard_excess: true,
            ..Default::default()
        }],
        &ifaces,
        "",
        "",
    )
    .expect("a defined single-rate policer reference must compile");
    assert!(
        state
            .three_color_policers
            .iter()
            .any(|runtime| runtime.name.as_ref() == "rl-1m"),
        "the #4514 lowering must place a healthy single-rate policer in the runtime list"
    );
}

/// Positive control: a reference satisfied by `firewall three-color-policer`
/// compiles. The two stanzas are distinct config, and the preflight must accept
/// a name defined in EITHER — reading only one collection would reject half of
/// all valid configs.
#[test]
fn defined_three_color_policer_ref_6540_compiles() {
    let (filters, ifaces) = policer_ref_fixture_6540("tcp-3c");
    parse_filter_state_with_three_color(
        &filters,
        &[],
        &[ThreeColorPolicerSnapshot {
            name: "tcp-3c".into(),
            committed_rate_bytes_per_sec: 125_000,
            committed_burst_bytes: 12_500,
            peak_or_excess_rate_bytes_per_sec: 250_000,
            peak_or_excess_burst_bytes: 25_000,
            ..Default::default()
        }],
        &ifaces,
        "",
        "",
    )
    .expect("a defined three-color policer reference must compile");
}

/// The cell that distinguishes this fix from the naive one.
///
/// #6540 as filed prescribes rejecting when the term's policer is absent from
/// the compiled `three_color_policer_by_scope` map. That predicate is WRONG:
/// `lower_single_rate_policer_templates` (#4514) deliberately SKIPS a degenerate
/// zero-rate METER-ONLY policer, on the stated grounds that it has no action to
/// enforce. Such a policer IS defined and boots fine today, so keying the
/// rejection on the map would refuse a working config — a brick, not a fix.
///
/// This asserts both halves of that distinction: the policer is genuinely
/// ABSENT from the scope map, AND the snapshot still compiles. Re-key the
/// preflight to the map and this cell reds.
#[test]
fn degenerate_meter_only_policer_ref_6540_is_defined_and_must_not_be_rejected() {
    let (filters, ifaces) = policer_ref_fixture_6540("meter-only");
    let state = parse_filter_state(
        &filters,
        &[PolicerSnapshot {
            name: "meter-only".into(),
            bandwidth_bps: 0,
            burst_bytes: 0,
            discard_excess: false,
            ..Default::default()
        }],
        &ifaces,
        "",
        "",
    )
    .expect(
        "a DEFINED but degenerate meter-only policer must not be rejected — \
         #4514 skips it on purpose and this config boots today",
    );
    assert!(
        state.three_color_policer_by_scope.is_empty(),
        "fixture no longer exercises the map/definedness distinction: #4514 is \
         expected to SKIP this policer, so the runtime map must be empty. If it \
         is populated, this cell has gone vacuous and no longer guards against \
         re-keying the preflight to the map."
    );
}

/// An EMPTY `then policer` is the legitimate "unpoliced" case, not a dangling
/// reference. A preflight that rejected the empty string would fail every term
/// in every filter that does not police.
#[test]
fn empty_policer_ref_6540_is_unpoliced_not_an_error() {
    let (filters, ifaces) = policer_ref_fixture_6540("");
    parse_filter_state(&filters, &[], &ifaces, "", "")
        .expect("a term with no policer must compile — empty means unpoliced");
}

/// #6854: the full `then reject <message-type>` mapping, one row per token the
/// Go compiler accepts.
///
/// This table IS the reviewable artifact of #6854, so it is spelled out in full
/// rather than derived — a test that recomputed the mapping from the same match
/// arms would agree with any mistake in them. Every one of the fifteen tokens in
/// `rejectMessageTypes` (pkg/config/compiler_firewall.go) appears exactly once.
///
/// The v4 column is RFC 792 Destination Unreachable and maps exactly. The v6
/// column is RFC 4443, which is NOT a relabelling of RFC 792: only four rows
/// have an honest counterpart, and the rest deliberately keep code 1
/// (administratively prohibited) rather than an invented code. Keeping 1 is not
/// a placeholder — it is precisely what the dataplane sent for every reject
/// before this change, so an operator who configures a v4-only message-type
/// sees unchanged v6 behaviour instead of a guess.
#[test]
fn reject_message_type_maps_every_accepted_token_6854() {
    // (token, v4 code, v6 code)
    let table: [(&str, u8, u8); 15] = [
        // Honest v6 counterparts.
        ("network-unreachable", 0, 0), // RFC 4443 code 0, no route to destination
        ("host-unreachable", 1, 3),    // RFC 4443 code 3, address unreachable
        ("port-unreachable", 3, 4),    // RFC 4443 code 4, port unreachable
        // Prohibitions: RFC 4443 code 1 is the honest counterpart for all three.
        ("administratively-prohibited", 13, 1),
        ("network-prohibited", 9, 1),
        ("host-prohibited", 10, 1),
        // IPv4-only machinery with no ICMPv6 equivalent — v6 stays at 1.
        ("protocol-unreachable", 2, 1),
        ("source-route-failed", 5, 1),
        ("source-host-isolated", 8, 1),
        ("bad-network-tos", 11, 1),
        ("bad-host-tos", 12, 1),
        ("precedence-violation", 14, 1),
        ("precedence-cutoff", 15, 1),
        // Not an ICMP message at all. `tcp-reset` changes behaviour only on the
        // TCP path, where a RST is sent and no ICMP reply is built, so it
        // carries the default here.
        ("tcp-reset", 13, 1),
        // No message-type configured.
        ("", 13, 1),
    ];

    for (token, want_v4, want_v6) in table {
        let got = super::resolve_reject_message(token);
        assert_eq!(
            (got.v4_code, got.v6_code),
            (want_v4, want_v6),
            "#6854: `then reject {token}` must resolve to ICMPv4 code {want_v4} / ICMPv6 code \
             {want_v6}"
        );
    }

    // Anti-vacuity: the table must not have collapsed to a single value. If a
    // future edit made every token resolve to the default, every row above
    // would still pass for the ten rows whose expectation IS the default.
    let distinct_v4: std::collections::BTreeSet<u8> = table
        .iter()
        .map(|(t, _, _)| super::resolve_reject_message(t).v4_code)
        .collect();
    assert!(
        distinct_v4.len() >= 13,
        "#6854: the v4 mapping collapsed to {} distinct codes; the table is not discriminating",
        distinct_v4.len()
    );

    // An unrecognized token degrades to the default rather than failing the
    // snapshot. Deliberate, and different from an unknown filter ACTION: the
    // action decides whether a packet is forwarded, this decides only which
    // code an already-decided reject carries.
    let unknown = super::resolve_reject_message("not-a-junos-message-type");
    assert_eq!(
        (unknown.v4_code, unknown.v6_code),
        (13, 1),
        "#6854: an unrecognized token must degrade to administratively-prohibited"
    );
}

/// #6854 WIRING: the snapshot's `reject_message_type` must actually reach
/// `FilterAction::Reject`.
///
/// This cell exists because the mutation matrix caught its absence. With the
/// resolver correct and the ICMP builder correct, replacing
/// `resolve_term_action`'s lookup with a hardcoded default left the ENTIRE
/// suite green: the resolver had a test, the builder had a test, and the hop
/// between them had none. A feature can be complete at both ends and connected
/// by nothing.
#[test]
fn reject_message_type_reaches_the_filter_action_6854() {
    use crate::protocol::FirewallTermSnapshot;

    let typed = FirewallTermSnapshot {
        name: "t".to_string(),
        action: "reject".to_string(),
        reject_message_type: "host-unreachable".to_string(),
        ..Default::default()
    };
    match super::compiler::resolve_term_action_for_test(&typed) {
        super::FilterAction::Reject(msg) => assert_eq!(
            (msg.v4_code, msg.v6_code),
            (1, 3),
            "#6854: the term's message-type did not reach FilterAction::Reject — the \
             resolver and the ICMP builder are both correct and nothing connects them"
        ),
        other => panic!("expected Reject, got {other:?}"),
    }

    // A term with no message-type must still resolve to the pre-#6854 codes,
    // so this change is invisible to a config that does not use the feature.
    let plain = FirewallTermSnapshot {
        name: "t".to_string(),
        action: "reject".to_string(),
        ..Default::default()
    };
    match super::compiler::resolve_term_action_for_test(&plain) {
        super::FilterAction::Reject(msg) => assert_eq!(
            (msg.v4_code, msg.v6_code),
            (13, 1),
            "#6854: a bare `then reject` must keep administratively-prohibited"
        ),
        other => panic!("expected Reject, got {other:?}"),
    }
}

// #7053: the routing-instance pairing named in comments must be the one
// production runs.
//
// This class of rot is not hypothetical here — it is what happened. `eval.rs`
// named `evaluate_interface_filter_routing_instance_event_counted` as the
// production pairing; the symbol is `#[cfg(test)]`. PR #6835 then EDITED that
// sentence ("the only external call site" -> "each of its external call sites")
// without noticing, turning one wrong reference into three. A comment cannot
// fail, so nothing caught either revision.
//
// The guard is structural because the property is: "no production file calls
// this symbol". Comments and string bodies are blanked first, so the corrected
// comments — which QUOTE the wrong symbol in order to name it — cannot satisfy
// or trip the scan.

/// Production `.rs` sources under `userspace-dp/src`, comments and strings
/// blanked. Test files are excluded by the same predicate the #6929 sweep uses.
fn production_sources_7053() -> Vec<(String, String)> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    crate::test_support::source_scan::afxdp_rs_files(&root, &mut files);
    let mut out = Vec::new();
    for path in files {
        let rel = path
            .strip_prefix(&root)
            .expect("under src")
            .to_string_lossy()
            .replace('\\', "/");
        if crate::test_support::source_scan::is_fixture(&root, &rel) {
            continue;
        }
        let src = std::fs::read_to_string(&path).expect("read source");
        out.push((
            rel,
            crate::test_support::source_scan::blank_comments_and_strings(&src),
        ));
    }
    out
}

#[test]
fn no_production_caller_of_the_test_only_routing_instance_wrapper_7053() {
    const TEST_ONLY: &str = "evaluate_interface_filter_routing_instance_event_counted(";
    const PRODUCTION: &str = "evaluate_filter_ref_routing_instance_event_counted(";

    let sources = production_sources_7053();
    assert!(
        sources.len() >= 100,
        "only {} production sources were scanned; the walk or the fixture filter \
         is broken and every absence below is vacuous",
        sources.len()
    );

    // The test-only wrapper may appear ONLY in filter/engine/eval.rs, which
    // defines it and holds the `#[cfg(test)]` wrapper that calls it. Anywhere
    // else is a production caller of a symbol that is not in the shipped binary.
    let mut callers: Vec<&str> = sources
        .iter()
        .filter(|(rel, cleaned)| rel != "filter/engine/eval.rs" && cleaned.contains(TEST_ONLY))
        .map(|(rel, _)| rel.as_str())
        .collect();
    callers.sort_unstable();
    assert!(
        callers.is_empty(),
        "production file(s) {callers:?} name \
         `evaluate_interface_filter_routing_instance_event_counted`, which is \
         `#[cfg(test)]`. Production pairs with the `&Filter` core \
         `evaluate_filter_ref_routing_instance_event_counted`, reached through \
         `ingress_route_table_override` (afxdp/forwarding/pbr.rs) (#7053)"
    );

    // POSITIVE CONTROL. Without it the assertion above passes if the scan reads
    // nothing, if the needle stops matching, or if the production symbol is
    // renamed and the whole pairing disappears.
    let prod_callers: Vec<&str> = sources
        .iter()
        .filter(|(rel, cleaned)| rel != "filter/engine/eval.rs" && cleaned.contains(PRODUCTION))
        .map(|(rel, _)| rel.as_str())
        .collect();
    assert!(
        prod_callers.contains(&"afxdp/forwarding/pbr.rs"),
        "the PRODUCTION routing-instance evaluator is not called from \
         afxdp/forwarding/pbr.rs (found in {prod_callers:?}). Either the pairing \
         moved — in which case the eval.rs comments naming pbr.rs are now wrong \
         again — or this scan is matching nothing (#7053)"
    );

    // And the definition really is test-only, which is the premise the whole
    // guard rests on.
    let eval = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/filter/engine/eval.rs"),
    )
    .expect("read eval.rs");
    let def = eval
        .find("pub(crate) fn evaluate_interface_filter_routing_instance_event_counted")
        .expect("the wrapper definition must exist");
    assert!(
        eval[..def].trim_end().ends_with("#[cfg(test)]"),
        "`evaluate_interface_filter_routing_instance_event_counted` is no longer \
         `#[cfg(test)]`. If it became production, the eval.rs comments corrected \
         by #7053 need revisiting — they say it is not on a production path"
    );
}


// ---------------------------------------------------------------------------
// #7174 (C19): a non-first fragment's SYNTHETIC ports must not be matched
// against a port-constrained term.
//
// A non-first fragment carries no L4 header; its ports arrive as 0. Against a
// `*-port-except` term that INVERTED the verdict, because port_match is
// `matcher.matches(port) ^ except` — 0 is not in the except set, so the term
// spuriously MATCHED. `from destination-port-except 22; then discard;`
// discarded every non-first fragment of a port-22 flow.
//
// THE THIRD CELL IS THE ONE THAT MATTERS. The obvious fix — gate ports on
// `l4_present` the way tcp-flags / icmp-type already are — is WRONG, and
// measured wrong: it reds 11+ tests. `term_matches_v4/v6` is shared with the
// flow-cache path, which evaluates real cached flows with
// `TermMatchExtra::default()` (l4_present: false) while passing ports that came
// from the flow's 5-tuple SessionKey and are real. Gating on l4_present alone
// stops every port-constrained term matching on every cached flow.
//
// `is_fragment` is what discriminates: L3-derived and valid regardless of
// l4_present, so a non-first fragment is (true, false) while a cached flow is
// (false, false).
// ---------------------------------------------------------------------------

fn dport_except_22_filter_7174(family: &str) -> Vec<FirewallFilterSnapshot> {
    vec![FirewallFilterSnapshot {
        name: "dport-except-7174".into(),
        family: family.into(),
        terms: vec![FirewallTermSnapshot {
            name: "deny-except-22".into(),
            protocols: vec!["tcp".into()],
            action: "discard".into(),
            destination_ports_except: vec!["22".into()],
            ..Default::default()
        }],
        ..Default::default()
    }]
}

#[test]
fn non_first_fragment_does_not_match_a_port_except_term_v4_7174() {
    let state = make_filter_state(&dport_except_22_filter_7174("inet"), &[]);
    // A non-first fragment: no L4 header, synthetic port 0, is_fragment set.
    let frag = TermMatchExtra {
        is_fragment: true,
        l4_present: false,
        ..Default::default()
    };
    let result = evaluate_filter(
        &state,
        "inet:dport-except-7174",
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_TCP,
        0,
        0,
        0,
        frag,
    );
    assert_eq!(
        result.action,
        FilterAction::Accept,
        "a non-first fragment has no ports, so a destination-port-except term must not \
         match it. Matching turned `except 22` into a discard for every fragment of a \
         port-22 flow, because 0 is not 22 (#7174 C19)"
    );
}

#[test]
fn non_first_fragment_does_not_match_a_port_except_term_v6_7174() {
    let state = make_filter_state(&dport_except_22_filter_7174("inet6"), &[]);
    let frag = TermMatchExtra {
        is_fragment: true,
        l4_present: false,
        ..Default::default()
    };
    let result = evaluate_filter(
        &state,
        "inet6:dport-except-7174",
        IpAddr::V6("2001:db8::1".parse().unwrap()),
        IpAddr::V6("2001:db8::2".parse().unwrap()),
        PROTO_TCP,
        0,
        0,
        0,
        frag,
    );
    assert_eq!(
        result.action,
        FilterAction::Accept,
        "the v6 matcher is a structural copy of the v4 one, so a gate present in one and \
         not the other is the failure mode (#7174 C19)"
    );
}

// THE CONTROL. A cached flow presents l4_present: false with REAL ports taken
// from its 5-tuple SessionKey, and is_fragment: false. It must still match.
//
// This is the assertion the obvious fix fails. Without it, gating ports on
// l4_present alone passes both cells above while silently disabling port
// filtering for every established flow.
#[test]
fn a_cached_flow_still_matches_a_port_term_despite_no_l4_present_7174() {
    let state = make_filter_state(&dport_except_22_filter_7174("inet"), &[]);
    // The flow-cache shape: TermMatchExtra::default() -> l4_present false,
    // is_fragment false; ports supplied by the caller from the SessionKey.
    let cached = TermMatchExtra::default();
    let result = evaluate_filter(
        &state,
        "inet:dport-except-7174",
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_TCP,
        54321,
        12345,
        0,
        cached,
    );
    assert_eq!(
        result.action,
        FilterAction::Discard,
        "a CACHED flow carries l4_present: false but REAL ports from its SessionKey, so a \
         port-except term must still match. If this is Accept, ports were gated on \
         l4_present alone and port filtering is now silently dead for every established \
         flow — the mistake the narrow is_fragment gate exists to avoid (#7174 C19)"
    );
}

// And the positive control for the fragment cells: the SAME filter must still
// discard a real non-fragment packet on a non-excepted port. Without it, a
// matcher that rejected everything would satisfy both fragment assertions.
#[test]
fn a_whole_packet_still_matches_the_port_except_term_7174() {
    let state = make_filter_state(&dport_except_22_filter_7174("inet"), &[]);
    let whole = TermMatchExtra {
        l4_present: true,
        ..Default::default()
    };
    let result = evaluate_filter(
        &state,
        "inet:dport-except-7174",
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_TCP,
        54321,
        12345,
        0,
        whole,
    );
    assert_eq!(
        result.action,
        FilterAction::Discard,
        "port 12345 is not in the except list, so a whole packet must still be discarded — \
         otherwise the fragment cells pass against a matcher that rejects everything"
    );
}

/// #9503: a color-blind three-color policer with `then loss-priority` meters
/// and never drops. Before #9503 the compiler failed it closed (every packet on
/// the term dropped) and the Go capability gate disarmed forwarding
/// appliance-wide. The same packets as three_color_empty_then_action_uses_default_discard:
/// the second one is RED, counted as red, and forwarded.
#[test]
fn three_color_loss_priority_meters_without_dropping_9503() {
    let state = make_filter_state_with_three_color(
        &[FirewallFilterSnapshot {
            name: "policed".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "meter".into(),
                action: "accept".into(),
                policer: "marking-pol".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[ThreeColorPolicerSnapshot {
            name: "marking-pol".into(),
            mode: "single-rate".into(),
            color_blind: true,
            committed_rate_bytes_per_sec: 1,
            committed_burst_bytes: 100,
            peak_or_excess_burst_bytes: 50,
            then_action: "loss-priority high".into(),
            ..Default::default()
        }],
    );

    let filter = state.filters.get("inet:policed").unwrap();
    let eval = |len| {
        evaluate_filter_ref_tx_selection_runtime_counted(
            filter,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            PROTO_UDP,
            12345,
            5000,
            0,
            TermMatchExtra::default(),
            len,
            0,
        )
    };
    let green = eval(100);
    let red = eval(51);

    assert!(!green.policer_drop, "green is forwarded");
    assert!(!red.policer_drop, "loss-priority meters only: RED is forwarded, not dropped");
    let status = state.three_color_policer_statuses();
    assert_eq!(status.len(), 1, "the policer compiled rather than failing closed");
    assert_eq!(status[0].green_packets, 1);
    assert_eq!(status[0].red_packets, 1, "the excess is still metered");
    assert_eq!(status[0].drop_packets, 0, "and nothing is dropped");
}

/// #9882: a color-blind three-color policer with `then forwarding-class`
/// meters and never drops — the second marking spelling, same posture as the
/// #9503 `loss-priority` cell above. Without the shape-check admission the
/// compiler failed it closed (every packet on the term dropped) and the Go
/// capability gate disarmed forwarding appliance-wide. Same packets as
/// three_color_loss_priority_meters_without_dropping_9503: the second one is
/// RED, counted as red, and forwarded.
#[test]
fn three_color_forwarding_class_meters_without_dropping_9882() {
    let state = make_filter_state_with_three_color(
        &[FirewallFilterSnapshot {
            name: "policed".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "meter".into(),
                action: "accept".into(),
                policer: "marking-pol".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[ThreeColorPolicerSnapshot {
            name: "marking-pol".into(),
            mode: "single-rate".into(),
            color_blind: true,
            committed_rate_bytes_per_sec: 1,
            committed_burst_bytes: 100,
            peak_or_excess_burst_bytes: 50,
            then_action: "forwarding-class af11".into(),
            ..Default::default()
        }],
    );

    let filter = state.filters.get("inet:policed").unwrap();
    let eval = |len| {
        evaluate_filter_ref_tx_selection_runtime_counted(
            filter,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            PROTO_UDP,
            12345,
            5000,
            0,
            TermMatchExtra::default(),
            len,
            0,
        )
    };
    let green = eval(100);
    let red = eval(51);

    assert!(!green.policer_drop, "green is forwarded");
    assert!(!red.policer_drop, "forwarding-class meters only: RED is forwarded, not dropped");
    let status = state.three_color_policer_statuses();
    assert_eq!(status.len(), 1, "the policer compiled rather than failing closed");
    assert_eq!(status[0].green_packets, 1);
    assert_eq!(status[0].red_packets, 1, "the excess is still metered");
    assert_eq!(status[0].drop_packets, 0, "and nothing is dropped");
}

// === #16128: per-family differential for the one generic term-walk ===
//
// The v4/v6 evaluators are now ONE family-generic body
// (`term_matches_family` / `evaluate_*_family`) behind thin wrappers, and
// address membership is the shared `crate::prefix::nets_match` with `except`
// EXPLICIT (filter passes its flag; source NAT passes `false`). These tests
// run the SAME term shape through both families and assert identical
// verdicts on the empty / except / port-exception cells. Four of the eight
// collapsed generic walk bodies are exercised directly: the full counted
// walk (Cells 1-5, via `evaluate_filter`), TX-selection counted, cached
// TX-selection, and cached input-counter capture (the second test below,
// empty cells only). NOT directly exercised here: routing-instance
// evaluation, non-routing evaluation / terminal-deny replay, and cached
// input-policer capture — those bodies are covered by their pre-existing
// tests, not by these cells. The NAT
// explicit-`false` arm and the cross-family empty-except cell are pinned in
// `nat_shared_nets_match_explicit_false_16128` (nat/tests_source.rs) and
// Cell 5 below respectively. FAIL-ON-REVERT: (a) make the shared empty guard
// return a hardcoded `false` and the empty-except Discard cells flip to
// Accept; (b) drop `except` (treat it as always false) and the non-empty
// except + port-exception cells flip; (c) revert only ONE family's wrapper
// to a hand-rolled body that ignores `except` and that family's cells flip
// while the other family's stay green — the drift class this collapse kills.

#[test]
fn family_differential_empty_except_port_except_16128() {
    // One helper builds the same two-term filter in either family:
    //   t0: fall-through `then count c0; then log; then next term`
    //   t1: the scoped discard under test
    //   (implicit Accept if nothing matches — deliberate, filter/README.md)
    fn build(family: &str, scoped: FirewallTermSnapshot) -> FilterState {
        make_filter_state(
            &[FirewallFilterSnapshot {
                name: "diff".into(),
                family: family.into(),
                terms: vec![
                    FirewallTermSnapshot {
                        name: "count-log-fallthrough".into(),
                        action: String::new(),
                        next_term: true,
                        count: "c0".into(),
                        log: true,
                        ..Default::default()
                    },
                    scoped,
                ],
                ..Default::default()
            }],
            &[],
        )
    }
    fn verdict(
        state: &FilterState,
        key: &str,
        src: IpAddr,
        dst: IpAddr,
        dst_port: u16,
    ) -> (FilterAction, Option<(u32, u32, FilterAction)>, u64) {
        let r = evaluate_filter(
            state,
            key,
            src,
            dst,
            PROTO_TCP,
            12345,
            dst_port,
            0,
            TermMatchExtra::default(),
        );
        let lm = r
            .log_match
            .map(|m| (m.filter_id, m.term_id, m.action));
        let filter = state.filters.get(key).expect("filter compiled");
        crate::filter::flush_recorded_filter_counters();
        crate::policy::flush_recorded_policy_hit_counters();
        let bumped = filter.terms[0].counter.packets();
        (r.action, lm, bumped)
    }

    let v4_src_in = IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3));
    let v4_src_out = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    let v4_dst = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let v6_src_in: IpAddr = "2001:db8::1".parse().unwrap();
    let v6_src_out: IpAddr = "2001:dead::1".parse().unwrap();
    let v6_dst: IpAddr = "2001:db8:ffff::1".parse().unwrap();

    // Cell 1: empty + except -> match ALL in BOTH families.
    for (family, key, src_in) in [
        ("inet", "inet:diff", v4_src_in),
        ("inet6", "inet6:diff", v6_src_in),
    ] {
        let dst = if key.starts_with("inet6") { v6_dst } else { v4_dst };
        let state = build(
            family,
            FirewallTermSnapshot {
                name: "empty-except-discard".into(),
                source_addresses: vec![],
                source_except: true,
                source_constrained: true,
                action: "discard".into(),
                ..Default::default()
            },
        );
        let (action, lm, bumped) = verdict(&state, key, src_in, dst, 443);
        assert_eq!(action, FilterAction::Discard, "{family}: empty+except must match all");
        assert_eq!(bumped, 1, "{family}: fall-through counter must bump once");
        let lm = lm.expect("fall-through log term must produce log_match");
        assert_eq!(lm.2, FilterAction::Discard, "{family}: log_match action follows verdict");
    }

    // Cell 2: empty + positive -> match NOTHING in BOTH families.
    for (family, key, src_in, dst) in [
        ("inet", "inet:diff", v4_src_in, v4_dst),
        ("inet6", "inet6:diff", v6_src_in, v6_dst),
    ] {
        let state = build(
            family,
            FirewallTermSnapshot {
                name: "empty-positive-discard".into(),
                source_addresses: vec![],
                source_constrained: true,
                action: "discard".into(),
                ..Default::default()
            },
        );
        let (action, _, bumped) = verdict(&state, key, src_in, dst, 443);
        assert_eq!(action, FilterAction::Accept, "{family}: empty+positive must match nothing (implicit Accept)");
        assert_eq!(bumped, 1, "{family}: fall-through counter still bumps");
    }

    // Cell 3: non-empty except membership in BOTH families.
    for (family, key, nets, src_in, src_out, dst) in [
        ("inet", "inet:diff", vec!["10.0.0.0/8".to_string()], v4_src_in, v4_src_out, v4_dst),
        ("inet6", "inet6:diff", vec!["2001:db8::/32".to_string()], v6_src_in, v6_src_out, v6_dst),
    ] {
        let state = build(
            family,
            FirewallTermSnapshot {
                name: "except-discard".into(),
                source_addresses: nets,
                source_except: true,
                source_constrained: true,
                action: "discard".into(),
                ..Default::default()
            },
        );
        let (inside, _, _) = verdict(&state, key, src_in, dst, 443);
        assert_eq!(inside, FilterAction::Accept, "{family}: in-set source is excepted");
        let (outside, _, _) = verdict(&state, key, src_out, dst, 443);
        assert_eq!(outside, FilterAction::Discard, "{family}: out-of-set source is discarded");
    }

    // Cell 4: port-exception in BOTH families (incl. the #3205 fail-closed
    // unresolved cell through the snapshot compiler).
    for (family, key, src, dst) in [
        ("inet", "inet:diff", v4_src_out, v4_dst),
        ("inet6", "inet6:diff", v6_src_out, v6_dst),
    ] {
        let state = build(
            family,
            FirewallTermSnapshot {
                name: "port-except-discard".into(),
                protocols: vec!["tcp".into()],
                destination_ports_except: vec!["22".into()],
                action: "discard".into(),
                ..Default::default()
            },
        );
        let (excepted, _, _) = verdict(&state, key, src, dst, 22);
        assert_eq!(excepted, FilterAction::Accept, "{family}: dst port 22 is excepted");
        let (other, _, _) = verdict(&state, key, src, dst, 443);
        assert_eq!(other, FilterAction::Discard, "{family}: dst port 443 matches port-except discard");

        // Unresolved port-except: constrained + zero ranges must match
        // NOTHING in both families (#3205), never invert to match-all.
        let state = build(
            family,
            FirewallTermSnapshot {
                name: "port-except-unresolved".into(),
                protocols: vec!["tcp".into()],
                destination_ports_except: vec!["notaport".into()],
                action: "discard".into(),
                ..Default::default()
            },
        );
        let (action, _, _) = verdict(&state, key, src, dst, 443);
        assert_eq!(action, FilterAction::Accept, "{family}: unresolved port-except must fail closed (fall through to implicit Accept)");
    }

    // Cell 5: cross-family empty-except (helper-level property, NOT a
    // supported configuration). A v4-only `except` scope evaluated
    // for a v6 packet: the v6 vec is empty while `source_except` (shared
    // across families) is true, so "not in {}" matches ALL — the v6 packet
    // is discarded. The snapshot compiler rejects a wrong-family-ONLY scope
    // (#14446), so fabricate the term directly (the #8630 precedent): clone
    // a compiled term and override its address fields. This pins the
    // `term_matches_family::<V6Family>` empty-vec answer only; it is not
    // evidence that wrong-family-only terms are admissible configuration.
    {
        let state = build(
            "inet",
            FirewallTermSnapshot {
                name: "cross-base".into(),
                action: "accept".into(),
                ..Default::default()
            },
        );
        let base = state
            .filters
            .get("inet:diff")
            .expect("filter compiled")
            .terms[1]
            .clone();
        let cross = FilterTerm {
            source_v4: vec![PrefixV4::from_net("10.0.0.0/8".parse().expect("v4 net"))],
            source_v6: vec![],
            source_addr_constrained: true,
            source_except: true,
            dest_addr_constrained: false,
            dest_except: false,
            action: FilterAction::Discard,
            counter: Arc::new(FilterTermCounter::default()),
            ..base
        };
        let mut filter: Filter = (**state.filters.get("inet:diff").unwrap()).clone();
        filter.terms = vec![cross];
        let mut st = FilterState::default();
        st.filters.insert("inet:diff".into(), Arc::new(filter));
        let r = evaluate_filter(
            &st,
            "inet:diff",
            v6_src_in,
            v6_dst,
            PROTO_TCP,
            12345,
            443,
            0,
            TermMatchExtra::default(),
        );
        assert_eq!(
            r.action,
            FilterAction::Discard,
            "cross-family: v6 packet vs v4-only except scope (empty v6 vec) must match-all and discard"
        );
        // Positive cross-family control: same shape without `except` matches
        // NOTHING for v6 (empty vec, positive) — implicit Accept.
        let mut cross_pos = st
            .filters
            .get("inet:diff")
            .expect("filter compiled")
            .terms[0]
            .clone();
        cross_pos.source_except = false;
        let mut filter2: Filter = (**st.filters.get("inet:diff").unwrap()).clone();
        filter2.terms = vec![cross_pos];
        let mut st2 = FilterState::default();
        st2.filters.insert("inet:diff".into(), Arc::new(filter2));
        let r2 = evaluate_filter(
            &st2,
            "inet:diff",
            v6_src_in,
            v6_dst,
            PROTO_TCP,
            12345,
            443,
            0,
            TermMatchExtra::default(),
        );
        assert_eq!(
            r2.action,
            FilterAction::Accept,
            "cross-family: v6 packet vs v4-only positive scope (empty v6 vec) must match nothing"
        );
    }
}

// === #16128: the OTHER collapsed walkers agree with `evaluate_filter` ===
//
// The differential above drives `evaluate_filter_ref_counted_family`. The
// cached TX-selection walk (`cache_sensitive.rs`), the cached input-counter
// capture, and the TX-selection counted walk (`tx_selection.rs`) are separate
// generic bodies; a regression in any one of them (e.g. a wrapper rewired to
// ignore `except`) must red HERE, not pass because the counted path is green.
#[test]
fn family_differential_other_walkers_16128() {
    // Same empty-except discard term in both families, driven through an
    // interface input filter so the cached counter capture is reachable.
    for (family, input_field_v4, src, dst) in [
        ("inet", true, IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)), IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        ("inet6", false, "2001:db8::1".parse::<IpAddr>().unwrap(), "2001:db8:ffff::1".parse::<IpAddr>().unwrap()),
    ] {
        let is_v6 = !input_field_v4;
        let scoped = FirewallTermSnapshot {
            name: "empty-except-discard".into(),
            source_addresses: vec![],
            source_except: true,
            source_constrained: true,
            action: "discard".into(),
            count: "scoped-hit".into(),
            ..Default::default()
        };
        let iface = if input_field_v4 {
            crate::InterfaceSnapshot { ifindex: 7, filter_input_v4: "diff".into(), ..Default::default() }
        } else {
            crate::InterfaceSnapshot { ifindex: 7, filter_input_v6: "diff".into(), ..Default::default() }
        };
        let state = make_filter_state_with_interfaces(
            &[FirewallFilterSnapshot {
                name: "diff".into(),
                family: family.into(),
                terms: vec![scoped],
                ..Default::default()
            }],
            &[iface],
        );
        let filter = if is_v6 {
            state.iface_filter_v6_fast.get(&7).expect("v6 input filter")
        } else {
            state.iface_filter_v4_fast.get(&7).expect("v4 input filter")
        };
        // (a) TX-selection counted walk: empty+except matches -> Discard.
        let tx = evaluate_filter_ref_tx_selection_counted(
            filter, src, dst, PROTO_TCP, 12345, 443, 0, TermMatchExtra::default(), 100,
        );
        assert_eq!(tx.action, FilterAction::Discard, "{family}: tx-selection walk must match empty+except");
        // (b) Cached TX-selection walk: same term, action + counter handle.
        let cached = evaluate_filter_ref_tx_selection_cached(
            filter, src, dst, PROTO_TCP, 12345, 443, 0,
        );
        assert_eq!(cached.action, FilterAction::Discard, "{family}: cached tx-selection walk must match empty+except");
        assert_eq!(cached.counters.len(), 1, "{family}: cached walk must capture the matched term counter");
        // (c) Cached input-counter capture: matched term's counter collected.
        let counters = evaluate_interface_input_filter_counters_cached(
            &state, 7, is_v6, src, dst, PROTO_TCP, 12345, 443, 0,
        );
        assert_eq!(counters.len(), 1, "{family}: cached input-counter capture must collect the empty+except term");
        // Control: positive empty scope matches NOTHING on all three walks.
        let scoped_pos = FirewallTermSnapshot {
            name: "empty-positive-discard".into(),
            source_addresses: vec![],
            source_constrained: true,
            action: "discard".into(),
            count: "scoped-hit".into(),
            ..Default::default()
        };
        let state = make_filter_state_with_interfaces(
            &[FirewallFilterSnapshot {
                name: "diff".into(),
                family: family.into(),
                terms: vec![scoped_pos],
                ..Default::default()
            }],
            &[if input_field_v4 {
                crate::InterfaceSnapshot { ifindex: 7, filter_input_v4: "diff".into(), ..Default::default() }
            } else {
                crate::InterfaceSnapshot { ifindex: 7, filter_input_v6: "diff".into(), ..Default::default() }
            }],
        );
        let filter = if is_v6 {
            state.iface_filter_v6_fast.get(&7).expect("v6 input filter")
        } else {
            state.iface_filter_v4_fast.get(&7).expect("v4 input filter")
        };
        let tx = evaluate_filter_ref_tx_selection_counted(
            filter, src, dst, PROTO_TCP, 12345, 443, 0, TermMatchExtra::default(), 100,
        );
        assert_eq!(tx.action, FilterAction::Accept, "{family}: tx-selection walk must not match empty+positive");
        let cached = evaluate_filter_ref_tx_selection_cached(
            filter, src, dst, PROTO_TCP, 12345, 443, 0,
        );
        assert_eq!(cached.action, FilterAction::Accept, "{family}: cached walk must not match empty+positive");
        let counters = evaluate_interface_input_filter_counters_cached(
            &state, 7, is_v6, src, dst, PROTO_TCP, 12345, 443, 0,
        );
        assert_eq!(counters.len(), 0, "{family}: cached counter capture must be empty for empty+positive");
    }
}

// ---------------------------------------------------------------------------
// #16496: live TX-selection walks must not clone counter/policer handles.
// `merge_matched_tx_modifiers` pushed an `Arc::clone` of every matched
// term's counter and three-color policer into the result on EVERY walk,
// including the metered/counted live transit walks that immediately drop
// them — a strong-count RMW on the cross-worker shared line per counted
// term per packet, plus a heap spill at >=3 handles (inline-2 SmallVec).
// Only the deferred generated-reply walk (#15268) consumes the handles.
//
// FAIL-ON-REVERT: removing the `collect_deferred` gate (collecting on
// every walk again) makes the live strong counts rise while the result
// is alive and the live result's handle sets non-empty -> RED below.
// ---------------------------------------------------------------------------

#[test]
fn live_tx_selection_walks_do_not_clone_handles_16496() {
    use std::sync::Arc as StdArc;
    let rt = |id: u32, name: &str| {
        let state = ThreeColorPolicerState::sr_tcm(1_000_000, 100_000, 50_000, true)
            .expect("valid srTCM");
        StdArc::new(ThreeColorPolicerRuntime::new(id, name.into(), state))
    };
    let make_term = |id: u32,
                     name: &str,
                     pol: &StdArc<ThreeColorPolicerRuntime>,
                     counter: &StdArc<FilterTermCounter>,
                     cont: bool| FilterTerm {
        id,
        name: name.into(),
        source_v4: Vec::new(),
        source_v6: Vec::new(),
        dest_v4: Vec::new(),
        dest_v6: Vec::new(),
        source_addr_constrained: false,
        dest_addr_constrained: false,
        source_except: false,
        dest_except: false,
        protocol_bitmap: [0; 4],
        protocol_match_enabled: false,
        source_ports: PortMatcher::Any,
        dest_ports: PortMatcher::Any,
        source_port_constrained: false,
        dest_port_constrained: false,
        source_port_except: false,
        dest_port_except: false,
        dscp_bitmap: 0,
        dscp_match_enabled: false,
        tcp_flags_mask: None,
        tcp_flags_forbidden: None,
        is_fragment: false,
        icmp_type_bitmap: [0; 4],
        icmp_type_match_enabled: false,
        icmp_code_bitmap: [0; 4],
        icmp_code_match_enabled: false,
        flex_enabled: false,
        flex_offset: 0,
        flex_length: 0,
        flex_value: 0,
        flex_mask: 0,
        flex_match_start: FlexMatchStart::Layer3,
        packet_lengths: PacketLengthMatcher::Any,
        packet_length_constrained: false,
        geo: TermGeoMatch::default(),
        action: FilterAction::Accept,
        continue_term: cont,
        count: "hits".into(),
        has_count: true,
        log: false,
        policer_name: StdArc::from(""),
        three_color_policer: Some(StdArc::clone(pol)),
        routing_instance: StdArc::from(""),
        forwarding_class: StdArc::from(""),
        dscp_rewrite: None,
        dynamic_app: None,
        counter: StdArc::clone(counter),
    };
    // Three fall-through counted+policed terms then a terminal accept:
    // >=3 handles would spill the inline-2 SmallVec to the heap if the
    // live walk collected them.
    let pols: Vec<_> = (0..3)
        .map(|i| rt(96_400 + i, &format!("pol-{i}")))
        .collect();
    let counters: Vec<_> = (0..3)
        .map(|_| StdArc::new(FilterTermCounter::default()))
        .collect();
    let mut terms: Vec<FilterTerm> = (0..3)
        .map(|i| make_term(i as u32 + 1, &format!("t{i}"), &pols[i], &counters[i], true))
        .collect();
    terms.push(make_term(4, "terminal", &pols[0], &counters[0], false));
    let filter = Filter {
        id: 1,
        name: "counted-policed".into(),
        family: "inet".into(),
        terms,
        affects_tx_selection: true,
        affects_route_lookup: false,
        has_counter_terms: true,
        has_log_terms: false,
        has_terminal_action_terms: true,
        has_dscp_match_terms: false,
        has_per_packet_l4_match_terms: false,
        has_three_color_policer_terms: true,
        tss: None,
        has_geo_match_terms: false,
        geo_table: crate::geoip::GeoTableHandle::new(),
    };
    let src = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    // NB: the counted walks charge via the thread-local coalescer, which
    // holds ONE pending `Arc` (the last-recorded counter) until flush.
    // The baselines below are taken after a flush, and every strong-count
    // assertion runs either on a flushed thread or accounts for that
    // single pending handle explicitly — the invariant under test is
    // that the RESULT holds no clone, not that charging holds none.
    crate::filter::flush_recorded_filter_counters();
    let counter_counts_before: Vec<usize> =
        counters.iter().map(StdArc::strong_count).collect();
    let policer_counts_before: Vec<usize> = pols.iter().map(StdArc::strong_count).collect();

    // (a) Metered live walk (now_ns = Some): charges inline, collects nothing.
    let metered = evaluate_filter_ref_tx_selection_runtime_counted(
        &filter,
        src,
        dst,
        PROTO_TCP,
        12345,
        443,
        0,
        TermMatchExtra::default(),
        100,
        0,
    );
    assert!(
        metered.counters.is_empty(),
        "#16496: metered live walk must collect no counter handles"
    );
    assert!(
        metered.three_color_policers.is_empty(),
        "#16496: metered live walk must collect no policer handles"
    );
    // The result holds no clone; the 4-slot coalescer holds one pending
    // handle per distinct charged counter (all 3 fit without eviction)
    // until flushed.
    for (i, counter) in counters.iter().enumerate() {
        assert_eq!(
            StdArc::strong_count(counter),
            counter_counts_before[i] + 1,
            "#16496: metered walk result must not clone counter {i} beyond its 1 coalescer slot"
        );
    }
    for (i, pol) in pols.iter().enumerate() {
        assert_eq!(
            StdArc::strong_count(pol),
            policer_counts_before[i],
            "#16496: metered walk must not clone policer {i} (strong count changed while result alive)"
        );
    }
    drop(metered);
    crate::filter::flush_recorded_filter_counters();
    // Positive control: the counted walk DID charge inline (the cell above
    // cannot pass on a walk that matched nothing).
    for (i, counter) in counters.iter().enumerate() {
        // Counter 0 charges twice: its fall-through term plus the
        // terminal term that re-uses it. Counters 1/2 charge once.
        let expected = if i == 0 { 2 } else { 1 };
        assert_eq!(
            counter.packets(),
            expected,
            "#16496 control: metered counted walk must charge counter {i} inline"
        );
    }

    // (b) Unmetered counted walk (now_ns = None, the plain counted entry):
    // same invariant — it is a live walk, not the deferred one.
    let counted = evaluate_filter_ref_tx_selection_counted(
        &filter,
        src,
        dst,
        PROTO_TCP,
        12345,
        443,
        0,
        TermMatchExtra::default(),
        100,
    );
    assert!(
        counted.counters.is_empty() && counted.three_color_policers.is_empty(),
        "#16496: unmetered counted walk must collect no handles"
    );
    // Same accounting as (a): the result holds nothing; the 4-slot
    // coalescer holds one pending handle per distinct charged counter
    // until flushed.
    for (i, counter) in counters.iter().enumerate() {
        assert_eq!(
            StdArc::strong_count(counter),
            counter_counts_before[i] + 1,
            "#16496: unmetered counted walk result must not clone counter {i} beyond its 1 coalescer slot"
        );
    }
    crate::filter::flush_recorded_filter_counters();
    for (i, counter) in counters.iter().enumerate() {
        assert_eq!(
            StdArc::strong_count(counter),
            counter_counts_before[i],
            "#16496: after coalescer flush while result still alive, result holds no counter {i} clone"
        );
    }
    drop(counted);

    // (c) Counter-suppressed live walk (ingress leg): also collects nothing.
    let uncounted = evaluate_filter_ref_tx_selection_uncounted(
        &filter,
        src,
        dst,
        PROTO_TCP,
        12345,
        443,
        0,
        TermMatchExtra::default(),
        100,
    );
    assert!(
        uncounted.counters.is_empty() && uncounted.three_color_policers.is_empty(),
        "#16496: counter-suppressed live walk must collect no handles"
    );
    for (i, pol) in pols.iter().enumerate() {
        assert_eq!(
            StdArc::strong_count(pol),
            policer_counts_before[i],
            "#16496: counter-suppressed walk must not clone policer {i}"
        );
    }
    drop(uncounted);
    // (d) Deferred walk (#15268): the ONLY collecting walk. It must retain
    // every matched handle (3 fall-through + terminal re-uses pols[0]/
    // counters[0], deduped by the Cached* containers to 3 + 3) and hold
    // them alive (strong counts +1 over the flushed baseline) while the
    // result lives, without charging inline.
    crate::filter::flush_recorded_filter_counters();
    let packets_before: Vec<u64> = counters
        .iter()
        .map(|c| c.packets())
        .collect();
    let deferred = evaluate_filter_ref_tx_selection_deferred(
        &filter,
        src,
        dst,
        PROTO_TCP,
        12345,
        443,
        0,
        TermMatchExtra::default(),
        100,
    );
    assert_eq!(
        deferred.counters.len(),
        3,
        "#16496: deferred walk must collect each distinct matched counter"
    );
    assert_eq!(
        deferred.three_color_policers.len(),
        3,
        "#16496: deferred walk must collect each distinct matched policer"
    );
    for (i, counter) in counters.iter().enumerate() {
        assert_eq!(
            StdArc::strong_count(counter),
            counter_counts_before[i] + 1,
            "#16496: deferred walk must hold counter {i} alive (+1 while result alive)"
        );
        assert_eq!(
            counter.packets(),
            packets_before[i],
            "#16496: deferred walk must not charge counter {i} inline"
        );
    }
    for (i, pol) in pols.iter().enumerate() {
        assert_eq!(
            StdArc::strong_count(pol),
            policer_counts_before[i] + 1,
            "#16496: deferred walk must hold policer {i} alive (+1 while result alive)"
        );
    }
    // Settlement replay charges each collected counter exactly once.
    deferred
        .counters
        .for_each(|c| record_filter_counter(c, 100));
    crate::filter::flush_recorded_filter_counters();
    for (i, counter) in counters.iter().enumerate() {
        assert_eq!(
            counter.packets(),
            packets_before[i] + 1,
            "#16496: deferred replay must charge counter {i} exactly once"
        );
    }

    crate::filter::flush_recorded_filter_counters();
    let (walk, allocations) = crate::test_alloc::count_allocs(|| {
        evaluate_filter_ref_tx_selection_runtime_counted(
            &filter,
            src,
            dst,
            PROTO_TCP,
            12345,
            443,
            0,
            TermMatchExtra::default(),
            100,
            0,
        )
    });
    assert!(
        walk.counters.is_empty() && walk.three_color_policers.is_empty(),
        "#17272: a live counted/policed walk collects no handles"
    );
    assert_eq!(
        allocations, 0,
        "#17272: warmed counted/policed live filter walk must not allocate"
    );
    drop(walk);
    crate::filter::flush_recorded_filter_counters();
}

/// #19472: architectural invariant + single-walk dedup guard for
/// `MeteredThreeColorPolicers`.
///
/// Pins the actual `MeteredThreeColorPolicerEntry` and
/// `MeteredThreeColorPolicers` layout (8-byte drop-free entries, inline-8
/// `SmallVec`), verifies that a caller-owned `MeteredThreeColorPolicers`
/// populated by `evaluate_filter_ref_tx_selection_runtime_counted_dedup`
/// retains zero `Arc` clones while both `metered` and `res` are alive, and
/// verifies zero heap allocations for <=8 distinct policers plus clean spill
/// and cached `dscp_rewrite` replay when >8 distinct policers are metered.
#[test]
fn tx_selection_live_walk_dedups_repeated_policer_id_zero_alloc_19472() {
    use std::sync::Arc as StdArc;

    assert_eq!(
        std::mem::size_of::<MeteredThreeColorPolicerEntry>(),
        8,
        "#19472: MeteredThreeColorPolicerEntry must stay 8 bytes (no hidden padding)"
    );
    assert!(
        !std::mem::needs_drop::<MeteredThreeColorPolicerEntry>(),
        "#19472: MeteredThreeColorPolicerEntry must be drop-free (no Arc handles)"
    );
    assert_eq!(
        std::mem::size_of::<MeteredThreeColorPolicers>(),
        std::mem::size_of::<smallvec::SmallVec<[MeteredThreeColorPolicerEntry; 8]>>(),
        "#19472: MeteredThreeColorPolicers layout must match SmallVec<[MeteredThreeColorPolicerEntry; 8]>"
    );

    let treatments = ThreeColorTreatments {
        green: ColorTreatment::default(),
        yellow: ColorTreatment::default(),
        red: ColorTreatment::drop(),
    };
    let state = ThreeColorPolicerState::sr_tcm_with_treatments(1_000, 1_000, 1, true, treatments)
        .expect("valid srTCM");
    let shared_pol = StdArc::new(ThreeColorPolicerRuntime::new(
        97_472,
        "shared-pol".into(),
        state,
    ));
    let make_term_with =
        |id: u32, name: &str, pol: &StdArc<ThreeColorPolicerRuntime>, cont: bool| FilterTerm {
            id,
            name: name.into(),
            source_v4: Vec::new(),
            source_v6: Vec::new(),
            dest_v4: Vec::new(),
            dest_v6: Vec::new(),
            source_addr_constrained: false,
            dest_addr_constrained: false,
            source_except: false,
            dest_except: false,
            protocol_bitmap: [0; 4],
            protocol_match_enabled: false,
            source_ports: PortMatcher::Any,
            dest_ports: PortMatcher::Any,
            source_port_constrained: false,
            dest_port_constrained: false,
            source_port_except: false,
            dest_port_except: false,
            dscp_bitmap: 0,
            dscp_match_enabled: false,
            tcp_flags_mask: None,
            tcp_flags_forbidden: None,
            is_fragment: false,
            icmp_type_bitmap: [0; 4],
            icmp_type_match_enabled: false,
            icmp_code_bitmap: [0; 4],
            icmp_code_match_enabled: false,
            flex_enabled: false,
            flex_offset: 0,
            flex_length: 0,
            flex_value: 0,
            flex_mask: 0,
            flex_match_start: FlexMatchStart::Layer3,
            packet_lengths: PacketLengthMatcher::Any,
            packet_length_constrained: false,
            geo: TermGeoMatch::default(),
            action: FilterAction::Accept,
            continue_term: cont,
            count: String::new(),
            has_count: false,
            log: false,
            policer_name: StdArc::from(""),
            three_color_policer: Some(StdArc::clone(pol)),
            routing_instance: StdArc::from(""),
            forwarding_class: StdArc::from(""),
            dscp_rewrite: None,
            dynamic_app: None,
            counter: StdArc::new(FilterTermCounter::default()),
        };
    let filter = Filter {
        id: 1,
        name: "dup-pol".into(),
        family: "inet".into(),
        terms: vec![
            make_term_with(1, "t1", &shared_pol, true),
            make_term_with(2, "t2", &shared_pol, false),
        ],
        affects_tx_selection: false,
        affects_route_lookup: false,
        has_counter_terms: false,
        has_log_terms: false,
        has_terminal_action_terms: false,
        has_dscp_match_terms: false,
        has_per_packet_l4_match_terms: false,
        has_three_color_policer_terms: true,
        tss: None,
        has_geo_match_terms: false,
        geo_table: crate::geoip::GeoTableHandle::new(),
    };
    let src = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let strong_before = StdArc::strong_count(&shared_pol);

    // Caller-owned tracker stays alive across the strong-count check so a
    // regression that stored `Arc<ThreeColorPolicerRuntime>` in the tracker
    // or on `res.three_color_policers` immediately fails this assertion.
    let mut metered = MeteredThreeColorPolicers::new();
    let (res, allocs) = crate::test_alloc::count_allocs(|| {
        evaluate_filter_ref_tx_selection_runtime_counted_dedup(
            &filter,
            src,
            dst,
            PROTO_TCP,
            12345,
            443,
            0,
            TermMatchExtra::default(),
            800,
            0,
            &mut metered,
        )
    });
    assert_eq!(allocs, 0, "#19472: metered dedup walk must not allocate");
    assert!(
        res.three_color_policers.is_empty(),
        "#19472/#16496: live metered walk must not collect policer handles"
    );
    assert_eq!(
        StdArc::strong_count(&shared_pol),
        strong_before,
        "#19472/#16496: live metered tracker + result must hold zero policer Arc clones"
    );
    assert!(
        !res.policer_drop,
        "#19472: 800B must admit once against 1000B CBS"
    );
    assert!(res.policer_metered);
    drop(res);
    drop(metered);
    let st = shared_pol.status();
    assert_eq!(st.green_packets, 1);
    assert_eq!(st.green_bytes, 800);
    assert_eq!(st.red_packets, 0);
    assert_eq!(st.drop_packets, 0);

    // Spill (>8 distinct policer IDs) + dscp_rewrite replay: 10 distinct
    // policers (first marks DSCP 46, remaining 9 carry no rewrite) followed by
    // a re-walk hitting policer 0 again must spill cleanly, meter each of the
    // 10 runtimes once, and replay policer 0's DSCP 46 on the second encounter.
    let spill_pols: Vec<StdArc<ThreeColorPolicerRuntime>> = (0..10u32)
        .map(|i| {
            let t = ThreeColorTreatments {
                green: if i == 0 {
                    ColorTreatment::rewrite(46)
                } else {
                    ColorTreatment::default()
                },
                yellow: ColorTreatment::default(),
                red: ColorTreatment::drop(),
            };
            let s = ThreeColorPolicerState::sr_tcm_with_treatments(1_000, 1_000, 1, true, t)
                .expect("valid srTCM");
            StdArc::new(ThreeColorPolicerRuntime::new(
                97_500 + i,
                format!("spill-pol-{i}"),
                s,
            ))
        })
        .collect();
    let spill_terms: Vec<FilterTerm> = spill_pols
        .iter()
        .enumerate()
        .map(|(i, p)| make_term_with(i as u32 + 1, &format!("s{i}"), p, i + 1 < spill_pols.len()))
        .collect();
    let spill_filter = Filter {
        id: 2,
        name: "spill-pol".into(),
        family: "inet".into(),
        terms: spill_terms,
        affects_tx_selection: true,
        affects_route_lookup: false,
        has_counter_terms: false,
        has_log_terms: false,
        has_terminal_action_terms: false,
        has_dscp_match_terms: false,
        has_per_packet_l4_match_terms: false,
        has_three_color_policer_terms: true,
        tss: None,
        has_geo_match_terms: false,
        geo_table: crate::geoip::GeoTableHandle::new(),
    };
    let replay_filter = Filter {
        id: 3,
        name: "replay-pol".into(),
        family: "inet".into(),
        terms: vec![make_term_with(1, "r0", &spill_pols[0], false)],
        affects_tx_selection: true,
        affects_route_lookup: false,
        has_counter_terms: false,
        has_log_terms: false,
        has_terminal_action_terms: false,
        has_dscp_match_terms: false,
        has_per_packet_l4_match_terms: false,
        has_three_color_policer_terms: true,
        tss: None,
        has_geo_match_terms: false,
        geo_table: crate::geoip::GeoTableHandle::new(),
    };
    let mut spill_metered = MeteredThreeColorPolicers::new();
    let first = evaluate_filter_ref_tx_selection_runtime_counted_dedup(
        &spill_filter,
        src,
        dst,
        PROTO_TCP,
        12345,
        443,
        0,
        TermMatchExtra::default(),
        800,
        0,
        &mut spill_metered,
    );
    assert!(!first.policer_drop);
    assert_eq!(first.dscp_rewrite, Some(46));
    let second = evaluate_filter_ref_tx_selection_runtime_uncounted_dedup(
        &replay_filter,
        src,
        dst,
        PROTO_TCP,
        12345,
        443,
        0,
        TermMatchExtra::default(),
        800,
        0,
        &mut spill_metered,
    );
    assert!(!second.policer_drop);
    assert_eq!(
        second.dscp_rewrite,
        Some(46),
        "#19472: spilled dedup hit must replay recorded policer DSCP rewrite without re-metering"
    );
    for (i, pol) in spill_pols.iter().enumerate() {
        let st = pol.status();
        assert_eq!(
            st.green_packets, 1,
            "#19472: spill policer {i} must be metered exactly once"
        );
        assert_eq!(st.red_packets, 0);
    }
}

#[test]
fn geoip_filter_country_and_asn_matching_and_atomic_reload_19584() {
    use crate::geoip::{GeoTable, GeoTableHandle};
    use crate::protocol::{
        GeoIPASNEntrySnapshot, GeoIPCountryEntrySnapshot, GeoIPTableSnapshot,
    };

    let geo_handle = GeoTableHandle::new();

    let filters = vec![
        FirewallFilterSnapshot {
            name: "geo-v4".to_string(),
            family: "inet".to_string(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "drop-ru".to_string(),
                    source_countries: vec!["RU".to_string()],
                    count: "ru-hits".to_string(),
                    action: "discard".to_string(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "drop-non-us-dst".to_string(),
                    destination_countries_except: vec!["US".to_string()],
                    destination_asns: vec![64500],
                    action: "reject".to_string(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "accept-cf-asn".to_string(),
                    source_asns: vec![13335],
                    count: "cf-hits".to_string(),
                    action: "accept".to_string(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "default-drop".to_string(),
                    action: "discard".to_string(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        },
        FirewallFilterSnapshot {
            name: "geo-v6".to_string(),
            family: "inet6".to_string(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "allow-jp-v6".to_string(),
                    source_countries: vec!["JP".to_string()],
                    source_asns_except: vec![65500],
                    action: "accept".to_string(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "default-drop-v6".to_string(),
                    action: "discard".to_string(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        },
    ];

    let state = parse_filter_state_with_three_color_preserving_and_geo(
        &filters,
        &[],
        &[],
        &[],
        "",
        "",
        None,
        geo_handle.clone(),
    )
    .expect("compile geo filters");

    // Empty GeoIP DB -> every GeoIP term fails closed -> falls through to default-drop.
    let res_empty = evaluate_filter(
        &state,
        "inet:geo-v4",
        v4(1, 1, 1, 1),
        v4(8, 8, 8, 8),
        PROTO_TCP,
        12345,
        443,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(res_empty.action, FilterAction::Discard);

    // Atomically load GeoIP v1 table via ArcSwap without recompiling filters.
    let snap_v1 = GeoIPTableSnapshot {
        generation: 1,
        country_v4: vec![
            GeoIPCountryEntrySnapshot { prefix: "1.1.1.0/24".into(), country: "US".into() },
            GeoIPCountryEntrySnapshot { prefix: "5.5.5.0/24".into(), country: "RU".into() },
            GeoIPCountryEntrySnapshot { prefix: "8.8.8.0/24".into(), country: "DE".into() },
        ],
        country_v6: vec![
            GeoIPCountryEntrySnapshot { prefix: "2001:db8::/32".into(), country: "JP".into() },
        ],
        asn_v4: vec![
            GeoIPASNEntrySnapshot { prefix: "1.1.1.0/24".into(), asn: 13335 },
            GeoIPASNEntrySnapshot { prefix: "8.8.8.0/24".into(), asn: 64500 },
        ],
        asn_v6: vec![
            GeoIPASNEntrySnapshot { prefix: "2001:db8::/32".into(), asn: 64501 },
            GeoIPASNEntrySnapshot { prefix: "2001:db8:bad::/48".into(), asn: 65500 },
        ],
    };
    geo_handle.swap(Arc::new(
        GeoTable::try_from_snapshot(&snap_v1).expect("valid v1 geoip snapshot"),
    ));

    let r_ru = evaluate_filter(
        &state,
        "inet:geo-v4",
        v4(5, 5, 5, 1),
        v4(1, 1, 1, 2),
        PROTO_TCP,
        12345,
        443,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(r_ru.action, FilterAction::Discard);

    let r_non_us = evaluate_filter(
        &state,
        "inet:geo-v4",
        v4(1, 1, 1, 1),
        v4(8, 8, 8, 8),
        PROTO_TCP,
        12345,
        443,
        0,
        TermMatchExtra::default(),
    );
    assert!(matches!(r_non_us.action, FilterAction::Reject(_)));

    let r_cf = evaluate_filter(
        &state,
        "inet:geo-v4",
        v4(1, 1, 1, 1),
        v4(1, 1, 1, 2),
        PROTO_TCP,
        12345,
        443,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(r_cf.action, FilterAction::Accept);

    let r_v6_ok = evaluate_filter(
        &state,
        "inet6:geo-v6",
        IpAddr::V6("2001:db8::1".parse().unwrap()),
        IpAddr::V6("2001:db8::2".parse().unwrap()),
        PROTO_TCP,
        12345,
        443,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(r_v6_ok.action, FilterAction::Accept);
    let r_v6_bad_asn = evaluate_filter(
        &state,
        "inet6:geo-v6",
        IpAddr::V6("2001:db8:bad::1".parse().unwrap()),
        IpAddr::V6("2001:db8::2".parse().unwrap()),
        PROTO_TCP,
        12345,
        443,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(r_v6_bad_asn.action, FilterAction::Discard);

    // Live atomic reload v2: reclassify 1.1.1.0/24 from US to RU -> same filter immediately Discards!
    let snap_v2 = GeoIPTableSnapshot {
        generation: 2,
        country_v4: vec![
            GeoIPCountryEntrySnapshot { prefix: "1.1.1.0/24".into(), country: "RU".into() },
        ],
        asn_v4: vec![
            GeoIPASNEntrySnapshot { prefix: "1.1.1.0/24".into(), asn: 13335 },
        ],
        ..Default::default()
    };
    geo_handle.swap(Arc::new(
        GeoTable::try_from_snapshot(&snap_v2).expect("valid v2 geoip snapshot"),
    ));
    let r_after_reload = evaluate_filter(
        &state,
        "inet:geo-v4",
        v4(1, 1, 1, 1),
        v4(1, 1, 1, 2),
        PROTO_TCP,
        12345,
        443,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(r_after_reload.action, FilterAction::Discard);
}

#[test]
fn filter_geoip_tss_enforces_geo_recheck_19584() {
    use crate::geoip::{GeoTable, GeoTableHandle};
    use crate::{GeoIPCountryEntrySnapshot, GeoIPTableSnapshot};

    let geo_handle = GeoTableHandle::new();
    let snap = GeoIPTableSnapshot {
        generation: 1,
        country_v4: vec![
            GeoIPCountryEntrySnapshot { prefix: "10.0.0.1/32".into(), country: "US".into() },
            GeoIPCountryEntrySnapshot { prefix: "10.0.0.2/32".into(), country: "RU".into() },
        ],
        ..Default::default()
    };
    geo_handle.swap(Arc::new(
        GeoTable::try_from_snapshot(&snap).expect("valid geoip snapshot"),
    ));

    // >48 terms triggers TSS compilation (#19585). Term 0 has an exact TSS
    // tuple (src /24 + proto tcp + dst port 443) PLUS a GeoIP constraint;
    // `term_has_extra_recheck` must clear `EXACT_KEY_BIT` so TSS never skips
    // `term_matches_family` for GeoIP terms.
    let mut terms = Vec::with_capacity(60);
    terms.push(FirewallTermSnapshot {
        name: "block-ru-443".into(),
        source_addresses: vec!["10.0.0.0/24".into()],
        protocols: vec!["tcp".into()],
        destination_ports: vec!["443".into()],
        source_countries: vec!["RU".into()],
        action: "discard".into(),
        ..Default::default()
    });
    for i in 1..55u8 {
        terms.push(FirewallTermSnapshot {
            name: format!("pad-{i}"),
            source_addresses: vec![format!("192.0.2.{i}/32")],
            protocols: vec!["tcp".into()],
            destination_ports: vec!["80".into()],
            action: "discard".into(),
            ..Default::default()
        });
    }
    terms.push(FirewallTermSnapshot {
        name: "allow-rest".into(),
        action: "accept".into(),
        ..Default::default()
    });

    let filters = vec![FirewallFilterSnapshot {
        name: "tss-geo".into(),
        family: "inet".into(),
        origin_family: String::new(),
        terms,
    }];
    let state = parse_filter_state_with_three_color_preserving_and_geo(
        &filters,
        &[],
        &[],
        &[],
        "",
        "",
        None,
        geo_handle,
    )
    .expect("compile TSS+GeoIP filter");
    assert!(
        state.filters["inet:tss-geo"].tss.is_some(),
        "filter with >48 terms must compile TSS"
    );

    let r_us = evaluate_filter(
        &state,
        "inet:tss-geo",
        v4(10, 0, 0, 1),
        v4(10, 0, 0, 99),
        PROTO_TCP,
        12345,
        443,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(r_us.action, FilterAction::Accept);

    let r_ru = evaluate_filter(
        &state,
        "inet:tss-geo",
        v4(10, 0, 0, 2),
        v4(10, 0, 0, 99),
        PROTO_TCP,
        12345,
        443,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(r_ru.action, FilterAction::Discard);
}
