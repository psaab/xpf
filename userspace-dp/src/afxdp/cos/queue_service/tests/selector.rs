//! queue_service selector tests: guarantee/surplus phase selection,
//! exact/non-exact RR cursors, priority + weighted sharing, promotion pairing.

use super::*;

#[test]
fn surplus_phase_selects_non_exact_queue_without_guarantee_tokens() {
    let mut root = test_cos_runtime_with_exact(false);
    root.tokens = 1500;
    root.queues[0].hot.last_refill_ns = 1;
    root.queues[0].hot.tokens = 0;
    root.queues[0].hot.items.push_back(test_cos_item(1500));
    root.queues[0].hot.queued_bytes = 1500;
    root.queues[0].hot.runnable = true;
    root.nonempty_queues = 1;
    root.runnable_queues = 1;

    assert!(select_cos_guarantee_batch(&mut root, 1).is_none());
    let batch = select_cos_surplus_batch(&mut root, 1);

    assert!(matches!(
        batch,
        Some(CoSBatch::Local {
            phase: CoSServicePhase::Surplus,
            ..
        })
    ));
}

#[test]
fn nonexact_guarantee_skips_residual_only_scheduler_map_queue() {
    let mut root = test_cos_runtime_with_queues(
        1_000_000,
        vec![CoSQueueConfig {
            queue_id: 0,
            forwarding_class: "best-effort".into(),
            priority: 5,
            transmit_rate_bytes: 1_000_000,
            guarantee_enabled: false,
            exact: false,
            surplus_sharing: false,
            equal_flow_enforcement: false,
            equal_flow_target_policy: EqualFlowTargetPolicy::Slowest,
            surplus_weight: 1,
            buffer_bytes: COS_MIN_BURST_BYTES,
            dscp_rewrite: None,
        codel_target_ns: 0,
        }],
    );
    root.tokens = 1500;
    root.queues[0].hot.tokens = 1500;
    root.queues[0].hot.items.push_back(test_cos_item(1500));
    root.queues[0].hot.queued_bytes = 1500;
    root.queues[0].hot.runnable = true;
    root.nonempty_queues = 1;
    root.runnable_queues = 1;

    assert!(
        select_nonexact_cos_guarantee_batch(&mut root, &[], 1).is_none(),
        "residual-only queue must not consume non-exact guarantee service"
    );
    assert!(matches!(
        select_cos_surplus_batch(&mut root, 1),
        Some(CoSBatch::Local {
            phase: CoSServicePhase::Surplus,
            ..
        })
    ));
}

// #hb166 T-6(b): the exact-demand mask that reserves best-effort surplus
// must count only exact guarantee queues that DEMAND their reservation
// (`cos_exact_queue_demands_reservation`: backlogged, own tokens cover the
// head; #18748 keeps a root-short queue), not merely non-empty ones. A
// v8-starved / token-parked exact class that ships zero bytes must release
// its reserved rate to best-effort.
//
// FAIL-ON-REVERT: restoring the `!cos_queue_is_empty` predicate re-includes
// the starved queue, flipping the `!mask.counts(1)` assertion.
#[test]
fn exact_demand_mask_excludes_starved_exact_queue() {
    let queue = |queue_id: u8, fc: &str| CoSQueueConfig {
        queue_id,
        forwarding_class: fc.into(),
        priority: 5,
        transmit_rate_bytes: 1_000_000_000,
        guarantee_enabled: true,
        exact: true,
        surplus_sharing: false,
        equal_flow_enforcement: false,
        equal_flow_target_policy: EqualFlowTargetPolicy::Slowest,
        surplus_weight: 1,
        buffer_bytes: COS_MIN_BURST_BYTES,
        dscp_rewrite: None,
        codel_target_ns: 0,
    };
    let mut root = test_cos_runtime_with_queues(
        25_000_000_000 / 8,
        vec![queue(0, "iperf-a"), queue(1, "iperf-b")],
    );
    root.tokens = 100_000;
    // Queue 0: demanding — runnable, own tokens cover the head, non-empty.
    root.queues[0].hot.runnable = true;
    root.queues[0].hot.tokens = 10_000;
    root.queues[0].hot.items.push_back(test_cos_item(1500));
    root.queues[0].hot.queued_bytes = 1500;
    // Queue 1: v8-starved — runnable + non-empty, but NO per-queue tokens,
    // so it cannot ship a byte this round.
    root.queues[1].hot.runnable = true;
    root.queues[1].hot.tokens = 0;
    root.queues[1].hot.items.push_back(test_cos_item(1500));
    root.queues[1].hot.queued_bytes = 1500;

    let mask = local_exact_demand_mask(&root);
    assert!(mask.counts(0), "a demanding exact queue counts as demand");
    assert!(
        !mask.counts(1),
        "a token-starved (ships-zero) exact queue must NOT reserve BE surplus",
    );
}

fn residual_and_exact_test_root(exact_surplus_sharing: bool) -> CoSInterfaceRuntime {
    let mut root = test_cos_runtime_with_queues(
        25_000_000_000 / 8,
        vec![
            CoSQueueConfig {
                queue_id: 0,
                forwarding_class: "best-effort".into(),
                priority: 5,
                transmit_rate_bytes: 25_000_000_000 / 8,
                guarantee_enabled: false,
                exact: false,
                surplus_sharing: false,
                equal_flow_enforcement: false,
                equal_flow_target_policy: EqualFlowTargetPolicy::Slowest,
                surplus_weight: 1,
                buffer_bytes: COS_MIN_BURST_BYTES,
                dscp_rewrite: None,
            codel_target_ns: 0,
            },
            CoSQueueConfig {
                queue_id: 10,
                forwarding_class: "iperf-24g".into(),
                priority: 5,
                transmit_rate_bytes: 24_000_000_000 / 8,
                guarantee_enabled: true,
                exact: true,
                surplus_sharing: exact_surplus_sharing,
                equal_flow_enforcement: false,
                equal_flow_target_policy: EqualFlowTargetPolicy::Slowest,
                surplus_weight: 16,
                buffer_bytes: COS_MIN_BURST_BYTES,
                dscp_rewrite: None,
            codel_target_ns: 0,
            },
        ],
    );
    root.tokens = 64 * 1024;
    for queue in &mut root.queues {
        queue.hot.runnable = true;
        queue.hot.items.push_back(test_cos_item(1500));
        queue.hot.queued_bytes = 1500;
    }
    root.queues[0].hot.tokens = 0;
    root.queues[1].hot.tokens = 0;
    root.nonempty_queues = 2;
    root.runnable_queues = 2;
    root
}

fn residual_and_exact_fast_interfaces(
    shared_exact_backlog: Option<Arc<SharedCoSExactBacklog>>,
) -> FastMap<i32, WorkerCoSInterfaceFastPath> {
    let mut fast_interfaces = test_cos_fast_interfaces(
        42,
        42,
        0,
        vec![
            (0, test_queue_fast_path(false, 0, None, None)),
            (10, test_queue_fast_path(false, 0, None, None)),
        ],
        None,
        None,
    );
    if let Some(shared_exact_backlog) = shared_exact_backlog {
        fast_interfaces
            .get_mut(&42)
            .expect("test fast path")
            .shared_exact_backlog = Some(shared_exact_backlog);
    }
    fast_interfaces
}

#[test]
fn build_nonexact_suppresses_residual_surplus_when_local_exact_backlogged() {
    let mut root = residual_and_exact_test_root(false);
    root.queues[1].config.transmit_rate_bytes = root.shaping_rate_bytes;
    root.queues[1].hot.tokens = 1500;
    let fast_interfaces = residual_and_exact_fast_interfaces(None);
    let fast_path = fast_interfaces.get(&42).expect("test fast path").clone();
    let mut binding = BindingWorker::new_for_cos_drain_test(0, 0, 42, root, fast_path);

    assert!(
        build_nonexact_cos_batch(&mut binding, 42, 1).is_none(),
        "best-effort residual surplus must not drain when exact demand consumes the root shape"
    );
}

#[test]
fn build_nonexact_keeps_nonexact_guarantee_when_exact_backlogged() {
    let mut root = residual_and_exact_test_root(false);
    root.queues[0].config.guarantee_enabled = true;
    root.queues[0].hot.tokens = 1500;
    root.queues[1].hot.tokens = 1500;
    let fast_interfaces = residual_and_exact_fast_interfaces(None);
    let fast_path = fast_interfaces.get(&42).expect("test fast path").clone();
    let mut binding = BindingWorker::new_for_cos_drain_test(0, 0, 42, root, fast_path);

    let batch = build_nonexact_cos_batch(&mut binding, 42, 1)
        .expect("non-exact explicit transmit-rate guarantee must still drain");
    assert!(matches!(
        batch,
        CoSBatch::Local {
            queue_idx: 0,
            phase: CoSServicePhase::Guarantee,
            ..
        }
    ));
}

#[test]
fn build_nonexact_allows_residual_surplus_when_local_exact_is_token_starved() {
    let root = residual_and_exact_test_root(false);
    let fast_interfaces = residual_and_exact_fast_interfaces(None);
    let fast_path = fast_interfaces.get(&42).expect("test fast path").clone();
    let mut binding = BindingWorker::new_for_cos_drain_test(0, 0, 42, root, fast_path);

    let batch = build_nonexact_cos_batch(&mut binding, 42, 1)
        .expect("token-starved exact queue must not idle root while residual work is runnable");
    assert!(matches!(
        batch,
        CoSBatch::Local {
            queue_idx: 0,
            phase: CoSServicePhase::Surplus,
            ..
        }
    ));
}

#[test]
fn build_nonexact_suppresses_residual_surplus_when_peer_exact_backlogged() {
    let mut root = residual_and_exact_test_root(false);
    root.queues[1].hot.items.clear();
    root.queues[1].hot.queued_bytes = 0;
    root.queues[1].hot.runnable = false;
    root.nonempty_queues = 1;
    root.runnable_queues = 1;

    let shared_exact_backlog = Arc::new(SharedCoSExactBacklog::new(1));
    shared_exact_backlog.publish(1, 1500);
    let fast_interfaces = residual_and_exact_fast_interfaces(Some(shared_exact_backlog));
    let fast_path = fast_interfaces.get(&42).expect("test fast path").clone();
    let mut binding = BindingWorker::new_for_cos_drain_test(0, 0, 42, root, fast_path);

    assert!(
        build_nonexact_cos_batch(&mut binding, 42, 1).is_none(),
        "best-effort residual surplus must not drain while a peer binding reports exact backlog"
    );
}

#[test]
fn build_nonexact_allows_residual_surplus_when_peer_exact_budget_refills() {
    let mut root = residual_and_exact_test_root(false);
    root.queues[1].hot.items.clear();
    root.queues[1].hot.queued_bytes = 0;
    root.queues[1].hot.runnable = false;
    root.nonempty_queues = 1;
    root.runnable_queues = 1;

    let shared_exact_backlog = Arc::new(SharedCoSExactBacklog::new(1));
    shared_exact_backlog.publish_demand(1, 1500, ExactDemandQueueMask::EMPTY.with_queue(1));
    let fast_interfaces = residual_and_exact_fast_interfaces(Some(shared_exact_backlog));
    let fast_path = fast_interfaces.get(&42).expect("test fast path").clone();
    let mut binding = BindingWorker::new_for_cos_drain_test(0, 0, 42, root, fast_path);

    assert!(
        build_nonexact_cos_batch(&mut binding, 42, 1).is_none(),
        "shared residual budget starts closed when peer exact demand appears"
    );
    let batch = build_nonexact_cos_batch(&mut binding, 42, 2_000_000)
        .expect("peer exact demand should allow only refilled residual surplus");
    assert!(matches!(
        batch,
        CoSBatch::Local {
            queue_idx: 0,
            phase: CoSServicePhase::Surplus,
            ..
        }
    ));
}

#[test]
fn build_nonexact_counts_shared_exact_queue_once_across_bindings() {
    let root = residual_and_exact_test_root(false);
    let shared_exact_backlog = Arc::new(SharedCoSExactBacklog::new(1));
    shared_exact_backlog.publish_demand(1, 1500, ExactDemandQueueMask::EMPTY.with_queue(1));
    let fast_interfaces = residual_and_exact_fast_interfaces(Some(shared_exact_backlog));
    let fast_path = fast_interfaces.get(&42).expect("test fast path").clone();
    let mut binding = BindingWorker::new_for_cos_drain_test(0, 0, 42, root, fast_path);

    assert!(
        build_nonexact_cos_batch(&mut binding, 42, 1).is_none(),
        "shared residual budget starts closed when aggregate exact demand appears"
    );
    let batch = build_nonexact_cos_batch(&mut binding, 42, 2_000_000)
        .expect("local and peer backlog on the same exact queue reserve that queue's rate once");
    assert!(matches!(
        batch,
        CoSBatch::Local {
            queue_idx: 0,
            phase: CoSServicePhase::Surplus,
            ..
        }
    ));
}

#[test]
fn build_nonexact_still_allows_exact_surplus_sharing_when_exact_backlogged() {
    let mut root = residual_and_exact_test_root(true);
    root.queues[1].config.transmit_rate_bytes = root.shaping_rate_bytes;
    root.queues[1].hot.tokens = 1500;
    let fast_interfaces = residual_and_exact_fast_interfaces(None);
    let fast_path = fast_interfaces.get(&42).expect("test fast path").clone();
    let mut binding = BindingWorker::new_for_cos_drain_test(0, 0, 42, root, fast_path);

    let batch = build_nonexact_cos_batch(&mut binding, 42, 1)
        .expect("surplus-sharing exact queue should remain surplus eligible");
    assert!(matches!(
        batch,
        CoSBatch::Local {
            queue_idx: 1,
            phase: CoSServicePhase::Surplus,
            ..
        }
    ));
}

#[test]
fn nonexact_guarantee_selects_explicit_transmit_rate_queue() {
    let mut root = test_cos_runtime_with_queues(
        1_000_000,
        vec![CoSQueueConfig {
            queue_id: 0,
            forwarding_class: "best-effort".into(),
            priority: 5,
            transmit_rate_bytes: 1_000_000,
            guarantee_enabled: true,
            exact: false,
            surplus_sharing: false,
            equal_flow_enforcement: false,
            equal_flow_target_policy: EqualFlowTargetPolicy::Slowest,
            surplus_weight: 1,
            buffer_bytes: COS_MIN_BURST_BYTES,
            dscp_rewrite: None,
        codel_target_ns: 0,
        }],
    );
    root.tokens = 1500;
    root.queues[0].hot.tokens = 1500;
    root.queues[0].hot.items.push_back(test_cos_item(1500));
    root.queues[0].hot.queued_bytes = 1500;
    root.queues[0].hot.runnable = true;
    root.nonempty_queues = 1;
    root.runnable_queues = 1;

    assert!(matches!(
        select_nonexact_cos_guarantee_batch(&mut root, &[], 1),
        Some(CoSBatch::Local {
            phase: CoSServicePhase::Guarantee,
            ..
        })
    ));
}

#[test]
fn fallback_root_shaped_default_queue_has_guarantee_service() {
    let mut root = test_cos_runtime_with_queues(
        1_000_000,
        vec![CoSQueueConfig {
            queue_id: 0,
            forwarding_class: "best-effort".into(),
            priority: 5,
            transmit_rate_bytes: 1_000_000,
            guarantee_enabled: true,
            exact: false,
            surplus_sharing: false,
            equal_flow_enforcement: false,
            equal_flow_target_policy: EqualFlowTargetPolicy::Slowest,
            surplus_weight: 1,
            buffer_bytes: COS_MIN_BURST_BYTES,
            dscp_rewrite: None,
        codel_target_ns: 0,
        }],
    );
    root.tokens = 1500;
    root.queues[0].hot.tokens = 1500;
    root.queues[0].hot.items.push_back(test_cos_item(1500));
    root.queues[0].hot.queued_bytes = 1500;
    root.queues[0].hot.runnable = true;
    root.nonempty_queues = 1;
    root.runnable_queues = 1;

    assert!(matches!(
        select_nonexact_cos_guarantee_batch(&mut root, &[], 1),
        Some(CoSBatch::Local {
            phase: CoSServicePhase::Guarantee,
            ..
        })
    ));
}

#[test]
fn surplus_phase_skips_exact_queue_without_guarantee_tokens() {
    let mut root = test_cos_runtime_with_exact(true);
    root.tokens = 1500;
    root.queues[0].hot.last_refill_ns = 1;
    root.queues[0].hot.tokens = 0;
    root.queues[0].hot.items.push_back(test_cos_item(1500));
    root.queues[0].hot.queued_bytes = 1500;
    root.queues[0].hot.runnable = true;
    root.nonempty_queues = 1;
    root.runnable_queues = 1;

    assert!(select_cos_guarantee_batch(&mut root, 1).is_none());
    assert!(select_cos_surplus_batch(&mut root, 1).is_none());
}

// #915: surplus_sharing=true on an exact queue with empty
// queue.hot.tokens — surplus selector picks it up because the
// `queue.config.exact && !surplus_sharing` skip evaluates to false.
#[test]
fn surplus_phase_includes_exact_with_surplus_sharing() {
    let mut root = test_cos_runtime_with_exact(true);
    root.queues[0].config.surplus_sharing = true;
    root.tokens = 1500;
    root.queues[0].hot.last_refill_ns = 1;
    root.queues[0].hot.tokens = 0;
    root.queues[0].hot.items.push_back(test_cos_item(1500));
    root.queues[0].hot.queued_bytes = 1500;
    root.queues[0].hot.runnable = true;
    root.nonempty_queues = 1;
    root.runnable_queues = 1;

    let batch = select_cos_surplus_batch(&mut root, 1);
    assert!(matches!(
        batch,
        Some(CoSBatch::Local {
            phase: CoSServicePhase::Surplus,
            ..
        })
    ));
}

// #915 §4.5 isolation test: an exact queue with surplus_sharing
// must NOT be parked when queue.hot.tokens runs out in the
// exact-guarantee selector. The drain_park_queue_tokens counter
// still increments (diagnostic parity), but `runnable` stays
// true and `parked` stays false so surplus phase can pick the
// queue up on the same drain pass. Failure here catches the
// Codex round-1 MAJOR 1 regression.
#[test]
fn exact_with_surplus_sharing_not_parked_on_queue_token_starvation() {
    let mut root = test_cos_runtime_with_exact(true);
    root.queues[0].config.surplus_sharing = true;
    root.tokens = 1_000_000; // root has plenty of tokens
    root.queues[0].hot.last_refill_ns = 1;
    root.queues[0].hot.tokens = 0; // queue bucket empty
    root.queues[0].hot.items.push_back(test_cos_item(1500));
    root.queues[0].hot.queued_bytes = 1500;
    root.queues[0].hot.runnable = true;
    root.queues[0].hot.parked = false;
    root.nonempty_queues = 1;
    root.runnable_queues = 1;

    let pre_park_count = root.queues[0]
        .telemetry
        .owner_profile
        .drain_park_queue_tokens
        .load(std::sync::atomic::Ordering::Relaxed);

    let selection = select_exact_cos_guarantee_queue_with_fast_path(&mut root, &[], 1);
    // Selector returns None because queue.hot.tokens<head_len AND
    // surplus_sharing skips parking.
    assert!(
        selection.is_none(),
        "exact-guarantee selector must not select a token-starved queue"
    );
    assert!(
        !root.queues[0].hot.parked,
        "surplus_sharing exact queue must NOT be parked"
    );
    assert!(
        root.queues[0].hot.runnable,
        "surplus_sharing exact queue must stay runnable"
    );
    let post_park_count = root.queues[0]
        .telemetry
        .owner_profile
        .drain_park_queue_tokens
        .load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(
        post_park_count,
        pre_park_count + 1,
        "drain_park_queue_tokens must still increment for diagnostic parity"
    );
}

// #915 Codex round-2 MINOR fix: the root-starvation branch in
// select_exact_cos_guarantee_queue_with_fast_path is also
// no-park'd for surplus_sharing exact queues (the §4.5 fix
// addressed only the queue-token branch in plan v3; round-1
// code review caught that the EARLIER root-token branch had
// the same problem). Pin that branch directly: when both
// root.tokens AND queue.hot.tokens are short, a surplus_sharing
// exact queue still must NOT be parked by the exact-guarantee
// selector. The drain_park_root_tokens diagnostic counter
// still increments. The same-pass surplus selector then
// handles the root-only park with require_queue_tokens=false.
#[test]
fn exact_with_surplus_sharing_not_parked_on_root_token_starvation() {
    let mut root = test_cos_runtime_with_exact(true);
    root.queues[0].config.surplus_sharing = true;
    root.tokens = 0; // root bucket empty (root-token starvation)
    root.queues[0].hot.last_refill_ns = 1;
    root.queues[0].hot.tokens = 0; // queue bucket also empty
    root.queues[0].hot.items.push_back(test_cos_item(1500));
    root.queues[0].hot.queued_bytes = 1500;
    root.queues[0].hot.runnable = true;
    root.queues[0].hot.parked = false;
    root.nonempty_queues = 1;
    root.runnable_queues = 1;

    let pre_root_park = root.queues[0]
        .telemetry
        .owner_profile
        .drain_park_root_tokens
        .load(std::sync::atomic::Ordering::Relaxed);
    let pre_queue_park = root.queues[0]
        .telemetry
        .owner_profile
        .drain_park_queue_tokens
        .load(std::sync::atomic::Ordering::Relaxed);

    let selection = select_exact_cos_guarantee_queue_with_fast_path(&mut root, &[], 1);
    // Selector returns None because root.tokens<head_len; the
    // root-starvation no-park branch fires first, so the queue
    // is not parked.
    assert!(
        selection.is_none(),
        "exact-guarantee selector must not select a root-starved queue"
    );
    assert!(
        !root.queues[0].hot.parked,
        "surplus_sharing exact queue must NOT be parked on root-token starvation"
    );
    assert!(
        root.queues[0].hot.runnable,
        "surplus_sharing exact queue must stay runnable"
    );
    let post_root_park = root.queues[0]
        .telemetry
        .owner_profile
        .drain_park_root_tokens
        .load(std::sync::atomic::Ordering::Relaxed);
    let post_queue_park = root.queues[0]
        .telemetry
        .owner_profile
        .drain_park_queue_tokens
        .load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(
        post_root_park,
        pre_root_park + 1,
        "drain_park_root_tokens must still increment for diagnostic parity"
    );
    assert_eq!(
        post_queue_park, pre_queue_park,
        "queue-token branch must NOT fire (we exited via root-token branch)"
    );

    // The same-pass surplus selector is the eventual park site
    // for root-token starvation: it uses require_queue_tokens=false
    // so the wake_tick is bound only by root refill. Verify it
    // parks the queue rather than leaving it spinning.
    let surplus = select_cos_surplus_batch(&mut root, 1);
    assert!(
        surplus.is_none(),
        "surplus selector returns None when root.tokens<head_len"
    );
    assert!(
        root.queues[0].hot.parked,
        "surplus selector must park the queue on root-token starvation"
    );
}

// #915 §4.5 contrast: a non-surplus-sharing exact queue still
// parks on queue-token starvation (preserves today's behavior).
#[test]
fn exact_without_surplus_sharing_parks_on_queue_token_starvation() {
    let mut root = test_cos_runtime_with_exact(true);
    // surplus_sharing left as false (default)
    root.tokens = 1_000_000;
    root.queues[0].hot.last_refill_ns = 1;
    root.queues[0].hot.tokens = 0;
    root.queues[0].hot.items.push_back(test_cos_item(1500));
    root.queues[0].hot.queued_bytes = 1500;
    root.queues[0].hot.runnable = true;
    root.nonempty_queues = 1;
    root.runnable_queues = 1;

    let _ = select_exact_cos_guarantee_queue_with_fast_path(&mut root, &[], 1);
    assert!(
        root.queues[0].hot.parked,
        "non-surplus-sharing exact queue must be parked on queue-token starvation"
    );
}

// #915 production-order end-to-end smoke (Codex round-2 MINOR 4).
// The cleanest in-process production-order check is to call the
// exact-guarantee selector first and then the surplus selector
// — exactly what `drain_shaped_tx → service_exact_guarantee_*
// → build_nonexact_cos_batch → select_cos_surplus_batch` does in
// the real path. A surplus-sharing exact queue with empty
// queue.hot.tokens must NOT be picked by the exact-guarantee
// selector AND MUST be picked by the surplus selector on the
// same drain attempt.
#[test]
fn surplus_sharing_exact_reaches_surplus_through_full_drain_pass() {
    let mut root = test_cos_runtime_with_exact(true);
    root.queues[0].config.surplus_sharing = true;
    root.tokens = 1500;
    root.queues[0].hot.last_refill_ns = 1;
    root.queues[0].hot.tokens = 0;
    root.queues[0].hot.items.push_back(test_cos_item(1500));
    root.queues[0].hot.queued_bytes = 1500;
    root.queues[0].hot.runnable = true;
    root.nonempty_queues = 1;
    root.runnable_queues = 1;

    // First: production-order exact-guarantee selector. Returns
    // None because queue.hot.tokens<head_len AND no parking (§4.5).
    let exact_pick = select_exact_cos_guarantee_queue_with_fast_path(&mut root, &[], 1);
    assert!(
        exact_pick.is_none(),
        "exact-guarantee selector must decline token-starved surplus_sharing queue"
    );

    // Then: surplus selector picks the queue up on the same pass.
    let surplus_pick = select_cos_surplus_batch(&mut root, 1);
    assert!(
        matches!(
            surplus_pick,
            Some(CoSBatch::Local {
                phase: CoSServicePhase::Surplus,
                ..
            })
        ),
        "surplus selector must pick up surplus_sharing exact queue \
         after exact-guarantee declines"
    );
}

#[test]
fn guarantee_phase_parks_non_exact_queue_on_root_only_wakeup() {
    let mut root = test_cos_runtime_with_exact(false);
    root.tokens = 0;
    root.queues[0].hot.last_refill_ns = 1;
    root.queues[0].hot.tokens = 0;
    root.queues[0].hot.items.push_back(test_cos_item(1500));
    root.queues[0].hot.queued_bytes = 1500;
    root.queues[0].hot.runnable = true;
    root.nonempty_queues = 1;
    root.runnable_queues = 1;

    assert!(select_cos_guarantee_batch(&mut root, 1).is_none());
    assert!(root.queues[0].hot.parked);
    assert_eq!(root.queues[0].hot.next_wakeup_tick, 30);
}

/// #1630 (P2): a low-rate queue with banked tokens drains its queued
/// frames whole in one visit, bounded by the per-visit FRAME-count cap
/// (`cos_guarantee_visit_cap_bytes` = TX_BATCH_SIZE × frame), NOT the
/// rate-scaled quantum. Before #1630 the 1 Mbps quantum (clamped to
/// 1500 B) limited the visit to a single frame and discarded the
/// sub-frame remainder, pinning the class near 60 % of its rate. Now
/// the rate is metered by `queue.hot.tokens` (refilled at the configured
/// rate) and the actual-byte debit, so a queue that has accumulated
/// tokens for several frames sends them in one pass.
#[test]
fn guarantee_phase_visit_cap_drains_banked_frames() {
    let mut root = test_cos_runtime_with_queues(
        100_000_000,
        vec![CoSQueueConfig {
            queue_id: 0,
            forwarding_class: "best-effort".into(),
            priority: 5,
            transmit_rate_bytes: 1_000_000,
            guarantee_enabled: true,
            exact: false,
            surplus_sharing: false,
            equal_flow_enforcement: false,
            equal_flow_target_policy: EqualFlowTargetPolicy::Slowest,
            surplus_weight: 1,
            buffer_bytes: COS_MIN_BURST_BYTES,
            dscp_rewrite: None,
        codel_target_ns: 0,
        }],
    );
    root.tokens = 64 * 1024;
    // Bank enough tokens for all four queued frames.
    root.queues[0].hot.tokens = 64 * 1024;
    root.queues[0].hot.runnable = true;
    for _ in 0..4 {
        root.queues[0].hot.items.push_back(test_cos_item(1500));
    }
    root.queues[0].hot.queued_bytes = 4 * 1500;
    root.nonempty_queues = 1;
    root.runnable_queues = 1;

    let batch = select_cos_guarantee_batch(&mut root, 1).expect("guarantee batch");
    match batch {
        CoSBatch::Local { items, .. } => assert_eq!(items.len(), 4),
        CoSBatch::Prepared { .. } => panic!("expected local batch"),
    }
    assert_eq!(root.queues[0].hot.items.len(), 0);
}

#[test]
fn guarantee_phase_allows_larger_high_rate_visit_quantum() {
    let mut root = test_cos_runtime_with_queues(
        10_000_000_000u64 / 8,
        vec![CoSQueueConfig {
            queue_id: 0,
            forwarding_class: "iperf-b".into(),
            priority: 5,
            transmit_rate_bytes: 10_000_000_000u64 / 8,
            guarantee_enabled: true,
            exact: true,
            surplus_sharing: false,
            equal_flow_enforcement: false,
            equal_flow_target_policy: EqualFlowTargetPolicy::Slowest,
            surplus_weight: 1,
            buffer_bytes: 256 * 1024,
            dscp_rewrite: None,
        codel_target_ns: 0,
        }],
    );
    root.tokens = 256 * 1024;
    root.queues[0].hot.tokens = 256 * 1024;
    root.queues[0].hot.runnable = true;
    for _ in 0..200 {
        root.queues[0].hot.items.push_back(test_cos_item(1500));
    }
    root.queues[0].hot.queued_bytes = 200 * 1500;
    root.nonempty_queues = 1;
    root.runnable_queues = 1;

    // #920: TX_BATCH_SIZE lowered 256 → 64 caps a single visit at
    // 64 items even when token budget would permit more (~166).
    // The remaining tokens stay with the queue for the next visit;
    // throughput is preserved across multiple shorter visits, with
    // the trade-off that mouse packets get an interleave point
    // every 64 packets instead of every 256.
    let batch = select_cos_guarantee_batch(&mut root, 1).expect("guarantee batch");
    match batch {
        CoSBatch::Local { items, .. } => assert_eq!(items.len(), TX_BATCH_SIZE),
        CoSBatch::Prepared { .. } => panic!("expected local batch"),
    }
    assert_eq!(root.queues[0].hot.items.len(), 200 - TX_BATCH_SIZE);
}

/// #920: separate from the batch-cap test above. Asserts the
/// rate-quantum invariant guarded by the original test name —
/// a 10 Gbps queue gets a strictly larger byte-budget visit
/// quantum than a 100 Mbps queue, regardless of TX_BATCH_SIZE.
/// Guards against silent regression if `cos_guarantee_quantum_bytes`
/// stops scaling with `transmit_rate_bytes`.
#[test]
fn guarantee_phase_quantum_scales_with_rate() {
    // cos_guarantee_quantum_bytes reached via super in cos/queue_service.
    let high_rate = test_cos_runtime_with_queues(
        10_000_000_000u64 / 8,
        vec![CoSQueueConfig {
            queue_id: 0,
            forwarding_class: "iperf-b".into(),
            priority: 5,
            transmit_rate_bytes: 10_000_000_000u64 / 8,
            guarantee_enabled: true,
            exact: true,
            surplus_sharing: false,
            equal_flow_enforcement: false,
            equal_flow_target_policy: EqualFlowTargetPolicy::Slowest,
            surplus_weight: 1,
            buffer_bytes: 256 * 1024,
            dscp_rewrite: None,
        codel_target_ns: 0,
        }],
    );
    let low_rate = test_cos_runtime_with_queues(
        100_000_000u64 / 8,
        vec![CoSQueueConfig {
            queue_id: 0,
            forwarding_class: "iperf-low".into(),
            priority: 5,
            transmit_rate_bytes: 100_000_000u64 / 8,
            guarantee_enabled: true,
            exact: true,
            surplus_sharing: false,
            equal_flow_enforcement: false,
            equal_flow_target_policy: EqualFlowTargetPolicy::Slowest,
            surplus_weight: 1,
            buffer_bytes: 256 * 1024,
            dscp_rewrite: None,
        codel_target_ns: 0,
        }],
    );
    let high_q = cos_guarantee_quantum_bytes(&high_rate.queues[0]);
    let low_q = cos_guarantee_quantum_bytes(&low_rate.queues[0]);
    assert!(
        high_q > low_q,
        "high-rate quantum ({high_q}) must exceed low-rate quantum ({low_q})"
    );
}

#[test]
fn guarantee_phase_rotates_between_backlogged_queues() {
    let mut root = test_cos_runtime_with_queues(
        100_000_000,
        vec![
            CoSQueueConfig {
                queue_id: 0,
                forwarding_class: "best-effort".into(),
                priority: 5,
                transmit_rate_bytes: 1_000_000,
                guarantee_enabled: true,
                exact: false,
                surplus_sharing: false,
                equal_flow_enforcement: false,
                equal_flow_target_policy: EqualFlowTargetPolicy::Slowest,
                surplus_weight: 1,
                buffer_bytes: COS_MIN_BURST_BYTES,
                dscp_rewrite: None,
            codel_target_ns: 0,
            },
            CoSQueueConfig {
                queue_id: 1,
                forwarding_class: "af11".into(),
                priority: 5,
                transmit_rate_bytes: 1_000_000,
                guarantee_enabled: true,
                exact: false,
                surplus_sharing: false,
                equal_flow_enforcement: false,
                equal_flow_target_policy: EqualFlowTargetPolicy::Slowest,
                surplus_weight: 1,
                buffer_bytes: COS_MIN_BURST_BYTES,
                dscp_rewrite: None,
            codel_target_ns: 0,
            },
        ],
    );
    root.tokens = 64 * 1024;
    for queue in &mut root.queues {
        queue.hot.tokens = 64 * 1024;
        queue.hot.runnable = true;
        queue.hot.items.push_back(test_cos_item(1500));
        queue.hot.items.push_back(test_cos_item(1500));
        queue.hot.queued_bytes = 2 * 1500;
    }
    root.nonempty_queues = 2;
    root.runnable_queues = 2;

    let first = select_cos_guarantee_batch(&mut root, 1).expect("first guarantee batch");
    let second = select_cos_guarantee_batch(&mut root, 1).expect("second guarantee batch");

    match first {
        CoSBatch::Local { queue_idx, .. } => assert_eq!(queue_idx, 0),
        CoSBatch::Prepared { .. } => panic!("expected local batch"),
    }
    match second {
        CoSBatch::Local { queue_idx, .. } => assert_eq!(queue_idx, 1),
        CoSBatch::Prepared { .. } => panic!("expected local batch"),
    }
}

#[test]
fn exact_and_nonexact_guarantee_rr_cursors_advance_independently() {
    // #689 regression. Prior to the cursor split, serving an exact
    // queue advanced the shared `guarantee_rr` and could cause the
    // non-exact pass to skip a waiting queue on its next run. Pin
    // that the exact pass does not touch `nonexact_guarantee_rr`
    // and vice versa.
    let mut root = test_mixed_class_root_with_primed_queues();
    assert_eq!(root.exact_guarantee_rr, 0);
    assert_eq!(root.nonexact_guarantee_rr, 0);

    // Serving an exact queue must not disturb the non-exact cursor.
    let selection = select_exact_cos_guarantee_queue_with_fast_path(&mut root, &[], 1)
        .expect("exact queue selection");
    assert_eq!(selection.queue_idx, 0);
    assert_eq!(
        root.exact_guarantee_rr, 1,
        "exact cursor must advance past the served queue"
    );
    assert_eq!(
        root.nonexact_guarantee_rr, 0,
        "serving an exact queue must not advance the non-exact cursor"
    );

    // Serving a non-exact queue must not disturb the exact cursor.
    let batch = select_nonexact_cos_guarantee_batch(&mut root, &[], 1).expect("nonexact queue batch");
    match batch {
        CoSBatch::Local { queue_idx, .. } => assert_eq!(queue_idx, 1),
        CoSBatch::Prepared { .. } => panic!("expected local batch"),
    }
    assert_eq!(
        root.exact_guarantee_rr, 1,
        "non-exact service must not advance the exact cursor"
    );
    assert_eq!(
        root.nonexact_guarantee_rr, 2,
        "non-exact cursor must advance past the served queue"
    );
}

#[test]
fn exact_guarantee_rr_walks_exact_queues_in_order_independent_of_nonexact() {
    // Exact queues must rotate exact-0 -> exact-2 -> exact-0 -> exact-2
    // regardless of non-exact activity between calls. #689 before-fix
    // behavior under the shared cursor was: exact-0 served (rr=1),
    // then a non-exact service would bump rr past exact-2's position,
    // so the next exact call would skip exact-2 and loop back to
    // exact-0. This test pins that the split cursor rotates exact
    // queues deterministically without regard for non-exact service.
    // Helper primes eight 1500-byte items and sets `queued_bytes`
    // to match; no additional priming needed here. Only bump
    // queue.hot.tokens on the exact queues to make sure they never hit
    // token-starvation during the four interleaved rounds below —
    // the exact selector does not refill exact-queue tokens itself
    // (that is done by the shared-lease path), so this test bypasses
    // that machinery by handing the queues a large local budget.
    let mut root = test_mixed_class_root_with_primed_queues();
    for queue in &mut root.queues {
        if queue.config.exact {
            queue.hot.tokens = 128 * 1024;
        }
    }

    let mut exact_order = Vec::new();
    for _ in 0..4 {
        // Interleave a non-exact service between exact calls; the exact
        // rotation must not notice.
        let selection = select_exact_cos_guarantee_queue_with_fast_path(&mut root, &[], 1)
            .expect("exact queue");
        exact_order.push(selection.queue_idx);
        // Service a non-exact queue to simulate concurrent class activity;
        // ignore the result.
        let _ = select_nonexact_cos_guarantee_batch(&mut root, &[], 1);
    }
    assert_eq!(exact_order, vec![0, 2, 0, 2]);
}

#[test]
fn nonexact_guarantee_rr_walks_nonexact_queues_in_order_independent_of_exact() {
    // Symmetric to the exact test: non-exact rotation is 1 -> 3 -> 1 -> 3
    // regardless of exact-queue activity between calls. Helper primes
    // eight 1500-byte items per queue with `queued_bytes` already
    // consistent; no additional priming needed.
    let mut root = test_mixed_class_root_with_primed_queues();

    let mut nonexact_order = Vec::new();
    for _ in 0..4 {
        let batch = select_nonexact_cos_guarantee_batch(&mut root, &[], 1).expect("nonexact batch");
        let queue_idx = match batch {
            CoSBatch::Local { queue_idx, .. } => queue_idx,
            CoSBatch::Prepared { queue_idx, .. } => queue_idx,
        };
        nonexact_order.push(queue_idx);
        // Interleave an exact service; must not disturb non-exact rotation.
        let _ = select_exact_cos_guarantee_queue_with_fast_path(&mut root, &[], 1);
    }
    assert_eq!(nonexact_order, vec![1, 3, 1, 3]);
}

#[test]
fn legacy_guarantee_rr_does_not_advance_class_cursors() {
    // The entire reason `legacy_guarantee_rr` exists as a third cursor
    // (instead of the legacy unified selector reusing one of the
    // production cursors) is to keep the legacy walk isolated from the
    // production exact/nonexact rotation state. Pin that contract:
    // a call through the legacy selector must advance only its own
    // cursor, never the two production cursors.
    let mut root = test_mixed_class_root_with_primed_queues();
    let batch = select_cos_guarantee_batch(&mut root, 1).expect("legacy guarantee batch");
    // Served something, so `legacy_guarantee_rr` advanced.
    match batch {
        CoSBatch::Local { queue_idx, .. } => {
            assert_eq!(queue_idx, 0, "legacy walk starts at index 0");
        }
        CoSBatch::Prepared { .. } => panic!("expected local batch"),
    }
    assert_eq!(root.legacy_guarantee_rr, 1);
    // Production cursors untouched — this is the isolation guarantee
    // that justifies the extra field over reusing either production
    // cursor for the legacy walk.
    assert_eq!(
        root.exact_guarantee_rr, 0,
        "legacy selector must not advance exact production cursor"
    );
    assert_eq!(
        root.nonexact_guarantee_rr, 0,
        "legacy selector must not advance nonexact production cursor"
    );
}

#[test]
fn guarantee_rr_cursors_start_at_zero_after_runtime_build() {
    // Pin the invariant that a fresh runtime starts with both cursors
    // at 0. `build_cos_interface_runtime` is the one production init
    // site; any refactor that accidentally leaves a cursor uninitialized
    // or drops one of the fields fails here.
    let root = test_cos_runtime_with_queues(
        10_000_000_000 / 8,
        vec![CoSQueueConfig {
            queue_id: 0,
            forwarding_class: "q0".into(),
            priority: 5,
            transmit_rate_bytes: 1_000_000_000 / 8,
            guarantee_enabled: true,
            exact: true,
            surplus_sharing: false,
            equal_flow_enforcement: false,
            equal_flow_target_policy: EqualFlowTargetPolicy::Slowest,
            surplus_weight: 1,
            buffer_bytes: COS_MIN_BURST_BYTES,
            dscp_rewrite: None,
        codel_target_ns: 0,
        }],
    );
    assert_eq!(root.exact_guarantee_rr, 0);
    assert_eq!(root.nonexact_guarantee_rr, 0);
    assert_eq!(root.legacy_guarantee_rr, 0);
}

#[test]
fn surplus_phase_prefers_higher_priority_queue() {
    let mut root = test_cos_runtime_with_queues(
        100_000_000,
        vec![
            CoSQueueConfig {
                queue_id: 0,
                forwarding_class: "bulk".into(),
                priority: 5,
                transmit_rate_bytes: 1_000_000,
                guarantee_enabled: true,
                exact: false,
                surplus_sharing: false,
                equal_flow_enforcement: false,
                equal_flow_target_policy: EqualFlowTargetPolicy::Slowest,
                surplus_weight: 1,
                buffer_bytes: COS_MIN_BURST_BYTES,
                dscp_rewrite: None,
            codel_target_ns: 0,
            },
            CoSQueueConfig {
                queue_id: 1,
                forwarding_class: "voice".into(),
                priority: 0,
                transmit_rate_bytes: 1_000_000,
                guarantee_enabled: true,
                exact: false,
                surplus_sharing: false,
                equal_flow_enforcement: false,
                equal_flow_target_policy: EqualFlowTargetPolicy::Slowest,
                surplus_weight: 1,
                buffer_bytes: COS_MIN_BURST_BYTES,
                dscp_rewrite: None,
            codel_target_ns: 0,
            },
        ],
    );
    root.tokens = 64 * 1024;
    for queue in &mut root.queues {
        queue.hot.last_refill_ns = 1;
        queue.hot.tokens = 0;
        queue.hot.runnable = true;
        queue.hot.items.push_back(test_cos_item(1500));
        queue.hot.queued_bytes = 1500;
    }
    root.nonempty_queues = 2;
    root.runnable_queues = 2;

    assert!(select_cos_guarantee_batch(&mut root, 1).is_none());
    let batch = select_cos_surplus_batch(&mut root, 1).expect("surplus batch");
    match batch {
        CoSBatch::Local { queue_idx, .. } => assert_eq!(queue_idx, 1),
        CoSBatch::Prepared { .. } => panic!("expected local batch"),
    }
}

#[test]
fn surplus_phase_applies_weighted_same_priority_sharing() {
    let mut root = test_cos_runtime_with_queues(
        100_000_000,
        vec![
            CoSQueueConfig {
                queue_id: 0,
                forwarding_class: "small".into(),
                priority: 5,
                transmit_rate_bytes: 1_000_000,
                guarantee_enabled: true,
                exact: false,
                surplus_sharing: false,
                equal_flow_enforcement: false,
                equal_flow_target_policy: EqualFlowTargetPolicy::Slowest,
                surplus_weight: 1,
                buffer_bytes: COS_MIN_BURST_BYTES,
                dscp_rewrite: None,
            codel_target_ns: 0,
            },
            CoSQueueConfig {
                queue_id: 1,
                forwarding_class: "large".into(),
                priority: 5,
                transmit_rate_bytes: 4_000_000,
                guarantee_enabled: true,
                exact: false,
                surplus_sharing: false,
                equal_flow_enforcement: false,
                equal_flow_target_policy: EqualFlowTargetPolicy::Slowest,
                surplus_weight: 4,
                buffer_bytes: COS_MIN_BURST_BYTES,
                dscp_rewrite: None,
            codel_target_ns: 0,
            },
        ],
    );
    root.tokens = 64 * 1024;
    for queue in &mut root.queues {
        queue.hot.last_refill_ns = 1;
        queue.hot.tokens = 0;
        queue.hot.runnable = true;
        for _ in 0..8 {
            queue.hot.items.push_back(test_cos_item(1500));
        }
        queue.hot.queued_bytes = 8 * 1500;
    }
    root.nonempty_queues = 2;
    root.runnable_queues = 2;

    let first = select_cos_surplus_batch(&mut root, 1).expect("first surplus batch");
    let second = select_cos_surplus_batch(&mut root, 1).expect("second surplus batch");

    match first {
        CoSBatch::Local {
            queue_idx, items, ..
        } => {
            assert_eq!(queue_idx, 0);
            assert_eq!(items.len(), 1);
        }
        CoSBatch::Prepared { .. } => panic!("expected local batch"),
    }
    match second {
        CoSBatch::Local {
            queue_idx, items, ..
        } => {
            assert_eq!(queue_idx, 1);
            assert_eq!(items.len(), 4);
        }
        CoSBatch::Prepared { .. } => panic!("expected local batch"),
    }
}

/// Pin that `apply_cos_queue_flow_fair_promotion` propagates the
/// per-queue `shared_exact` bits correctly when the interface
/// has a mix of shared_exact and owner-local-exact queues — the
/// common production shape (a low-rate iperf-a queue next to a
/// high-rate iperf-c queue on the same interface). Breaking the
/// zip alignment between `runtime.queues` and
/// `iface_fast.queue_fast_path` at the
/// `ensure_cos_interface_runtime` call site would swap the two
/// queues' `shared_exact` shadows and their `flow_fair` bits,
/// silently routing both to the wrong admission branch and
/// turning off SFQ on the iperf-a queue (re-breaking #784).
#[test]
fn apply_promotion_pairs_queues_with_their_fast_path_entries() {
    let mut runtime = test_cos_runtime_with_queues(
        100_000_000_000 / 8,
        vec![
            CoSQueueConfig {
                queue_id: 4,
                forwarding_class: "iperf-a".into(),
                priority: 5,
                transmit_rate_bytes: 1_000_000_000 / 8,
                guarantee_enabled: true,
                exact: true,
                surplus_sharing: false,
                equal_flow_enforcement: false,
                equal_flow_target_policy: EqualFlowTargetPolicy::Slowest,
                surplus_weight: 1,
                buffer_bytes: 128 * 1024,
                dscp_rewrite: None,
            codel_target_ns: 0,
            },
            CoSQueueConfig {
                queue_id: 5,
                forwarding_class: "iperf-c".into(),
                priority: 5,
                transmit_rate_bytes: 25_000_000_000 / 8,
                guarantee_enabled: true,
                exact: true,
                surplus_sharing: false,
                equal_flow_enforcement: false,
                equal_flow_target_policy: EqualFlowTargetPolicy::Slowest,
                surplus_weight: 1,
                buffer_bytes: 128 * 1024,
                dscp_rewrite: None,
            codel_target_ns: 0,
            },
        ],
    );

    // Position 0 -> owner-local-exact; position 1 -> shared_exact.
    let fast_path = vec![
        test_queue_fast_path_for_promotion(false),
        test_queue_fast_path_for_promotion(true),
    ];
    apply_cos_queue_flow_fair_promotion(&mut runtime, &fast_path, 0);

    assert!(
        runtime.queues[0].flow_fair(),
        "queue at position 0 (iperf-a, shared_exact=false) must \
         be on the flow-fair path — #784 fairness fix depends on it",
    );
    assert!(
        !runtime.queues[0].shared_exact(),
        "queue at position 0 must get position-0's shared_exact=false",
    );
    assert!(
        runtime.queues[1].flow_fair(),
        "#785 Phase 3: queue at position 1 (iperf-c, \
         shared_exact=true) must also be on the flow-fair path \
         so MQFQ VFT ordering enforces per-flow fairness. The \
         admission gates (cos_queue_flow_share_limit, \
         apply_cos_admission_ecn_policy) separately downgrade to \
         aggregate-only on shared_exact queues.",
    );
    assert!(
        runtime.queues[1].shared_exact(),
        "queue at position 1 must get position-1's shared_exact=true \
         — zip misalignment would silently mis-route admission policy",
    );
}


// #14637 drain cell: a backlogged residual-only synthetic BE (priority low)
// must not starve a rate-less strict-high EF queue. Both are residual-only
// (guarantee_enabled=false), so neither takes guarantee service; surplus
// strict-priority must serve EF (priority 0) before BE (priority 5).
// FAIL-ON-REVERT shape: if the synthetic BE were guarantee_enabled=true at
// the full root rate, select_nonexact_cos_guarantee_batch would serve it
// first (see the control assertion below).
#[test]
fn residual_synthetic_be_does_not_starve_rateless_strict_high_14637() {
    let be = CoSQueueConfig {
        queue_id: 2,
        forwarding_class: "best-effort".into(),
        priority: 5,
        transmit_rate_bytes: 10_000_000,
        guarantee_enabled: false,
        exact: false,
        surplus_sharing: false,
        equal_flow_enforcement: false,
        equal_flow_target_policy: EqualFlowTargetPolicy::Slowest,
        surplus_weight: 1,
        buffer_bytes: COS_MIN_BURST_BYTES,
        dscp_rewrite: None,
        codel_target_ns: 0,
    };
    let ef = CoSQueueConfig {
        queue_id: 5,
        forwarding_class: "voice".into(),
        priority: 0,
        transmit_rate_bytes: 10_000_000,
        guarantee_enabled: false,
        exact: false,
        surplus_sharing: false,
        equal_flow_enforcement: false,
        equal_flow_target_policy: EqualFlowTargetPolicy::Slowest,
        surplus_weight: 1,
        buffer_bytes: COS_MIN_BURST_BYTES,
        dscp_rewrite: None,
        codel_target_ns: 0,
    };
    let mut root = test_cos_runtime_with_queues(10_000_000, vec![be.clone(), ef]);
    root.tokens = 64 * 1024;
    for queue in &mut root.queues {
        queue.hot.last_refill_ns = 1;
        queue.hot.tokens = 1500;
        queue.hot.runnable = true;
        queue.hot.items.push_back(test_cos_item(1500));
        queue.hot.queued_bytes = 1500;
    }
    root.nonempty_queues = 2;
    root.runnable_queues = 2;
    // Neither residual queue may take guarantee service.
    assert!(
        select_nonexact_cos_guarantee_batch(&mut root, &[], 1).is_none(),
        "residual-only synthetic BE must not consume guarantee service"
    );
    // Surplus strict-priority serves EF first.
    let batch = select_cos_surplus_batch(&mut root, 1).expect("surplus must serve EF");
    match batch {
        CoSBatch::Local { queue_idx, .. } => {
            assert_eq!(
                queue_idx, 1,
                "strict-high EF (idx 1) must win surplus over BE"
            )
        }
        CoSBatch::Prepared { .. } => panic!("expected local batch"),
    }
    // Control: the same BE shape WITH guarantee_enabled=true (the pre-fix
    // synthetic shape) DOES take guarantee service — proving the drain cell
    // distinguishes the defect.
    let mut bad_be = be;
    bad_be.guarantee_enabled = true;
    let mut bad_root = test_cos_runtime_with_queues(
        10_000_000,
        vec![
            bad_be,
            CoSQueueConfig {
                queue_id: 5,
                forwarding_class: "voice".into(),
                priority: 0,
                transmit_rate_bytes: 10_000_000,
                guarantee_enabled: false,
                exact: false,
                surplus_sharing: false,
                equal_flow_enforcement: false,
                equal_flow_target_policy: EqualFlowTargetPolicy::Slowest,
                surplus_weight: 1,
                buffer_bytes: COS_MIN_BURST_BYTES,
                dscp_rewrite: None,
                codel_target_ns: 0,
            },
        ],
    );
    bad_root.tokens = 64 * 1024;
    for queue in &mut bad_root.queues {
        queue.hot.last_refill_ns = 1;
        queue.hot.tokens = 1500;
        queue.hot.runnable = true;
        queue.hot.items.push_back(test_cos_item(1500));
        queue.hot.queued_bytes = 1500;
    }
    bad_root.nonempty_queues = 2;
    bad_root.runnable_queues = 2;
    assert!(
        select_nonexact_cos_guarantee_batch(&mut bad_root, &[], 1).is_some(),
        "control: guarantee-enabled BE at full rate must take guarantee service"
    );
}

/// #19144: two overlapping bindings sharing one `SharedCoSExactBacklog` must
/// reserve from the residual pool BEFORE submit. When only one 1500B packet's
/// worth of residual tokens is available, binding 0's `build_nonexact_cos_batch`
/// takes it immediately so overlapping binding 1 cannot build a second batch
/// against the same tokens while binding 0 is still in flight.
#[test]
fn overlapping_bindings_reserve_shared_residual_before_submit_19144() {
    let make_nonexact_root = || {
        let mut root = residual_and_exact_test_root(false);
        // Only queue 0 (best-effort) is queued locally; peer slot 2 holds exact demand.
        root.queues[1].hot.items.clear();
        root.queues[1].hot.queued_bytes = 0;
        root.queues[1].hot.runnable = false;
        root.nonempty_queues = 1;
        root.runnable_queues = 1;
        root
    };
    let shared_exact_backlog = Arc::new(SharedCoSExactBacklog::new(2));
    shared_exact_backlog.publish_demand(2, 1500, ExactDemandQueueMask::EMPTY.with_queue(1));

    // residual_rate = 1 Gb/s = 125_000_000 B/s. Over 12_000 ns that accrues
    // exactly 1500 bytes (one packet).
    let start_ns = 1_000_000_000u64;
    let t_refill = start_ns + 12_000;
    let residual_rate = 125_000_000u64;
    let residual_burst = residual_rate / 100;
    assert_eq!(
        shared_exact_backlog.residual_surplus_budget(start_ns, residual_rate, residual_burst),
        0
    );
    assert_eq!(
        shared_exact_backlog.residual_surplus_budget(t_refill, residual_rate, residual_burst),
        1500,
        "premise: exactly one packet of residual credit accrued"
    );

    let fast0 = residual_and_exact_fast_interfaces(Some(shared_exact_backlog.clone()))
        .get(&42)
        .expect("fast0")
        .clone();
    let fast1 = residual_and_exact_fast_interfaces(Some(shared_exact_backlog.clone()))
        .get(&42)
        .expect("fast1")
        .clone();
    let mut binding0 = BindingWorker::new_for_cos_drain_test(0, 0, 42, make_nonexact_root(), fast0);
    let mut binding1 = BindingWorker::new_for_cos_drain_test(1, 1, 42, make_nonexact_root(), fast1);

    // Binding 0 builds its batch (reserving the 1500 bytes BEFORE transmit).
    let batch0 = build_nonexact_cos_batch(&mut binding0, 42, t_refill)
        .expect("binding 0 must claim the 1500-byte residual budget");
    match &batch0 {
        CoSBatch::Local {
            queue_idx,
            phase: CoSServicePhase::Surplus,
            batch_bytes,
            residual_reservation,
            ..
        } => {
            assert_eq!(*queue_idx, 0);
            assert_eq!(*batch_bytes, 1500);
            assert_eq!(residual_reservation.reserved_bytes, 1500);
        }
        _ => panic!("expected Local Surplus batch with 1500B reservation"),
    }
    assert_eq!(
        shared_exact_backlog.residual_tokens_for_test(),
        0,
        "residual pool must be debited immediately at batch build, before submit"
    );

    // While binding 0 is STILL in flight (unsubmitted), overlapping binding 1
    // tries to build at the same timestamp — must get None (zero overspend!).
    assert!(
        build_nonexact_cos_batch(&mut binding1, 42, t_refill).is_none(),
        "#19144: overlapping binding 1 must not overspend tokens already reserved by binding 0"
    );

    // Binding 0 commits its batch; tokens stay at 0 (no double-debit or spurious refund).
    let mut recycles = Vec::new();
    assert!(
        submit_cos_batch(&mut binding0, 42, batch0, t_refill, &mut recycles),
        "binding 0 batch must commit"
    );
    assert_eq!(shared_exact_backlog.residual_tokens_for_test(), 0);
}

/// #19144: zero-leak verification across EVERY non-sent / partial / abort exit:
/// (a) immediate post-build excess refund (`reserved - batch_bytes`),
/// (b) `per_batch` root-lease shortfall abort (RAII guard refund),
/// (c) `submit_local` `Err(TxError::Retry)` and `Err(TxError::Drop)`,
/// (d) `submit_local` partial commit (`reserved - sent_bytes` refunded),
/// (e) `submit_prepared` `Err(TxError::Drop)` and `Err(TxError::Retry)`,
/// (f) exact `surplus_sharing` selection leaves shared residual untouched.
#[test]
fn shared_residual_reservation_refunds_on_unused_retry_and_drop_19144() {
    let start_ns = 1_000_000_000u64;
    let residual_rate = 125_000_000u64;
    let residual_burst = residual_rate / 100; // 1_250_000 B

    let seed_pool = |tokens_wanted: u64| -> (Arc<SharedCoSExactBacklog>, u64) {
        let backlog = Arc::new(SharedCoSExactBacklog::new(2));
        backlog.publish_demand(2, 1500, ExactDemandQueueMask::EMPTY.with_queue(1));
        let _ = backlog.residual_surplus_budget(start_ns, residual_rate, residual_burst);
        // 125_000_000 B/s = 1 B per 8 ns.
        let now = start_ns + tokens_wanted * 8;
        let seeded = backlog.residual_surplus_budget(now, residual_rate, residual_burst);
        assert_eq!(seeded, tokens_wanted, "premise: exact seeded tokens");
        (backlog, now)
    };

    // (a) Immediate post-build refund of unused reservation (`surplus_weight = 4`
    //     -> quantum = 6000, queued_bytes = 3000 [1500B Local + 1500B Prepared]
    //     -> reserve takes 3000, builder stops at Prepared boundary after 1500B,
    //     commit_built immediately refunds 1500B AND clamps batch reservation
    //     to 1500B so full submit does NOT double-refund!).
    {
        let (backlog, now) = seed_pool(10_000);
        let mut root = residual_and_exact_test_root(false);
        root.queues[0].config.surplus_weight = 4;
        root.queues[0]
            .hot
            .items
            .push_back(CoSPendingTxItem::Prepared(PreparedTxRequest {
                offset: 0,
                len: 1500,
                recycle: PreparedTxRecycle::FreeTxFrame,
                expected_ports: None,
                expected_addr_family: libc::AF_INET as u8,
                expected_protocol: crate::afxdp::PROTO_TCP,
                flow_key: None,
                egress_ifindex: 42,
                cos_queue_id: Some(0),
                dscp_rewrite: None,
                mirror_clone: false,
                overlap_admissions: None,
                enqueue_ns: now,
            }));
        root.queues[0].hot.queued_bytes = 3000;
        root.queues[1].hot.items.clear();
        root.queues[1].hot.queued_bytes = 0;
        root.queues[1].hot.runnable = false;
        root.nonempty_queues = 1;
        root.runnable_queues = 1;
        let fast = residual_and_exact_fast_interfaces(Some(backlog.clone()))
            .get(&42)
            .expect("fast")
            .clone();
        let mut binding = BindingWorker::new_for_cos_drain_test(0, 0, 42, root, fast);
        let batch = build_nonexact_cos_batch(&mut binding, 42, now).expect("batch");
        assert_eq!(batch.batch_bytes(), 1500);
        match &batch {
            CoSBatch::Local {
                residual_reservation,
                ..
            } => {
                assert_eq!(
                    residual_reservation.reserved_bytes, 1500,
                    "commit_built must clamp batch residual_reservation down to built_bytes (1500)"
                );
            }
            _ => panic!("expected Local batch"),
        }
        assert_eq!(
            backlog.residual_tokens_for_test(),
            8_500,
            "unbuilt excess (3000 - 1500 = 1500) must be refunded immediately after build"
        );
        let mut recycles = Vec::new();
        assert!(
            submit_cos_batch(&mut binding, 42, batch, now, &mut recycles),
            "premise: full 1500B batch commits"
        );
        assert_eq!(
            backlog.residual_tokens_for_test(),
            8_500,
            "full commit after commit_built must not double-refund the already-refunded excess"
        );
    }

    // (b) `per_batch` root-lease shortfall: RAII guard refunds 100% of reservation.
    {
        let (backlog, now) = seed_pool(10_000);
        let root_lease = Arc::new(SharedCoSRootLease::new(25_000_000_000 / 8, 64 * 1024, 2));
        // Drain the entire root lease so acquire_root_for_batch grants 0.
        while {
            let g = root_lease.acquire(now, u64::MAX);
            root_lease.consume(g);
            g > 0
        } {}
        let mut root = residual_and_exact_test_root(false);
        root.tokens = 0;
        root.shared_root_lease = Some(root_lease.clone());
        root.queues[1].hot.items.clear();
        root.queues[1].hot.queued_bytes = 0;
        root.queues[1].hot.runnable = false;
        root.nonempty_queues = 1;
        root.runnable_queues = 1;
        let mut fast = residual_and_exact_fast_interfaces(Some(backlog.clone()))
            .get(&42)
            .expect("fast")
            .clone();
        fast.shared_root_lease = Some(root_lease);
        let mut binding = BindingWorker::new_for_cos_drain_test(0, 0, 42, root, fast);
        assert!(
            build_nonexact_cos_batch(&mut binding, 42, now).is_none(),
            "premise: root lease exhausted so batch cannot be built"
        );
        assert_eq!(
            backlog.residual_tokens_for_test(),
            10_000,
            "root-starvation abort in selector must refund 100% of reserved residual bytes"
        );
    }

    // (c) `submit_local` Err(TxError::Retry) (no free TX frames) & Err(TxError::Drop)
    //     (oversized Local payload) both refund 100%.
    {
        let (backlog, now) = seed_pool(10_000);
        let mut root = residual_and_exact_test_root(false);
        root.queues[1].hot.items.clear();
        root.queues[1].hot.queued_bytes = 0;
        root.queues[1].hot.runnable = false;
        root.nonempty_queues = 1;
        root.runnable_queues = 1;
        let fast = residual_and_exact_fast_interfaces(Some(backlog.clone()))
            .get(&42)
            .expect("fast")
            .clone();
        let mut binding = BindingWorker::new_for_cos_drain_test(0, 0, 42, root, fast);
        binding.tx_pipeline.free_tx_frames.clear();
        let batch = build_nonexact_cos_batch(&mut binding, 42, now).expect("retry batch");
        assert_eq!(backlog.residual_tokens_for_test(), 8_500);
        let mut recycles = Vec::new();
        assert!(
            !submit_cos_batch(&mut binding, 42, batch, now, &mut recycles),
            "premise: empty free_tx_frames forces Retry"
        );
        assert_eq!(
            backlog.residual_tokens_for_test(),
            10_000,
            "submit_local Retry must refund 100% of reserved residual bytes"
        );

        // Use a fresh BindingWorker WITH free TX frames so the oversized frame
        // actually reaches Err(TxError::Drop(LocalFrameExceedsCapacity)) rather
        // than short-circuiting on Retry(NoFreeTxFrame)!
        let mut drop_root = residual_and_exact_test_root(false);
        drop_root.queues[1].hot.items.clear();
        drop_root.queues[1].hot.queued_bytes = 0;
        drop_root.queues[1].hot.runnable = false;
        drop_root.nonempty_queues = 1;
        drop_root.runnable_queues = 1;
        let drop_fast = residual_and_exact_fast_interfaces(Some(backlog.clone()))
            .get(&42)
            .expect("drop_fast")
            .clone();
        let mut drop_binding =
            BindingWorker::new_for_cos_drain_test(0, 0, 42, drop_root, drop_fast);
        let oversized = tx_frame_capacity() + 64;
        let res = backlog.reserve_residual_surplus_budget(
            now,
            residual_rate,
            residual_burst,
            oversized as u64,
            oversized as u64,
        );
        assert_eq!(res.reserved_bytes, oversized as u32);
        assert_eq!(backlog.residual_tokens_for_test(), 10_000 - oversized as u64);
        let mut drop_items = VecDeque::new();
        drop_items.push_back(TxRequest {
            bytes: vec![0u8; oversized].into(),
            expected_ports: None,
            expected_addr_family: libc::AF_INET as u8,
            expected_protocol: crate::afxdp::PROTO_TCP,
            flow_key: None,
            egress_ifindex: 42,
            cos_queue_id: Some(0),
            dscp_rewrite: None,
            mirror_clone: false,
            overlap_admissions: None,
            enqueue_ns: now,
        });
        assert!(
            !submit_local(
                &mut drop_binding,
                42,
                0,
                CoSServicePhase::Surplus,
                oversized as u64,
                res,
                drop_items,
                now,
                &mut recycles,
            ),
            "premise: oversized frame triggers Drop"
        );
        assert_eq!(
            drop_binding
                .live
                .tx_submit_error_drops
                .load(std::sync::atomic::Ordering::Relaxed),
            1,
            "premise: oversized Local submit must take the Err(TxError::Drop) arm, not Retry"
        );
        assert_eq!(
            backlog.residual_tokens_for_test(),
            10_000,
            "submit_local Drop must refund 100% of reserved residual bytes"
        );
    }

    // (d) `submit_local` partial commit (2x 1500B batch, only 1 free TX frame ->
    //     1500B sent, 1500B retried) refunds exactly 1500B.
    {
        let (backlog, now) = seed_pool(10_000);
        let mut root = residual_and_exact_test_root(false);
        root.queues[0].config.surplus_weight = 2; // quantum = 3000 -> fits 2x 1500B
        root.queues[0].hot.items.push_back(test_cos_item(1500));
        root.queues[0].hot.queued_bytes = 3000;
        root.queues[1].hot.items.clear();
        root.queues[1].hot.queued_bytes = 0;
        root.queues[1].hot.runnable = false;
        root.nonempty_queues = 1;
        root.runnable_queues = 1;
        let fast = residual_and_exact_fast_interfaces(Some(backlog.clone()))
            .get(&42)
            .expect("fast")
            .clone();
        let mut binding = BindingWorker::new_for_cos_drain_test(0, 0, 42, root, fast);
        binding.tx_pipeline.free_tx_frames.truncate(1);
        let batch = build_nonexact_cos_batch(&mut binding, 42, now).expect("partial batch");
        assert_eq!(batch.batch_bytes(), 3000);
        assert_eq!(backlog.residual_tokens_for_test(), 7_000);
        let mut recycles = Vec::new();
        assert!(
            submit_cos_batch(&mut binding, 42, batch, now, &mut recycles),
            "premise: 1 of 2 packets commits"
        );
        assert_eq!(
            backlog.residual_tokens_for_test(),
            8_500,
            "partial submit_local commit (1500/3000) must refund exactly 1500 unused bytes"
        );
    }

    // (e) `submit_prepared` Err(TxError::Drop) (invalid prepared len) and
    //     Err(TxError::Retry) (full TX ring) both refund 100%.
    {
        let (backlog, now) = seed_pool(10_000);
        let mut root = residual_and_exact_test_root(false);
        root.queues[1].hot.items.clear();
        root.queues[1].hot.queued_bytes = 0;
        root.queues[1].hot.runnable = false;
        root.nonempty_queues = 1;
        root.runnable_queues = 1;
        let fast = residual_and_exact_fast_interfaces(Some(backlog.clone()))
            .get(&42)
            .expect("fast")
            .clone();
        let mut binding = BindingWorker::new_for_cos_drain_test(0, 0, 42, root, fast);
        let mut recycles = Vec::new();

        // Prepared Drop: len > tx_frame_capacity().
        let drop_res = backlog.reserve_residual_surplus_budget(
            now,
            residual_rate,
            residual_burst,
            1500,
            1500,
        );
        assert_eq!(backlog.residual_tokens_for_test(), 8_500);
        let bad_prepared = VecDeque::from([PreparedTxRequest {
            offset: 0,
            len: (tx_frame_capacity() + 64) as u32,
            recycle: PreparedTxRecycle::FreeTxFrame,
            expected_ports: None,
            expected_addr_family: libc::AF_INET as u8,
            expected_protocol: crate::afxdp::PROTO_TCP,
            flow_key: None,
            egress_ifindex: 42,
            cos_queue_id: Some(0),
            dscp_rewrite: None,
            mirror_clone: false,
            overlap_admissions: None,
            enqueue_ns: now,
        }]);
        assert!(
            !submit_prepared(
                &mut binding,
                42,
                0,
                CoSServicePhase::Surplus,
                1500,
                drop_res,
                bad_prepared,
                now,
                &mut recycles,
            ),
            "premise: invalid prepared length triggers Drop"
        );
        assert_eq!(
            binding
                .live
                .tx_submit_error_drops
                .load(std::sync::atomic::Ordering::Relaxed),
            1,
            "premise: invalid Prepared submit must take the Err(TxError::Drop) arm"
        );
        assert_eq!(
            backlog.residual_tokens_for_test(),
            10_000,
            "submit_prepared Drop must refund 100% of reserved residual bytes"
        );

        // Prepared Retry: fill the 64-slot test TX ring first, then submit a
        // valid prepared item with a 1500B reservation.
        let fill: VecDeque<PreparedTxRequest> = (0..64u64)
            .map(|i| PreparedTxRequest {
                offset: i << crate::afxdp::UMEM_FRAME_SHIFT,
                len: 100,
                recycle: PreparedTxRecycle::FreeTxFrame,
                expected_ports: None,
                expected_addr_family: libc::AF_INET as u8,
                expected_protocol: crate::afxdp::PROTO_TCP,
                flow_key: None,
                egress_ifindex: 42,
                cos_queue_id: Some(0),
                dscp_rewrite: None,
                mirror_clone: false,
                overlap_admissions: None,
                enqueue_ns: now,
            })
            .collect();
        assert!(
            submit_prepared(
                &mut binding,
                42,
                0,
                CoSServicePhase::Surplus,
                6400,
                ResidualSurplusReservation::default(),
                fill,
                now,
                &mut recycles,
            ),
            "premise: fill test TX ring"
        );
        let retry_res = backlog.reserve_residual_surplus_budget(
            now,
            residual_rate,
            residual_burst,
            1500,
            1500,
        );
        assert_eq!(backlog.residual_tokens_for_test(), 8_500);
        let stalled = VecDeque::from([PreparedTxRequest {
            offset: 0,
            len: 1500,
            recycle: PreparedTxRecycle::FreeTxFrame,
            expected_ports: None,
            expected_addr_family: libc::AF_INET as u8,
            expected_protocol: crate::afxdp::PROTO_TCP,
            flow_key: None,
            egress_ifindex: 42,
            cos_queue_id: Some(0),
            dscp_rewrite: None,
            mirror_clone: false,
            overlap_admissions: None,
            enqueue_ns: now,
        }]);
        assert!(
            !submit_prepared(
                &mut binding,
                42,
                0,
                CoSServicePhase::Surplus,
                1500,
                retry_res,
                stalled,
                now,
                &mut recycles,
            ),
            "premise: full TX ring forces Prepared Retry"
        );
        assert_eq!(
            backlog.residual_tokens_for_test(),
            10_000,
            "submit_prepared Retry must refund 100% of reserved residual bytes"
        );
    }

    // (f) Exact `surplus_sharing` selection must leave shared residual untouched.
    {
        let (backlog, now) = seed_pool(10_000);
        let mut root = residual_and_exact_test_root(true);
        // Only the exact surplus-sharing queue (idx 1) is queued.
        root.queues[0].hot.items.clear();
        root.queues[0].hot.queued_bytes = 0;
        root.queues[0].hot.runnable = false;
        root.nonempty_queues = 1;
        root.runnable_queues = 1;
        let fast = residual_and_exact_fast_interfaces(Some(backlog.clone()))
            .get(&42)
            .expect("fast")
            .clone();
        let mut binding = BindingWorker::new_for_cos_drain_test(0, 0, 42, root, fast);
        let batch = build_nonexact_cos_batch(&mut binding, 42, now)
            .expect("exact surplus-sharing queue must still be selected");
        match &batch {
            CoSBatch::Local {
                queue_idx,
                residual_reservation,
                ..
            } => {
                assert_eq!(*queue_idx, 1);
                assert_eq!(residual_reservation.reserved_bytes, 0);
            }
            _ => panic!("expected Local exact surplus-sharing batch"),
        }
        assert_eq!(
            backlog.residual_tokens_for_test(),
            10_000,
            "exact surplus-sharing batch must not reserve from the shared residual pool"
        );
    }
}
