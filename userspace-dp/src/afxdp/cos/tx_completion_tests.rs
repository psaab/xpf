// Tests for afxdp/cos/tx_completion.rs — relocated from inline
// `#[cfg(test)] mod tests` to keep tx_completion.rs under the modularity-discipline
// LOC threshold. Loaded as a sibling submodule via
// `#[path = "tx_completion_tests.rs"]` from tx_completion.rs.

use super::*;
use crate::afxdp::PROTO_TCP;
use crate::afxdp::cos::queue_service::{
    select_cos_guarantee_batch, select_exact_cos_guarantee_queue_with_fast_path,
};
use crate::afxdp::cos::token_bucket::COS_MIN_BURST_BYTES;
use crate::afxdp::tx::test_support::*;
use crate::afxdp::types::{
    CoSQueueDropCounters, CoSQueueOwnerProfile, CoSQueueWaterfillCounters, PreparedTxRecycle, SharedCoSExactBacklog, SharedCoSQueueLease,
};
use std::sync::Arc;
use std::sync::atomic::Ordering;

// #915 Codex code-review MEDIUM: direct unit tests for the
// phase-gated `shared_queue_lease` consumption helper. Both
// `apply_cos_send_result` and `apply_cos_prepared_result` route
// through `maybe_consume_exact_queue_lease` (extracted helper),
// so testing the helper covers both production paths without a
// full BindingWorker fixture.
//
// The lease's `outstanding_leased_tokens` field tracks how many
// bytes have been ACQUIRED but not yet CONSUMED. After a full
// acquire that maxes out `max_total_leased`, no further acquire
// can grant bytes (returns 0). Calling `consume` decrements
// `outstanding_leased_tokens`, freeing headroom for a subsequent
// acquire to succeed. This indirect observation lets us prove
// whether the helper called `lease.consume()` without exposing
// internal counters.

#[test]
fn maybe_consume_exact_queue_lease_skips_on_surplus_phase() {
    let lease = Arc::new(SharedCoSQueueLease::new(
        10_000_000, // 10 Mb/s lease rate (irrelevant; we mostly care about max_total)
        128 * 1024, // burst
        2,          // num workers
    ));
    // Acquire enough to fill outstanding to max_total_leased so no
    // further acquire can succeed without consume freeing headroom.
    let acquired = lease.acquire(0, 8 * 1024 * 1024);
    assert!(acquired > 0, "initial acquire must grant some bytes");
    // Drain remaining headroom — repeated acquires until 0 granted.
    loop {
        if lease.acquire(0, 8 * 1024 * 1024) == 0 {
            break;
        }
    }
    // Sanity: at saturation, another acquire grants 0.
    assert_eq!(
        lease.acquire(0, 1500),
        0,
        "saturated lease must grant 0 bytes"
    );

    // Surplus phase: helper must NOT consume, so headroom stays at 0.
    maybe_consume_exact_queue_lease(Some(&lease), CoSServicePhase::Surplus, 1500);
    assert_eq!(
        lease.acquire(0, 1500),
        0,
        "Surplus phase must not free queue-lease headroom"
    );
}

#[test]
fn maybe_consume_exact_queue_lease_debits_on_guarantee_phase() {
    let lease = Arc::new(SharedCoSQueueLease::new(10_000_000, 128 * 1024, 2));
    let _ = lease.acquire(0, 8 * 1024 * 1024);
    loop {
        if lease.acquire(0, 8 * 1024 * 1024) == 0 {
            break;
        }
    }
    assert_eq!(lease.acquire(0, 1500), 0);

    // Guarantee phase: helper consumes; headroom is freed.
    maybe_consume_exact_queue_lease(Some(&lease), CoSServicePhase::Guarantee, 1500);
    assert_eq!(
        lease.acquire(0, 1500),
        1500,
        "Guarantee phase must free 1500 bytes of queue-lease headroom"
    );
}

#[test]
fn maybe_consume_exact_queue_lease_no_lease_no_op() {
    // When the queue has no shared lease (None), both phases must
    // be no-ops. Defensive — covers the `if let Some` arm.
    maybe_consume_exact_queue_lease(None, CoSServicePhase::Surplus, 1500);
    maybe_consume_exact_queue_lease(None, CoSServicePhase::Guarantee, 1500);
    // No assertion needed — the function must not panic on None.
}

#[test]
fn account_queue_drain_sent_bytes_splits_phase_and_exact_backlog_steal() {
    let mut root = test_mixed_class_root_with_primed_queues();
    assert!(
        root_has_backlogged_exact_queue(&root),
        "mixed fixture must start with backlogged exact queues"
    );

    let nonexact = &mut root.queues[1];
    assert!(!nonexact.config.exact);
    account_queue_drain_sent_bytes(nonexact, CoSServicePhase::Surplus, 2048, true);
    assert_eq!(
        nonexact
            .telemetry
            .owner_profile
            .drain_sent_bytes
            .load(Ordering::Relaxed),
        2048
    );
    assert_eq!(
        nonexact
            .telemetry
            .owner_profile
            .drain_surplus_sent_bytes
            .load(Ordering::Relaxed),
        2048
    );
    assert_eq!(
        nonexact
            .telemetry
            .owner_profile
            .drain_nonexact_sent_bytes_while_exact_backlogged
            .load(Ordering::Relaxed),
        2048
    );

    let exact = &mut root.queues[0];
    assert!(exact.config.exact);
    account_queue_drain_sent_bytes(exact, CoSServicePhase::Guarantee, 1024, true);
    assert_eq!(
        exact
            .telemetry
            .owner_profile
            .drain_guarantee_sent_bytes
            .load(Ordering::Relaxed),
        1024
    );
    assert_eq!(
        exact
            .telemetry
            .owner_profile
            .drain_nonexact_sent_bytes_while_exact_backlogged
            .load(Ordering::Relaxed),
        0,
        "exact queue service must not be counted as non-exact steal"
    );
}

#[test]
fn apply_cos_send_result_counts_nonexact_bytes_when_exact_queue_backlogged() {
    let root = test_mixed_class_root_with_primed_queues();
    let fast_interfaces = test_cos_fast_interfaces(
        42,
        42,
        0,
        vec![
            (0, test_queue_fast_path(false, 0, None, None)),
            (1, test_queue_fast_path(false, 0, None, None)),
            (2, test_queue_fast_path(false, 0, None, None)),
            (3, test_queue_fast_path(false, 0, None, None)),
        ],
        None,
        None,
    );
    let fast_path = fast_interfaces.get(&42).expect("test fast path").clone();
    let mut binding = BindingWorker::new_for_cos_drain_test(0, 0, 42, root, fast_path);

    apply_cos_send_result(
        &mut binding,
        42,
        1,
        CoSServicePhase::Surplus,
        1500,
        ResidualSurplusReservation::default(),
        1500,
        1,
        0,
        std::collections::VecDeque::new(),
    );

    let root = binding.cos.cos_interfaces.get(&42).expect("cos root");
    let nonexact = &root.queues[1];
    assert!(!nonexact.config.exact);
    assert_eq!(
        nonexact
            .telemetry
            .owner_profile
            .drain_surplus_sent_bytes
            .load(Ordering::Relaxed),
        1500
    );
    assert_eq!(
        nonexact
            .telemetry
            .owner_profile
            .drain_nonexact_sent_bytes_while_exact_backlogged
            .load(Ordering::Relaxed),
        1500,
        "apply_cos_send_result must derive exact_backlogged from the root, not from caller input"
    );
}

#[test]
fn apply_cos_send_result_counts_nonexact_bytes_when_peer_exact_queue_backlogged() {
    let mut root = test_mixed_class_root_with_primed_queues();
    for queue in &mut root.queues {
        if queue.config.exact {
            queue.hot.items.clear();
            queue.hot.queued_bytes = 0;
            queue.hot.runnable = false;
        }
    }
    let mut fast_interfaces = test_cos_fast_interfaces(
        42,
        42,
        0,
        vec![
            (0, test_queue_fast_path(false, 0, None, None)),
            (1, test_queue_fast_path(false, 0, None, None)),
            (2, test_queue_fast_path(false, 0, None, None)),
            (3, test_queue_fast_path(false, 0, None, None)),
        ],
        None,
        None,
    );
    let shared_exact_backlog = Arc::new(SharedCoSExactBacklog::new(1));
    shared_exact_backlog.publish(1, 12_000);
    fast_interfaces
        .get_mut(&42)
        .expect("test fast path")
        .shared_exact_backlog = Some(shared_exact_backlog);
    let fast_path = fast_interfaces.get(&42).expect("test fast path").clone();
    let mut binding = BindingWorker::new_for_cos_drain_test(0, 0, 42, root, fast_path);

    apply_cos_send_result(
        &mut binding,
        42,
        1,
        CoSServicePhase::Surplus,
        1500,
        ResidualSurplusReservation::default(),
        1500,
        1,
        0,
        std::collections::VecDeque::new(),
    );

    let root = binding.cos.cos_interfaces.get(&42).expect("cos root");
    assert!(
        !root_has_backlogged_exact_queue(root),
        "fixture must prove the local-root-only predicate would miss this case"
    );
    assert_eq!(
        root.queues[1]
            .telemetry
            .owner_profile
            .drain_nonexact_sent_bytes_while_exact_backlogged
            .load(Ordering::Relaxed),
        1500,
        "non-exact drain must consult interface-global peer exact backlog"
    );
}

#[test]
fn same_worker_second_binding_publish_does_not_erase_first_binding_backlog() {
    let mut exact_root = test_mixed_class_root_with_primed_queues();
    for queue in &mut exact_root.queues {
        if queue.config.exact {
            queue.hot.queued_bytes = 12_000;
        } else {
            queue.hot.items.clear();
            queue.hot.queued_bytes = 0;
            queue.hot.runnable = false;
        }
    }
    let mut idle_root = test_mixed_class_root_with_primed_queues();
    for queue in &mut idle_root.queues {
        queue.hot.items.clear();
        queue.hot.queued_bytes = 0;
        queue.hot.runnable = false;
    }
    let shared_exact_backlog = Arc::new(SharedCoSExactBacklog::new(1));
    let mut fast_interfaces = test_cos_fast_interfaces(
        42,
        42,
        0,
        vec![
            (0, test_queue_fast_path(false, 0, None, None)),
            (1, test_queue_fast_path(false, 0, None, None)),
            (2, test_queue_fast_path(false, 0, None, None)),
            (3, test_queue_fast_path(false, 0, None, None)),
        ],
        None,
        None,
    );
    fast_interfaces
        .get_mut(&42)
        .expect("test fast path")
        .shared_exact_backlog = Some(shared_exact_backlog.clone());
    let fast_path = fast_interfaces.get(&42).expect("test fast path").clone();
    let binding_a = BindingWorker::new_for_cos_drain_test(0, 0, 42, exact_root, fast_path.clone());
    let binding_b = BindingWorker::new_for_cos_drain_test(1, 0, 42, idle_root, fast_path);

    publish_cos_exact_backlog(&binding_a, 42);
    publish_cos_exact_backlog(&binding_b, 42);

    assert!(
        shared_exact_backlog.has_peer_backlog(1),
        "same-worker idle binding must not overwrite a sibling binding's nonzero exact backlog",
    );
}

#[test]
fn apply_cos_send_result_counts_same_worker_sibling_exact_backlog() {
    let mut exact_root = test_mixed_class_root_with_primed_queues();
    for queue in &mut exact_root.queues {
        if queue.config.exact {
            queue.hot.queued_bytes = 12_000;
        } else {
            queue.hot.items.clear();
            queue.hot.queued_bytes = 0;
            queue.hot.runnable = false;
        }
    }
    let mut nonexact_root = test_mixed_class_root_with_primed_queues();
    for queue in &mut nonexact_root.queues {
        if queue.config.exact {
            queue.hot.items.clear();
            queue.hot.queued_bytes = 0;
            queue.hot.runnable = false;
        }
    }
    let shared_exact_backlog = Arc::new(SharedCoSExactBacklog::new(1));
    let mut fast_interfaces = test_cos_fast_interfaces(
        42,
        42,
        0,
        vec![
            (0, test_queue_fast_path(false, 0, None, None)),
            (1, test_queue_fast_path(false, 0, None, None)),
            (2, test_queue_fast_path(false, 0, None, None)),
            (3, test_queue_fast_path(false, 0, None, None)),
        ],
        None,
        None,
    );
    fast_interfaces
        .get_mut(&42)
        .expect("test fast path")
        .shared_exact_backlog = Some(shared_exact_backlog);
    let fast_path = fast_interfaces.get(&42).expect("test fast path").clone();
    let binding_a = BindingWorker::new_for_cos_drain_test(0, 0, 42, exact_root, fast_path.clone());
    let mut binding_b = BindingWorker::new_for_cos_drain_test(1, 0, 42, nonexact_root, fast_path);

    publish_cos_exact_backlog(&binding_a, 42);
    publish_cos_exact_backlog(&binding_b, 42);

    {
        let root_b = binding_b.cos.cos_interfaces.get(&42).expect("cos root");
        assert!(
            !root_has_backlogged_exact_queue(root_b),
            "same-worker non-exact binding must prove a local-only scan would miss the sibling backlog"
        );
    }

    apply_cos_send_result(
        &mut binding_b,
        42,
        1,
        CoSServicePhase::Surplus,
        1500,
        ResidualSurplusReservation::default(),
        1500,
        1,
        0,
        std::collections::VecDeque::new(),
    );

    let root_b = binding_b.cos.cos_interfaces.get(&42).expect("cos root");
    assert_eq!(
        root_b.queues[1]
            .telemetry
            .owner_profile
            .drain_nonexact_sent_bytes_while_exact_backlogged
            .load(Ordering::Relaxed),
        1500,
        "same-worker sibling exact backlog must drive the end-to-end steal telemetry counter"
    );
}

#[test]
fn apply_cos_send_result_debits_shared_residual_surplus_budget() {
    let mut root = test_mixed_class_root_with_primed_queues();
    for queue in &mut root.queues {
        if queue.config.exact {
            queue.hot.items.clear();
            queue.hot.queued_bytes = 0;
            queue.hot.runnable = false;
        }
    }
    let shared_exact_backlog = Arc::new(SharedCoSExactBacklog::new(1));
    shared_exact_backlog.publish_demand(1, 1500, ExactDemandQueueMask::EMPTY.with_queue(0));
    let residual_rate = 100_000_000;
    let residual_burst = COS_MIN_BURST_BYTES;
    assert_eq!(
        shared_exact_backlog.residual_surplus_budget(1, residual_rate, residual_burst),
        0,
        "shared residual budget starts closed on first exact-demand observation"
    );
    let before =
        shared_exact_backlog.residual_surplus_budget(1_000_001, residual_rate, residual_burst);
    assert!(before >= 3000, "test must seed enough residual budget");

    let mut fast_interfaces = test_cos_fast_interfaces(
        42,
        42,
        0,
        vec![
            (0, test_queue_fast_path(false, 0, None, None)),
            (1, test_queue_fast_path(false, 0, None, None)),
            (2, test_queue_fast_path(false, 0, None, None)),
            (3, test_queue_fast_path(false, 0, None, None)),
        ],
        None,
        None,
    );
    fast_interfaces
        .get_mut(&42)
        .expect("test fast path")
        .shared_exact_backlog = Some(shared_exact_backlog.clone());
    let fast_path = fast_interfaces.get(&42).expect("test fast path").clone();
    let mut binding = BindingWorker::new_for_cos_drain_test(0, 0, 42, root, fast_path);

    // #19144: reserve-before-submit takes 3000 bytes upfront; partial commit
    // of 1500 bytes must refund exactly 1500 bytes (no double-debit, no leak).
    let reservation = shared_exact_backlog.reserve_residual_surplus_budget(
        1_000_001,
        residual_rate,
        residual_burst,
        1500,
        3000,
    );
    assert_eq!(reservation.reserved_bytes, 3000);
    assert_eq!(
        shared_exact_backlog.residual_surplus_budget(1_000_001, residual_rate, residual_burst),
        before - 3000,
        "reservation must be deducted from the shared residual pool before submit"
    );

    apply_cos_send_result(
        &mut binding,
        42,
        1,
        CoSServicePhase::Surplus,
        3000,
        reservation,
        1500,
        1,
        0,
        std::collections::VecDeque::new(),
    );

    let after =
        shared_exact_backlog.residual_surplus_budget(1_000_001, residual_rate, residual_burst);
    assert_eq!(
        after,
        before - 1500,
        "partial non-exact surplus send must refund reserved - sent_bytes to the shared residual budget"
    );

    // Zero-byte settlement refunds 100% of the reservation.
    let zero_res = shared_exact_backlog.reserve_residual_surplus_budget(
        1_000_001,
        residual_rate,
        residual_burst,
        1500,
        1500,
    );
    assert_eq!(zero_res.reserved_bytes, 1500);
    apply_cos_send_result(
        &mut binding,
        42,
        1,
        CoSServicePhase::Surplus,
        1500,
        zero_res,
        0,
        0,
        0,
        std::collections::VecDeque::new(),
    );
    assert_eq!(
        shared_exact_backlog.residual_surplus_budget(1_000_001, residual_rate, residual_burst),
        after,
        "zero-byte settlement must refund 100% of the reservation"
    );

    // #19144 root-teardown guard: even if the root interface disappears from
    // `cos_interfaces` before settlement, unused reserved bytes MUST still be
    // refunded to `shared_exact_backlog`.
    let teardown_res = shared_exact_backlog.reserve_residual_surplus_budget(
        1_000_001,
        residual_rate,
        residual_burst,
        1500,
        3000,
    );
    assert_eq!(teardown_res.reserved_bytes, 3000);
    binding.cos.cos_interfaces.remove(&42);
    apply_cos_send_result(
        &mut binding,
        42,
        1,
        CoSServicePhase::Surplus,
        3000,
        teardown_res,
        1500,
        1,
        0,
        std::collections::VecDeque::new(),
    );
    assert_eq!(
        shared_exact_backlog.residual_surplus_budget(1_000_001, residual_rate, residual_burst),
        after - 1500,
        "root teardown before apply_cos_send_result must still refund reserved - sent_bytes"
    );
}

#[test]
fn apply_cos_prepared_result_debits_shared_residual_surplus_budget() {
    let mut root = test_mixed_class_root_with_primed_queues();
    for queue in &mut root.queues {
        if queue.config.exact {
            queue.hot.items.clear();
            queue.hot.queued_bytes = 0;
            queue.hot.runnable = false;
        }
    }
    let shared_exact_backlog = Arc::new(SharedCoSExactBacklog::new(1));
    shared_exact_backlog.publish_demand(1, 1500, ExactDemandQueueMask::EMPTY.with_queue(0));
    let residual_rate = 100_000_000;
    let residual_burst = COS_MIN_BURST_BYTES;
    assert_eq!(
        shared_exact_backlog.residual_surplus_budget(1, residual_rate, residual_burst),
        0,
        "shared residual budget starts closed on first exact-demand observation"
    );
    let before =
        shared_exact_backlog.residual_surplus_budget(1_000_001, residual_rate, residual_burst);
    assert!(before >= 3000, "test must seed enough residual budget");

    let mut fast_interfaces = test_cos_fast_interfaces(
        42,
        42,
        0,
        vec![
            (0, test_queue_fast_path(false, 0, None, None)),
            (1, test_queue_fast_path(false, 0, None, None)),
            (2, test_queue_fast_path(false, 0, None, None)),
            (3, test_queue_fast_path(false, 0, None, None)),
        ],
        None,
        None,
    );
    fast_interfaces
        .get_mut(&42)
        .expect("test fast path")
        .shared_exact_backlog = Some(shared_exact_backlog.clone());
    let fast_path = fast_interfaces.get(&42).expect("test fast path").clone();
    let mut binding = BindingWorker::new_for_cos_drain_test(0, 0, 42, root, fast_path);

    let reservation = shared_exact_backlog.reserve_residual_surplus_budget(
        1_000_001,
        residual_rate,
        residual_burst,
        1500,
        3000,
    );
    assert_eq!(reservation.reserved_bytes, 3000);
    assert_eq!(
        shared_exact_backlog.residual_surplus_budget(1_000_001, residual_rate, residual_burst),
        before - 3000,
        "prepared reservation must be deducted from the shared residual pool before submit"
    );

    apply_cos_prepared_result(
        &mut binding,
        42,
        1,
        CoSServicePhase::Surplus,
        3000,
        reservation,
        1500,
        1,
        0,
        std::collections::VecDeque::new(),
    );

    let after =
        shared_exact_backlog.residual_surplus_budget(1_000_001, residual_rate, residual_burst);
    assert_eq!(
        after,
        before - 1500,
        "partial prepared non-exact surplus send must refund reserved - sent_bytes to the shared residual budget"
    );

    let zero_res = shared_exact_backlog.reserve_residual_surplus_budget(
        1_000_001,
        residual_rate,
        residual_burst,
        1500,
        1500,
    );
    assert_eq!(zero_res.reserved_bytes, 1500);
    apply_cos_prepared_result(
        &mut binding,
        42,
        1,
        CoSServicePhase::Surplus,
        1500,
        zero_res,
        0,
        0,
        0,
        std::collections::VecDeque::new(),
    );
    assert_eq!(
        shared_exact_backlog.residual_surplus_budget(1_000_001, residual_rate, residual_burst),
        after,
        "zero-byte prepared settlement must refund 100% of the reservation"
    );

    // #19144 root-teardown guard (prepared variant): removing the root from
    // `cos_interfaces` before settlement must still refund reserved - sent_bytes.
    let teardown_res = shared_exact_backlog.reserve_residual_surplus_budget(
        1_000_001,
        residual_rate,
        residual_burst,
        1500,
        3000,
    );
    assert_eq!(teardown_res.reserved_bytes, 3000);
    binding.cos.cos_interfaces.remove(&42);
    apply_cos_prepared_result(
        &mut binding,
        42,
        1,
        CoSServicePhase::Surplus,
        3000,
        teardown_res,
        1500,
        1,
        0,
        std::collections::VecDeque::new(),
    );
    assert_eq!(
        shared_exact_backlog.residual_surplus_budget(1_000_001, residual_rate, residual_burst),
        after - 1500,
        "root teardown before apply_cos_prepared_result must still refund reserved - sent_bytes"
    );
}

/// hb166 R-10: every prior `apply_cos_send_result` test passed an EMPTY
/// retry deque, so the batch-vs-retry `queued_bytes` reconciliation —
/// `queued_bytes.saturating_sub(batch_bytes).saturating_add(retry_bytes)`
/// — was never exercised for a non-zero `retry_bytes`. A partial-commit
/// retry pushes the unsent tail back onto the queue; those bytes must be
/// re-added or the queue undercounts its backlog and can settle to a
/// false-empty demotion. This drives a real non-empty retry and pins
/// the add-back.
///
/// RED-on-revert: drop the `.saturating_add(retry_bytes)` and the
/// queued_bytes assertion fails (9000 instead of 10500), and the
/// items-restored assertion fails.
#[test]
fn apply_cos_send_result_nonempty_retry_readds_restored_bytes() {
    let root = test_mixed_class_root_with_primed_queues();
    // Queue 1 is non-exact, primed with 8 × 1500 = 12000 queued bytes.
    let queue_idx = 1;
    let initial_queued = 8 * 1500u64;
    assert_eq!(root.queues[queue_idx].hot.queued_bytes, initial_queued);

    let fast_interfaces = test_cos_fast_interfaces(
        42,
        42,
        0,
        vec![
            (0, test_queue_fast_path(false, 0, None, None)),
            (1, test_queue_fast_path(false, 0, None, None)),
            (2, test_queue_fast_path(false, 0, None, None)),
            (3, test_queue_fast_path(false, 0, None, None)),
        ],
        None,
        None,
    );
    let fast_path = fast_interfaces.get(&42).expect("test fast path").clone();
    let mut binding = BindingWorker::new_for_cos_drain_test(0, 0, 42, root, fast_path);

    let items_before = binding.cos.cos_interfaces.get(&42).unwrap().queues[queue_idx]
        .hot
        .items
        .len();

    // Drain a 3000-byte batch, then retry one 1500-byte item back.
    let batch_bytes = 3000u64;
    let retry = std::collections::VecDeque::from([TxRequest {
        bytes: vec![0u8; 1500].into(),
        expected_ports: None,
        expected_addr_family: libc::AF_INET as u8,
        expected_protocol: PROTO_TCP,
        flow_key: None,
        egress_ifindex: 80,
        cos_queue_id: Some(1),
        dscp_rewrite: None,
        mirror_clone: false,
        overlap_admissions: None,
        enqueue_ns: 0,
    }]);
    apply_cos_send_result(
        &mut binding,
        42,
        queue_idx,
        CoSServicePhase::Surplus,
        batch_bytes,
        ResidualSurplusReservation::default(),
        1500,
        1,
        0,
        retry,
    );

    let queue = &binding.cos.cos_interfaces.get(&42).unwrap().queues[queue_idx];
    // 12000 − 3000 (batch drained) + 1500 (retry restored) = 10500.
    assert_eq!(
        queue.hot.queued_bytes,
        initial_queued - batch_bytes + 1500,
        "queued_bytes must subtract the drained batch AND re-add the retried bytes",
    );
    assert_ne!(
        queue.hot.queued_bytes,
        initial_queued - batch_bytes,
        "if the retry_bytes add-back were dropped, queued_bytes would be 9000",
    );
    assert_eq!(
        queue.hot.items.len(),
        items_before + 1,
        "the retried item must be restored onto the queue",
    );
}

/// hb166 R-10: the prepared (zero-copy UMEM) sibling of
/// `apply_cos_send_result_nonempty_retry_readds_restored_bytes`. Same
/// batch-vs-retry `queued_bytes` reconciliation, same empty-deque gap in
/// the prior tests. `restore_cos_prepared_items_inner` sums `len` for
/// the retry byte count, so a single 1500-byte prepared request adds
/// 1500 back.
#[test]
fn apply_cos_prepared_result_nonempty_retry_readds_restored_bytes() {
    let root = test_mixed_class_root_with_primed_queues();
    let queue_idx = 1;
    let initial_queued = 8 * 1500u64;
    assert_eq!(root.queues[queue_idx].hot.queued_bytes, initial_queued);

    let fast_interfaces = test_cos_fast_interfaces(
        42,
        42,
        0,
        vec![
            (0, test_queue_fast_path(false, 0, None, None)),
            (1, test_queue_fast_path(false, 0, None, None)),
            (2, test_queue_fast_path(false, 0, None, None)),
            (3, test_queue_fast_path(false, 0, None, None)),
        ],
        None,
        None,
    );
    let fast_path = fast_interfaces.get(&42).expect("test fast path").clone();
    let mut binding = BindingWorker::new_for_cos_drain_test(0, 0, 42, root, fast_path);

    let items_before = binding.cos.cos_interfaces.get(&42).unwrap().queues[queue_idx]
        .hot
        .items
        .len();

    let batch_bytes = 3000u64;
    let retry = std::collections::VecDeque::from([PreparedTxRequest {
        offset: 64,
        len: 1500,
        recycle: PreparedTxRecycle::FreeTxFrame,
        expected_ports: None,
        expected_addr_family: libc::AF_INET as u8,
        expected_protocol: PROTO_TCP,
        flow_key: None,
        egress_ifindex: 80,
        cos_queue_id: Some(1),
        dscp_rewrite: None,
        mirror_clone: false,
        overlap_admissions: None,
        enqueue_ns: 0,
    }]);
    apply_cos_prepared_result(
        &mut binding,
        42,
        queue_idx,
        CoSServicePhase::Surplus,
        batch_bytes,
        ResidualSurplusReservation::default(),
        1500,
        1,
        0,
        retry,
    );

    let queue = &binding.cos.cos_interfaces.get(&42).unwrap().queues[queue_idx];
    assert_eq!(
        queue.hot.queued_bytes,
        initial_queued - batch_bytes + 1500,
        "prepared path must subtract the drained batch AND re-add the retried bytes",
    );
    assert_eq!(
        queue.hot.items.len(),
        items_before + 1,
        "the retried prepared item must be restored onto the queue",
    );
}

#[test]
fn normalize_cos_queue_state_repairs_nonempty_unparked_queue_to_runnable() {
    let mut queue = CoSQueueRuntime {
        config: crate::afxdp::types::CoSQueueConfigState {
            queue_id: 5,
            priority: 5,
            transmit_rate_bytes: 11_000_000_000 / 8,
            guarantee_enabled: true,
            exact: true,
            surplus_sharing: false,
            equal_flow_enforcement: false,
            flow_fair_eligible: false,
            shared_exact: false,
            surplus_weight: 1,
            buffer_bytes: COS_MIN_BURST_BYTES,
        codel_target_ns: 0,
        },
        hot: crate::afxdp::types::CoSQueueHotState {
            surplus_deficit: 0,
            tokens: 0,
            last_refill_ns: 0,
            queued_bytes: 1500,
            runnable: false,
            parked: false,
            next_wakeup_tick: 0,
            wheel_level: 0,
            wheel_slot: 0,
            items: VecDeque::from([test_cos_item(1500)]),
            local_item_count: 0,
            cos_demote_empty_settles: 0,
            pinned_fill_frames: 0,
        },
        flow_fair_state: None,
        v_min: crate::afxdp::types::VMinQueueState {
            vtime_floor: None,
            slot_participating: false,
            worker_id: 0,
            consecutive_v_min_skips: 0,
            v_min_suspended_remaining: 0,
            v_min_hard_cap_overrides_scratch: 0,
            v_min_throttles_scratch: 0,
            v_min_suspended_batches_scratch: 0,
            v_min_suspension_window: 0,
            v_min_pop_count: 0,
        },
        telemetry: crate::afxdp::types::CoSQueueTelemetry {
            drop_counters: CoSQueueDropCounters::default(),
            waterfill_counters: CoSQueueWaterfillCounters::default(),
            owner_profile: CoSQueueOwnerProfile::new(),
            sojourn: crate::afxdp::types::CoSQueueSojourn::default(),
        },
        queue_lease_v8: None,
        fill_ledger: None,
        egress_ifindex: 0,
    };

    normalize_cos_queue_state(&mut queue);

    assert!(queue.hot.runnable);
    assert!(!queue.hot.parked);
    assert_eq!(queue.hot.next_wakeup_tick, 0);
}

#[test]
fn count_park_reason_helper_advances_exact_counter() {
    // Low-level test of the helper itself — paranoia pin against a
    // refactor that accidentally writes to the wrong field.
    let mut root = test_cos_runtime_with_exact(true);
    let before = snapshot_counters(&root.queues[0]);

    count_park_reason(&mut root, 0, ParkReason::RootTokenStarvation);
    let mid = snapshot_counters(&root.queues[0]);
    assert_eq!(
        mid.root_token_starvation_parks,
        before.root_token_starvation_parks + 1
    );
    assert_eq!(
        mid.queue_token_starvation_parks,
        before.queue_token_starvation_parks
    );

    count_park_reason(&mut root, 0, ParkReason::QueueTokenStarvation);
    let after = snapshot_counters(&root.queues[0]);
    assert_eq!(
        after.queue_token_starvation_parks,
        before.queue_token_starvation_parks + 1
    );
    assert_eq!(
        after.root_token_starvation_parks,
        mid.root_token_starvation_parks
    );

    // Out-of-range queue_idx is a no-op, not a panic.
    count_park_reason(&mut root, 999, ParkReason::RootTokenStarvation);
    assert_eq!(
        snapshot_counters(&root.queues[0]).root_token_starvation_parks,
        after.root_token_starvation_parks
    );
}

#[test]
fn timer_wheel_wakes_short_parked_queue() {
    let mut root = test_cos_interface_runtime(0);
    root.queues[0].hot.items.push_back(test_cos_item(1500));
    root.queues[0].hot.queued_bytes = 1500;
    root.queues[0].hot.runnable = true;
    root.nonempty_queues = 1;
    root.runnable_queues = 1;

    park_cos_queue(&mut root, 0, 5);

    assert!(root.queues[0].hot.parked);
    assert!(!root.queues[0].hot.runnable);
    assert_eq!(root.runnable_queues, 0);

    advance_cos_timer_wheel(&mut root, 4 * COS_TIMER_WHEEL_TICK_NS);
    assert!(root.queues[0].hot.parked);
    assert!(!root.queues[0].hot.runnable);

    advance_cos_timer_wheel(&mut root, 5 * COS_TIMER_WHEEL_TICK_NS);
    assert!(!root.queues[0].hot.parked);
    assert!(root.queues[0].hot.runnable);
    assert_eq!(root.runnable_queues, 1);
}

// #1782 Step-1 (i): the advance return value is the per-call tick
// catch-up instrument — `now_tick - current_tick` at entry. It remains
// the true elapsed lag even when an over-horizon advance skips the
// per-tick loop.
#[test]
fn advance_cos_timer_wheel_returns_ticks_advanced() {
    let mut root = test_cos_interface_runtime(0);
    assert_eq!(
        advance_cos_timer_wheel(&mut root, 7 * COS_TIMER_WHEEL_TICK_NS),
        7,
        "fresh wheel at tick 0 advanced to tick 7"
    );
    assert_eq!(
        advance_cos_timer_wheel(&mut root, 7 * COS_TIMER_WHEEL_TICK_NS),
        0,
        "no-op re-advance to the same tick"
    );
    assert_eq!(
        advance_cos_timer_wheel(&mut root, 3 * COS_TIMER_WHEEL_TICK_NS),
        0,
        "now earlier than current_tick saturates to 0"
    );
    // Sub-tick now_ns truncates down: tick 7 + 49999 ns is still tick 7.
    assert_eq!(
        advance_cos_timer_wheel(&mut root, 7 * COS_TIMER_WHEEL_TICK_NS + 49_999),
        0
    );
    assert_eq!(
        advance_cos_timer_wheel(&mut root, 9 * COS_TIMER_WHEEL_TICK_NS),
        2
    );
}

// #1782 Step-2 (i) test 1: lag exactly EQUAL to the wheel horizon
// with a parked queue takes the existing per-tick loop and wakes the
// due park exactly as before. NOTE (Codex r1 Low): because this test
// parks a queue, it exercises the strict >-horizon fast-forward boundary, NOT the `>`
// vs `>=` gate boundary — with no parked queue, snap and loop are
// state-indistinguishable at exactly-horizon lag (both empty every
// slot and land on the same tick; AGY r1 confirmed `>=` would also
// be correct), so the strict gate is a conservative choice that has
// no observable pin.
#[test]
fn timer_wheel_at_horizon_lag_takes_per_tick_loop_and_wakes_due_park() {
    let mut root = test_cos_interface_runtime(0);
    root.queues[0].hot.items.push_back(test_cos_item(1500));
    root.queues[0].hot.queued_bytes = 1500;
    root.queues[0].hot.runnable = true;
    root.nonempty_queues = 1;
    root.runnable_queues = 1;
    park_cos_queue(&mut root, 0, 5);

    let lag_ticks = COS_TIMER_WHEEL_TOTAL_HORIZON_TICKS;
    assert_eq!(
        advance_cos_timer_wheel(&mut root, lag_ticks * COS_TIMER_WHEEL_TICK_NS),
        lag_ticks,
        "in-horizon tick accounting unchanged"
    );
    assert_eq!(root.timer_wheel.current_tick, lag_ticks);
    assert!(!root.queues[0].hot.parked);
    assert!(root.queues[0].hot.runnable);
    assert_eq!(root.runnable_queues, 1);
    assert!(root.timer_wheel.level0.iter().all(|slot| slot.is_empty()));
    assert!(root.timer_wheel.level1.iter().all(|slot| slot.is_empty()));
}

// #1782 Step-2 (i) test 2: an over-horizon catch-up with NO parked
// queue snaps O(slots) instead of replaying one loop iteration per
// 50 µs tick of idle lag. End state must be exactly the per-tick
// loop's: every slot vector empty (including STALE entries — the
// plan's Codex F1/AGY F1 hazard: park then wake leaves the index in
// the slot vector), `current_tick == now_tick`, queue state
// untouched, and the return value reporting the TRUE lag so the
// Step-1 `cos_wheel_ticks_advanced_total/_max` counters keep the
// cold-start signal visible.
#[test]
fn timer_wheel_over_horizon_snap_clears_stale_entries_and_reports_true_lag() {
    let mut root = test_cos_interface_runtime(0);
    root.queues[0].hot.items.push_back(test_cos_item(1500));
    root.queues[0].hot.queued_bytes = 1500;
    root.nonempty_queues = 1;

    // Leave one STALE entry at each wheel level: park (pushes the
    // index into the slot vector), then wake directly (clears the
    // queue flags but never the slot vectors).
    park_cos_queue(&mut root, 0, 5); // level 0, slot 5
    mark_cos_queue_runnable(&mut root.queues[0]);
    park_cos_queue(&mut root, 0, COS_TIMER_WHEEL_L0_SLOTS as u64 + 10); // level 1
    mark_cos_queue_runnable(&mut root.queues[0]);
    root.runnable_queues = 1;
    assert!(root.timer_wheel.level0.iter().any(|slot| !slot.is_empty()));
    assert!(root.timer_wheel.level1.iter().any(|slot| !slot.is_empty()));

    // The Step-1 evidence regime: ~111 s of 50 µs-tick lag replayed in
    // ONE advance call (2,226,212 ticks observed on worker 1).
    let lag_ticks = 2_226_212u64;
    assert!(lag_ticks > COS_TIMER_WHEEL_TOTAL_HORIZON_TICKS);
    assert_eq!(
        advance_cos_timer_wheel(&mut root, lag_ticks * COS_TIMER_WHEEL_TICK_NS),
        lag_ticks,
        "snap must report the TRUE lag, not zero the Step-1 signal"
    );
    assert_eq!(root.timer_wheel.current_tick, lag_ticks);
    assert!(root.timer_wheel.level0.iter().all(|slot| slot.is_empty()));
    assert!(root.timer_wheel.level1.iter().all(|slot| slot.is_empty()));
    // The snap touches no queue state.
    assert!(root.queues[0].hot.runnable);
    assert!(!root.queues[0].hot.parked);
    assert_eq!(root.runnable_queues, 1);
    // Re-advance to the same instant stays a 0-tick no-op.
    assert_eq!(
        advance_cos_timer_wheel(&mut root, lag_ticks * COS_TIMER_WHEEL_TICK_NS),
        0
    );

    // The wheel stays consistent AFTER a snap: a fresh park against
    // the new current_tick wakes at its due tick, not early/late.
    park_cos_queue(&mut root, 0, lag_ticks + 5);
    assert!(root.queues[0].hot.parked);
    advance_cos_timer_wheel(&mut root, (lag_ticks + 4) * COS_TIMER_WHEEL_TICK_NS);
    assert!(root.queues[0].hot.parked, "must not fire early after snap");
    advance_cos_timer_wheel(&mut root, (lag_ticks + 5) * COS_TIMER_WHEEL_TICK_NS);
    assert!(!root.queues[0].hot.parked);
    assert!(root.queues[0].hot.runnable);
    assert_eq!(root.runnable_queues, 1);
}

// #5803: a parked queue that became due during an over-horizon idle
// gap must wake as part of the snap, without per-tick replay.
#[test]
fn timer_wheel_over_horizon_snap_wakes_due_parked_queue() {
    let mut root = test_cos_interface_runtime(0);
    root.queues[0].hot.items.push_back(test_cos_item(1500));
    root.queues[0].hot.queued_bytes = 1500;
    root.queues[0].hot.runnable = true;
    root.nonempty_queues = 1;
    root.runnable_queues = 1;
    park_cos_queue(&mut root, 0, 5);

    let lag_ticks = COS_TIMER_WHEEL_TOTAL_HORIZON_TICKS + 1_000;
    let (ticks_advanced, iterations) =
        advance_cos_timer_wheel_counting_iterations(&mut root, lag_ticks * COS_TIMER_WHEEL_TICK_NS);
    assert_eq!(ticks_advanced, lag_ticks);
    assert_eq!(iterations, 0, "over-horizon advance must snap");
    assert_eq!(root.timer_wheel.current_tick, lag_ticks);
    // The due park was woken by the snap, not dropped during rebuild.
    assert!(!root.queues[0].hot.parked);
    assert!(root.queues[0].hot.runnable);
    assert_eq!(root.runnable_queues, 1);
    assert!(root.timer_wheel.level0.iter().all(|slot| slot.is_empty()));
    assert!(root.timer_wheel.level1.iter().all(|slot| slot.is_empty()));
}

// #5803 fail-on-revert: a 1 B/s queue can park tens of millions of
// 50 us ticks ahead. If its worker idles with that queue parked, an
// over-horizon advance must remain bounded and must re-derive the
// future wake slot against the snapped tick. Restoring the old
// parked-queue refusal makes `iterations == elapsed_ticks` and turns
// the bounded-work assertion red.
#[test]
fn timer_wheel_advance_parked_far_future_queue_is_bounded_and_wakes_on_time() {
    let mut root = test_cos_interface_runtime(0);
    root.queues[0].hot.items.push_back(test_cos_item(1500));
    root.queues[0].hot.queued_bytes = 1500;
    root.queues[0].hot.runnable = true;
    root.nonempty_queues = 1;
    root.runnable_queues = 1;

    let wake_tick = 30_000_000u64;
    park_cos_queue(&mut root, 0, wake_tick);
    let elapsed_ticks = 2_226_212u64;
    assert!(elapsed_ticks > COS_TIMER_WHEEL_TOTAL_HORIZON_TICKS);
    assert!(wake_tick > elapsed_ticks + COS_TIMER_WHEEL_TOTAL_HORIZON_TICKS);

    let (ticks_advanced, iterations) = advance_cos_timer_wheel_counting_iterations(
        &mut root,
        elapsed_ticks * COS_TIMER_WHEEL_TICK_NS,
    );
    assert_eq!(ticks_advanced, elapsed_ticks);
    assert!(
        iterations < elapsed_ticks / 1_000,
        "catch-up work must be bounded: {iterations} iterations for {elapsed_ticks} elapsed ticks"
    );
    assert!(root.queues[0].hot.parked);
    assert!(!root.queues[0].hot.runnable);
    assert_eq!(root.queues[0].hot.next_wakeup_tick, wake_tick);
    let (level, slot) = cos_timer_wheel_level_and_slot(elapsed_ticks, wake_tick);
    assert_eq!(root.queues[0].hot.wheel_level, level);
    assert_eq!(root.queues[0].hot.wheel_slot, slot);
    assert_eq!(root.timer_wheel.level1[slot], vec![0]);

    let (_, iterations) = advance_cos_timer_wheel_counting_iterations(
        &mut root,
        (wake_tick - 1) * COS_TIMER_WHEEL_TICK_NS,
    );
    assert_eq!(iterations, 0, "second over-horizon advance must also snap");
    assert!(root.queues[0].hot.parked, "queue must not wake early");
    assert_eq!(root.queues[0].hot.wheel_level, 0);
    assert_eq!(
        root.queues[0].hot.wheel_slot,
        (wake_tick % COS_TIMER_WHEEL_L0_SLOTS as u64) as usize
    );

    let (_, iterations) =
        advance_cos_timer_wheel_counting_iterations(&mut root, wake_tick * COS_TIMER_WHEEL_TICK_NS);
    assert_eq!(iterations, 1);
    assert!(
        !root.queues[0].hot.parked,
        "queue must wake at its due tick"
    );
    assert!(root.queues[0].hot.runnable);
    assert_eq!(root.runnable_queues, 1);
}

#[test]
fn timer_wheel_cascades_long_parked_queue() {
    let mut root = test_cos_interface_runtime(0);
    root.queues[0].hot.items.push_back(test_cos_item(1500));
    root.queues[0].hot.queued_bytes = 1500;
    root.queues[0].hot.runnable = true;
    root.nonempty_queues = 1;
    root.runnable_queues = 1;

    let wake_tick = COS_TIMER_WHEEL_L0_SLOTS as u64 + 10;
    park_cos_queue(&mut root, 0, wake_tick);

    assert_eq!(root.queues[0].hot.wheel_level, 1);
    assert!(root.queues[0].hot.parked);

    advance_cos_timer_wheel(&mut root, (wake_tick - 1) * COS_TIMER_WHEEL_TICK_NS);
    assert!(root.queues[0].hot.parked);
    assert!(!root.queues[0].hot.runnable);

    advance_cos_timer_wheel(&mut root, wake_tick * COS_TIMER_WHEEL_TICK_NS);
    assert!(!root.queues[0].hot.parked);
    assert!(root.queues[0].hot.runnable);
    assert_eq!(root.runnable_queues, 1);
}

#[test]
fn root_serviceability_tracks_parked_queue_wakeup_tick() {
    let mut root = test_cos_interface_runtime(0);
    root.queues[0].hot.items.push_back(test_cos_item(1500));
    root.queues[0].hot.queued_bytes = 1500;
    root.queues[0].hot.runnable = true;
    root.nonempty_queues = 1;
    root.runnable_queues = 1;

    assert!(cos_root_can_service_after_prime(&root, 1));

    park_cos_queue(&mut root, 0, 10);
    assert_eq!(root.runnable_queues, 0);
    assert!(!cos_root_can_service_after_prime(
        &root,
        9 * COS_TIMER_WHEEL_TICK_NS
    ));
    assert!(cos_root_can_service_after_prime(
        &root,
        10 * COS_TIMER_WHEEL_TICK_NS
    ));
}

#[test]
fn park_counter_root_token_starvation_ticks_only_its_reason() {
    let mut root = test_cos_runtime_with_exact(true);
    root.tokens = 0;
    root.queues[0].hot.tokens = 0;
    root.queues[0].hot.runnable = true;
    root.queues[0].hot.items.push_back(test_cos_item(1500));
    root.queues[0].hot.queued_bytes = 1500;
    root.nonempty_queues = 1;
    root.runnable_queues = 1;

    let before = snapshot_counters(&root.queues[0]);
    // Drive a selector that will park on root-token starvation.
    assert!(select_cos_guarantee_batch(&mut root, 1).is_none());
    let after = snapshot_counters(&root.queues[0]);

    assert_eq!(
        after.root_token_starvation_parks,
        before.root_token_starvation_parks + 1,
        "root-token park counter must advance by 1"
    );
    assert_eq!(
        after.queue_token_starvation_parks,
        before.queue_token_starvation_parks
    );
    assert_eq!(
        after.admission_flow_share_drops,
        before.admission_flow_share_drops
    );
    assert_eq!(after.admission_buffer_drops, before.admission_buffer_drops);
    assert_eq!(
        after.tx_ring_full_submit_stalls,
        before.tx_ring_full_submit_stalls
    );
}

#[test]
fn park_counter_queue_token_starvation_ticks_only_its_reason_on_exact() {
    let mut root = test_cos_runtime_with_exact(true);
    // Root has headroom; per-queue tokens do not. Forces the
    // queue-token park branch on the exact selector.
    root.tokens = 1_000_000;
    root.queues[0].hot.tokens = 0;
    root.queues[0].hot.last_refill_ns = 1; // skip the first-refill init path
    root.queues[0].hot.runnable = true;
    root.queues[0].hot.items.push_back(test_cos_item(1500));
    root.queues[0].hot.queued_bytes = 1500;
    root.nonempty_queues = 1;
    root.runnable_queues = 1;

    let before = snapshot_counters(&root.queues[0]);
    let selection = select_exact_cos_guarantee_queue_with_fast_path(&mut root, &[], 1);
    assert!(
        selection.is_none(),
        "exact selector must park, not return a queue"
    );
    let after = snapshot_counters(&root.queues[0]);

    assert_eq!(
        after.queue_token_starvation_parks,
        before.queue_token_starvation_parks + 1,
        "queue-token park counter must advance by 1"
    );
    assert_eq!(
        after.root_token_starvation_parks,
        before.root_token_starvation_parks
    );
    assert_eq!(
        after.admission_flow_share_drops,
        before.admission_flow_share_drops
    );
    assert_eq!(after.admission_buffer_drops, before.admission_buffer_drops);
    assert_eq!(
        after.tx_ring_full_submit_stalls,
        before.tx_ring_full_submit_stalls
    );
}

#[test]
fn refresh_cos_interface_activity_publishes_exact_backlog_17186() {
    // B1 FAIL-ON-REVERT: the whole-binding wrapper must publish the exact
    // backlog (parent ended refresh with publish_cos_exact_backlog). A
    // peer slot (1) observes slot 0's publish via has_peer_backlog.
    let mut root = test_mixed_class_root_with_primed_queues();
    for queue in &mut root.queues {
        if queue.config.exact {
            queue.hot.queued_bytes = 12_000;
        } else {
            queue.hot.items.clear();
            queue.hot.queued_bytes = 0;
            queue.hot.runnable = false;
        }
    }
    let shared_exact_backlog = Arc::new(SharedCoSExactBacklog::new(1));
    let mut fast_interfaces = test_cos_fast_interfaces(
        42,
        42,
        0,
        vec![
            (0, test_queue_fast_path(false, 0, None, None)),
            (1, test_queue_fast_path(false, 0, None, None)),
            (2, test_queue_fast_path(false, 0, None, None)),
            (3, test_queue_fast_path(false, 0, None, None)),
        ],
        None,
        None,
    );
    fast_interfaces
        .get_mut(&42)
        .expect("test fast path")
        .shared_exact_backlog = Some(shared_exact_backlog.clone());
    let fast_path = fast_interfaces.get(&42).expect("test fast path").clone();
    let mut binding = BindingWorker::new_for_cos_drain_test(0, 0, 42, root, fast_path);
    assert!(!shared_exact_backlog.has_peer_backlog(1), "precondition: nothing published yet");
    refresh_cos_interface_activity(&mut binding, 42, 0);
    assert!(
        shared_exact_backlog.has_peer_backlog(1),
        "whole-binding refresh must publish exact backlog for slot 0"
    );
}
