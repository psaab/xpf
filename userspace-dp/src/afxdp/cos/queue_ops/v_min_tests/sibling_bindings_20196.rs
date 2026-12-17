//! Regression tests for #20196: sibling bindings on one worker sharing one
//! `SharedCoSQueueVtimeFloor` slot must not vacate an active sibling or defeat
//! the `#15154` empty-queue re-entry reseed.

use super::*;
use crate::afxdp::CoSInterfaceRuntime;

fn sibling_exact_queue(queue_id: u8) -> CoSQueueConfig {
    CoSQueueConfig {
        queue_id,
        forwarding_class: "exact-10g".into(),
        priority: 5,
        transmit_rate_bytes: 10_000_000_000 / 8,
        guarantee_enabled: true,
        exact: true,
        surplus_sharing: false,
        equal_flow_enforcement: false,
        equal_flow_target_policy: EqualFlowTargetPolicy::Slowest,
        surplus_weight: 1,
        buffer_bytes: 4 * 1024 * 1024,
        codel_target_ns: 0,
    }
}

fn make_sibling_runtime(
    floor: &Arc<SharedCoSQueueVtimeFloor>,
    worker_id: u32,
) -> CoSInterfaceRuntime {
    let mut root =
        test_cos_runtime_with_queues(10_000_000_000 / 8, vec![sibling_exact_queue(0)]);
    let fast = vec![test_queue_fast_path_for_promotion_with_floor(
        true,
        Some(Arc::clone(floor)),
    )];
    apply_cos_queue_flow_fair_promotion(&mut root, &fast, worker_id);
    root
}

#[test]
fn vmin_sibling_drain_does_not_vacate_or_defeat_reentry_reseed_20196() {
    let floor = Arc::new(SharedCoSQueueVtimeFloor::new(2));
    let mut binding_a = make_sibling_runtime(&floor, 0);
    let mut binding_b = make_sibling_runtime(&floor, 0);
    let mut peer_w1 = make_sibling_runtime(&floor, 1);

    // 1. Both sibling bindings A and B on worker 0 enqueue and publish.
    cos_queue_push_back(&mut binding_a.queues[0], test_flow_cos_item(1001, 1500));
    cos_queue_push_back(&mut binding_b.queues[0], test_flow_cos_item(2001, 1500));
    cos_queue_push_back(&mut binding_b.queues[0], test_flow_cos_item(2001, 1500));

    // A pops and drains its last bucket while B still has active buckets.
    assert!(cos_queue_pop_front(&mut binding_a.queues[0]).is_some());
    publish_committed_queue_vtime(Some(&mut binding_a.queues[0]));

    // B pops one packet (1 still queued) and publishes; peer worker 1 advances far ahead.
    assert!(cos_queue_pop_front(&mut binding_b.queues[0]).is_some());
    publish_committed_queue_vtime(Some(&mut binding_b.queues[0]));
    assert!(
        floor.slots[0].read().is_some(),
        "draining sibling A must not vacate slot[0] while sibling B is active"
    );

    const FRONTIER: u64 = 100_000_000;
    test_flow_fair_state_mut(&mut binding_b.queues[0]).queue_vtime = FRONTIER;
    publish_committed_queue_vtime(Some(&mut binding_b.queues[0]));
    test_flow_fair_state_mut(&mut peer_w1.queues[0]).queue_vtime = FRONTIER;
    floor.slots[1].publish(FRONTIER);

    // 2. Idle sibling A (whose local queue_vtime was frozen at 1_500) re-enters!
    //    Because slot[0] is Some(FRONTIER) from sibling B, the pre-#20196 guard
    //    `slot.read().is_none()` skipped A's reseed and A published 3_000,
    //    collapsing peer W1's V_min and throttling W1.
    cos_queue_push_back(&mut binding_a.queues[0], test_flow_cos_item(1002, 1500));
    cos_queue_push_back(&mut binding_a.queues[0], test_flow_cos_item(1002, 1500));
    assert!(
        test_flow_fair_state(&binding_a.queues[0]).queue_vtime >= FRONTIER,
        "#20196: re-entering sibling A must reseed to frontier ({FRONTIER}), got {}",
        test_flow_fair_state(&binding_a.queues[0]).queue_vtime,
    );

    // A commits and publishes: slot[0] MUST stay >= FRONTIER so peer W1 is unthrottled.
    assert!(cos_queue_pop_front(&mut binding_a.queues[0]).is_some());
    publish_committed_queue_vtime(Some(&mut binding_a.queues[0]));
    assert!(
        floor.slots[0].read().unwrap_or(0) >= FRONTIER,
        "#20196: sibling A's post-reentry publish must not drop slot[0] below frontier"
    );
    assert!(
        cos_queue_v_min_continue(&mut peer_w1.queues[0], 1),
        "#20196: peer worker 1 must not falsely throttle after sibling A re-enters"
    );

    // 3. Drain A completely while B is still active -> slot[0] remains participating.
    assert!(cos_queue_pop_front(&mut binding_a.queues[0]).is_some());
    publish_committed_queue_vtime(Some(&mut binding_a.queues[0]));
    assert!(
        floor.slots[0].read().is_some(),
        "draining A alone while B still holds a bucket must keep slot[0] participating"
    );

    // 4. Drain B completely -> last active sibling releases participation and vacates slot[0].
    assert!(cos_queue_pop_front(&mut binding_b.queues[0]).is_some());
    publish_committed_queue_vtime(Some(&mut binding_b.queues[0]));
    assert_eq!(
        floor.slots[0].read(),
        None,
        "draining the last active sibling on worker 0 must vacate slot[0]"
    );
}

#[test]
fn vmin_sibling_drop_releases_participation_only_when_last_20196() {
    let floor = Arc::new(SharedCoSQueueVtimeFloor::new(2));
    let mut binding_a = make_sibling_runtime(&floor, 0);
    let mut binding_b = make_sibling_runtime(&floor, 0);

    cos_queue_push_back(&mut binding_a.queues[0], test_flow_cos_item(3001, 1500));
    cos_queue_push_back(&mut binding_b.queues[0], test_flow_cos_item(3002, 1500));
    publish_committed_queue_vtime(Some(&mut binding_a.queues[0]));
    assert!(floor.slots[0].read().is_some());

    // Dropping sibling A while B is still active must NOT vacate slot[0].
    drop(binding_a);
    assert!(
        floor.slots[0].read().is_some(),
        "dropping one sibling while another is active must keep slot[0] participating"
    );

    // Dropping sibling B (last active sibling) vacates slot[0].
    drop(binding_b);
    assert_eq!(
        floor.slots[0].read(),
        None,
        "dropping the last active sibling must vacate slot[0]"
    );
}

#[test]
fn vmin_publish_after_binding_vacate_reacquires_participation_20196() {
    let floor = Arc::new(SharedCoSQueueVtimeFloor::new(2));
    let mut binding_a = make_sibling_runtime(&floor, 0);
    let mut binding_b = make_sibling_runtime(&floor, 0);

    // A enqueues 2 items (acquires participation -> active_runtimes = 1).
    cos_queue_push_back(&mut binding_a.queues[0], test_flow_cos_item(4001, 1500));
    cos_queue_push_back(&mut binding_a.queues[0], test_flow_cos_item(4001, 1500));
    assert!(binding_a.queues[0].v_min.slot_participating);

    // Simulate `vacate_all_shared_exact_slots_for_binding` (HA demotion while A
    // still holds queued buckets): clears `slot_participating` and vacates slot[0].
    binding_a.queues[0].v_min.slot_participating = false;
    floor.slots[0].release_participation_and_maybe_vacate();
    assert_eq!(floor.slots[0].read(), None);

    // A resumes draining and commits 1 item (1 still queued): publish MUST
    // re-acquire participation so `active_runtimes` reflects A again.
    assert!(cos_queue_pop_front(&mut binding_a.queues[0]).is_some());
    publish_committed_queue_vtime(Some(&mut binding_a.queues[0]));
    assert!(
        binding_a.queues[0].v_min.slot_participating,
        "publish on active shared_exact queue must re-acquire slot_participating"
    );
    assert!(floor.slots[0].read().is_some());

    // Sibling B enqueues and then drains its last bucket (`2 -> 1`, NOT `1 -> 0`).
    // Without re-acquire above, B's `1 -> 0` drain would vacate slot[0] while A is live.
    cos_queue_push_back(&mut binding_b.queues[0], test_flow_cos_item(4002, 1500));
    assert!(cos_queue_pop_front(&mut binding_b.queues[0]).is_some());
    publish_committed_queue_vtime(Some(&mut binding_b.queues[0]));
    assert!(
        floor.slots[0].read().is_some(),
        "#20196: sibling B drain must not vacate slot[0] after A re-acquired on publish"
    );

    // Draining A's last bucket releases participation (`1 -> 0`) and vacates slot[0].
    assert!(cos_queue_pop_front(&mut binding_a.queues[0]).is_some());
    publish_committed_queue_vtime(Some(&mut binding_a.queues[0]));
    assert_eq!(floor.slots[0].read(), None);
}

#[test]
fn vmin_zero_submit_rollback_preserves_sibling_committed_vtime_20604() {
    let floor = Arc::new(SharedCoSQueueVtimeFloor::new(2));
    let mut binding_a = make_sibling_runtime(&floor, 0);
    let mut binding_b = make_sibling_runtime(&floor, 0);
    let mut peer_w1 = make_sibling_runtime(&floor, 1);

    // 1. Sibling A enqueues first and stays backlogged at a low local vtime.
    cos_queue_push_back(&mut binding_a.queues[0], test_flow_cos_item(5001, 1500));
    cos_queue_push_back(&mut binding_a.queues[0], test_flow_cos_item(5001, 1500));

    // 2. Sibling B advances well beyond peer lag threshold and commits to shared slot[0];
    //    peer worker 1 matches that frontier on slot[1].
    const FRONTIER: u64 = 100_000_000;
    cos_queue_push_back(&mut binding_b.queues[0], test_flow_cos_item(5002, 1500));
    cos_queue_push_back(&mut binding_b.queues[0], test_flow_cos_item(5002, 1500));
    test_flow_fair_state_mut(&mut binding_b.queues[0]).queue_vtime = FRONTIER;
    publish_committed_queue_vtime(Some(&mut binding_b.queues[0]));
    test_flow_fair_state_mut(&mut peer_w1.queues[0]).queue_vtime = FRONTIER;
    floor.slots[1].publish(FRONTIER);
    assert_eq!(floor.slots[0].read(), Some(FRONTIER));

    // 3. Force A's TX reservation to zero: pop both items from A, then roll both
    //    back via `cos_queue_push_front` (mirrors `restore_exact_local_scratch_*`).
    let p1 = cos_queue_pop_front(&mut binding_a.queues[0]).expect("pop a1");
    let p2 = cos_queue_pop_front(&mut binding_a.queues[0]).expect("pop a2");
    cos_queue_push_front(&mut binding_a.queues[0], p2);
    cos_queue_push_front(&mut binding_a.queues[0], p1);

    // Shared worker slot[0] MUST retain B's committed FRONTIER, and peer W1 MUST NOT throttle.
    assert_eq!(
        floor.slots[0].read(),
        Some(FRONTIER),
        "#20604: zero-submit rollback on sibling A must not overwrite sibling B's committed vtime"
    );
    assert!(
        binding_a.queues[0].v_min.slot_participating,
        "#20604: rollback must restore sibling A participation"
    );
    assert!(
        cos_queue_v_min_continue(&mut peer_w1.queues[0], 1),
        "#20604: peer worker 1 must not skip after sibling A's zero-submit rollback"
    );

    // 4. Control — partial insert on B: pop 2, rollback 1, then publish committed vtime once.
    let b1 = cos_queue_pop_front(&mut binding_b.queues[0]).expect("pop b1");
    let b2 = cos_queue_pop_front(&mut binding_b.queues[0]).expect("pop b2");
    let _ = b1; // committed item
    cos_queue_push_front(&mut binding_b.queues[0], b2);
    publish_committed_queue_vtime(Some(&mut binding_b.queues[0]));
    let committed_b = test_flow_fair_state(&binding_b.queues[0]).queue_vtime;
    assert_eq!(
        floor.slots[0].read(),
        Some(committed_b),
        "partial-insert settlement must publish committed vtime once"
    );

    // 5. Control — last-sibling vacancy: draining B alone keeps slot[0] active;
    //    draining A afterwards vacates slot[0].
    assert!(cos_queue_pop_front(&mut binding_b.queues[0]).is_some());
    publish_committed_queue_vtime(Some(&mut binding_b.queues[0]));
    assert!(
        floor.slots[0].read().is_some(),
        "draining B while A is backlogged must keep slot[0] participating"
    );
    assert!(cos_queue_pop_front(&mut binding_a.queues[0]).is_some());
    assert!(cos_queue_pop_front(&mut binding_a.queues[0]).is_some());
    publish_committed_queue_vtime(Some(&mut binding_a.queues[0]));
    assert_eq!(
        floor.slots[0].read(),
        None,
        "draining the last active sibling must vacate slot[0]"
    );
}
