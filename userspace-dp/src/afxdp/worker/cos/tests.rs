// Tests for afxdp/worker/cos — originally relocated out of cos.rs
// to keep that file under the modularity-discipline LOC threshold.
// Post-#1349 the parent module became a directory (`worker/cos/`)
// and this file is now its standard sibling `tests.rs`, loaded via
// `#[cfg(test)] mod tests;` from `cos/mod.rs`.

use super::*;
use crate::afxdp::types::EqualFlowTargetPolicy;
use crate::afxdp::cos::queue_ops::cos_queue_push_back;
use crate::afxdp::tx::test_support::{
    test_cos_fast_interfaces, test_cos_runtime_with_queues, test_flow_cos_item,
    test_queue_fast_path,
};
use crate::afxdp::types::SharedCoSExactBacklog;
use crate::test_zone_ids::*;

// Rates used to force owner-local vs shared-exact classification in
// the owner-profile export tests. Defined relative to the boundary
// constant so the tests remain valid if `COS_SHARED_EXACT_MIN_RATE_BYTES`
// moves, and so `CoSQueueConfig.transmit_rate_bytes` stays identical
// to `CoSQueueRuntime.transmit_rate_bytes` by construction (no
// config/runtime drift, per #753 Copilot review finding).
const OWNER_LOCAL_EXACT_RATE: u64 = COS_SHARED_EXACT_MIN_RATE_BYTES - 1;
const SHARED_EXACT_RATE: u64 = COS_SHARED_EXACT_MIN_RATE_BYTES;

fn test_tx_request(ifindex: i32) -> TxRequest {
    TxRequest {
        bytes: vec![0; 128].into(),
        expected_ports: None,
        expected_addr_family: 0,
        expected_protocol: 0,
        flow_key: None,
        egress_ifindex: ifindex,
        cos_queue_id: Some(4),
        dscp_rewrite: None,
        mirror_clone: false,
        overlap_admissions: None,
        enqueue_ns: 0,
    }
}

#[test]
fn reset_binding_cos_runtime_mirrors_drops_to_binding_cos_counter() {
    let mut root = test_cos_runtime_with_queues(
        25_000_000_000 / 8,
        vec![CoSQueueConfig {
            queue_id: 4,
            forwarding_class: "iperf-a".into(),
            priority: 5,
            transmit_rate_bytes: 125_000_000,
            guarantee_enabled: true,
            exact: true,
            surplus_sharing: false,
            equal_flow_enforcement: false,
            equal_flow_target_policy: EqualFlowTargetPolicy::Slowest,
            surplus_weight: 1,
            buffer_bytes: 4_000_000,
        codel_target_ns: 0,
        }],
    );
    cos_queue_push_back(&mut root.queues[0], test_flow_cos_item(5201, 128));
    cos_queue_push_back(&mut root.queues[0], test_flow_cos_item(5202, 256));
    root.nonempty_queues = 1;
    root.runnable_queues = 1;

    let fast_interfaces = test_cos_fast_interfaces(
        42,
        42,
        4,
        vec![(4, test_queue_fast_path(false, 0, None, None))],
        None,
        None,
    );
    let fast_path = fast_interfaces.get(&42).expect("test fast path").clone();
    let mut binding = BindingWorker::new_for_cos_drain_test(0, 0, 42, root, fast_path);

    reset_binding_cos_runtime(&mut binding, None);

    assert_eq!(
        binding.live.tx_errors.load(Ordering::Relaxed),
        2,
        "reset-time CoS queue drains still count as TX errors",
    );
    assert_eq!(
        binding.live.dbg_cos_queue_overflow.load(Ordering::Relaxed),
        2,
        "reset-time CoS queue drains must mirror into the lifetime-matched CoS subset counter",
    );
    assert!(binding.cos.cos_interfaces.is_empty());
}

#[test]
fn reset_binding_cos_runtime_clears_shared_exact_backlog_slot() {
    let mut root = test_cos_runtime_with_queues(
        25_000_000_000 / 8,
        vec![CoSQueueConfig {
            queue_id: 4,
            forwarding_class: "iperf-a".into(),
            priority: 5,
            transmit_rate_bytes: 125_000_000,
            guarantee_enabled: true,
            exact: true,
            surplus_sharing: false,
            equal_flow_enforcement: false,
            equal_flow_target_policy: EqualFlowTargetPolicy::Slowest,
            surplus_weight: 1,
            buffer_bytes: 4_000_000,
        codel_target_ns: 0,
        }],
    );
    cos_queue_push_back(&mut root.queues[0], test_flow_cos_item(5201, 128));
    root.queues[0].hot.queued_bytes = 128;
    root.nonempty_queues = 1;
    root.runnable_queues = 1;

    let mut fast_interfaces = test_cos_fast_interfaces(
        42,
        42,
        4,
        vec![(4, test_queue_fast_path(false, 0, None, None))],
        None,
        None,
    );
    let shared_exact_backlog = Arc::new(SharedCoSExactBacklog::new(1));
    shared_exact_backlog.publish(0, 128);
    fast_interfaces
        .get_mut(&42)
        .expect("test fast path")
        .shared_exact_backlog = Some(shared_exact_backlog.clone());
    let fast_path = fast_interfaces.get(&42).expect("test fast path").clone();
    let mut binding = BindingWorker::new_for_cos_drain_test(0, 0, 42, root, fast_path);

    reset_binding_cos_runtime(&mut binding, None);

    assert!(
        !shared_exact_backlog.has_peer_backlog(1),
        "reset must clear this worker's exact-backlog slot before the Arc can be reused",
    );
}

#[test]
fn build_worker_cos_statuses_aggregates_runtime_by_interface_and_queue() {
    let mut forwarding = ForwardingState::default();
    forwarding
        .ifindex_to_config_name
        .insert(80, "reth0.80".to_string());
    forwarding.cos.interfaces.insert(
        80,
        CoSInterfaceConfig {
            queue_id_bitmap: [0; 4],
            shaping_rate_bytes: 1_875_000,
            burst_bytes: 64 * 1024,
            default_queue: 0,
            dscp_classifier: String::new(),
            ieee8021_classifier: String::new(),
            dscp_queue_by_dscp: [u8::MAX; 64],
            ieee8021_queue_by_pcp: [u8::MAX; 8],
            queue_by_forwarding_class: FastMap::default(),
            queues: vec![CoSQueueConfig {
                queue_id: 4,
                forwarding_class: "bandwidth-10mb".to_string(),
                priority: 1,
                transmit_rate_bytes: 1_250_000,
                guarantee_enabled: true,
                exact: false,
                surplus_sharing: false,
                equal_flow_enforcement: false,
                equal_flow_target_policy: EqualFlowTargetPolicy::Slowest,
                surplus_weight: 1,
                buffer_bytes: 32 * 1024,
            codel_target_ns: 0,
            }],
            oversubscription_policy: CoSOversubscriptionPolicy::Proportional,
            oversubscription_guarantee_fraction: 0.0,
            priority_low_min_share_bytes: 0,
            inet_precedence_classifier: String::new(),
            inet_precedence_queue_by_prec: [u8::MAX; 8],
        },
    );

    let make_root =
        |queued_bytes, runnable, parked, wake_tick, drop_counters| CoSInterfaceRuntime {
            shaping_rate_bytes: 1_875_000,
            burst_bytes: 64 * 1024,
            tokens: 0,
            nonexact_surplus_under_exact_tokens: 0,
            nonexact_surplus_under_exact_last_refill_ns: 0,
            parked_exact_demand: crate::afxdp::types::ExactDemandQueueMask::EMPTY,
            parked_v8_undergrant_demand: crate::afxdp::types::ExactDemandQueueMask::EMPTY,
            exact_consumable: Default::default(),
            exact_work_seen_ns: 0,
        next_root_retry_ns: 0,
        next_root_retry_priority: u8::MAX,
        next_root_retry_head_len: 0,
        nonexact_root_fair_tag: 0,
        nonexact_root_fair_reserved: 0,
        published_nonexact_active_flows: 0,
            nonexact_turn: false,
            v6_epoch: 0,
            v61_byte_credit: 0,
            v61_opp_credit: 0,
            v61_pace_share: 0,
            v6_anchor_ns: 0,
            v6_exact_at_epoch_start: 0,
            v6_turn_sent: 0,
            v6_credit_rem: 0,
            v6_credit_den: 0,
            v6_min_turn_done: false,
            v6_inflight_turn: false,
            v61_opp_rem: 0,
            v61_pace_valid: false,
            v61_test: Default::default(),
            default_queue: 0,
            nonempty_queues: 1,
            runnable_queues: usize::from(runnable),
            shared_root_lease: None,
            oversubscription_policy: CoSOversubscriptionPolicy::Proportional,
            oversubscription_guarantee_fraction: 0.0,
            priority_low_min_share_bytes: 0,
            priority_low_reserved_tokens: 0,
            priority_low_last_refill_ns: 0,
            exact_queues_by_rate_ascending: Vec::new(),
        waterfill_pass1_remaining_bytes: 0,
        waterfill_phase2_cursor: 0,
        waterfill_honored_epoch_bits: Vec::new(),
        waterfill_v_min_deferred_bits: Vec::new(),
        waterfill_epochs: 0,
        waterfill_phase1_budget_breaks: 0,
        waterfill_epoch_start_ns: 0,
        waterfill_epoch_wrap_pending: false,
            waterfill_v_min_skipped_epoch: false,
            exact_guarantee_rr: 0,
            nonexact_guarantee_rr: 0,
            #[cfg(test)]
            legacy_guarantee_rr: 0,
            queues: vec![CoSQueueRuntime {
                config: crate::afxdp::types::CoSQueueConfigState {
                    queue_id: 4,
                    priority: 1,
                    transmit_rate_bytes: 1_250_000,
                    guarantee_enabled: true,
                    exact: false,
                    surplus_sharing: false,
                    equal_flow_enforcement: false,
                    flow_fair_eligible: false,
                    shared_exact: false,
                    surplus_weight: 1,
                    buffer_bytes: 32 * 1024,
                codel_target_ns: 0,
                },
                hot: crate::afxdp::types::CoSQueueHotState {
                    surplus_deficit: 512,
                    tokens: 0,
                    last_refill_ns: 0,
                    queued_bytes,
                    runnable,
                    parked,
                    next_wakeup_tick: wake_tick,
                    wheel_level: 0,
                    wheel_slot: 0,
                    items: VecDeque::from([CoSPendingTxItem::Local(test_tx_request(80))]),
                    local_item_count: 1,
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
                    drop_counters,
                    waterfill_counters:
                        crate::afxdp::types::CoSQueueWaterfillCounters::default(),
                    owner_profile: CoSQueueOwnerProfile::new(),
                    sojourn: crate::afxdp::types::CoSQueueSojourn::default(),
                },
                queue_lease_v8: None,
                fill_ledger: None,
            egress_ifindex: 0,
            }],
            queue_indices_by_priority: std::array::from_fn(|_| Vec::new()),
            rr_index_by_priority: [0; COS_PRIORITY_LEVELS],
            timer_wheel: CoSTimerWheelRuntime {
                current_tick: 0,
                level0: std::array::from_fn(|idx| if idx == 3 { vec![0] } else { Vec::new() }),
                level1: std::array::from_fn(|idx| if idx == 1 { vec![0] } else { Vec::new() }),
                scratch: Default::default(),
            },
        };

    // #710 regression pin: worker-level aggregation must sum every
    // drop-reason counter across runtime instances. Use distinct
    // non-zero values per runtime and assert the sum, not a bool,
    // so a silent re-attribution between counters is caught.
    let counters_a = CoSQueueDropCounters {
        admission_flow_share_drops: 3,
        admission_buffer_drops: 1,
        admission_ecn_marked: 37,
        root_token_starvation_parks: 5,
        queue_token_starvation_parks: 7,
        tx_ring_full_submit_stalls: 11,
    };
    let counters_b = CoSQueueDropCounters {
        admission_flow_share_drops: 13,
        admission_buffer_drops: 17,
        admission_ecn_marked: 41,
        root_token_starvation_parks: 19,
        queue_token_starvation_parks: 23,
        tx_ring_full_submit_stalls: 29,
    };

    let mut first = FastMap::default();
    first.insert(80, make_root(1024, true, false, 0, counters_a));
    let mut second = FastMap::default();
    second.insert(80, make_root(2048, false, true, 77, counters_b));

    let statuses = build_worker_cos_statuses_from_maps(
        [(&mut first, None), (&mut second, None)],
        &forwarding,
        0,
    );
    assert_eq!(statuses.len(), 1);
    let iface = &statuses[0];
    assert_eq!(iface.interface_name, "reth0.80");
    assert_eq!(iface.worker_instances, 2);
    assert_eq!(iface.timer_level0_sleepers, 2);
    assert_eq!(iface.timer_level1_sleepers, 2);
    assert_eq!(iface.nonempty_queues, 1);
    assert_eq!(iface.runnable_queues, 1);
    assert_eq!(iface.queues.len(), 1);
    let queue = &iface.queues[0];
    assert_eq!(queue.queue_id, 4);
    assert_eq!(queue.forwarding_class, "bandwidth-10mb");
    // #hb166 T-7: buffer_bytes is a per-queue CONFIG value, identical on
    // every worker-instance — aggregate by MAX, not SUM. Pre-fix this
    // summed to 2 × 32 KB (an N× "stats-that-lie" inflation). RED-on-revert.
    assert_eq!(queue.buffer_bytes, 32 * 1024);
    assert_eq!(queue.queued_packets, 2);
    assert_eq!(queue.queued_bytes, 3072);
    assert_eq!(queue.runnable_instances, 1);
    assert_eq!(queue.parked_instances, 1);
    assert_eq!(queue.next_wakeup_tick, 77);
    assert_eq!(queue.surplus_deficit_bytes, 1024);
    // Drop-reason aggregation across workers — this is the layer
    // that the live bug in #710 review occurred in.
    assert_eq!(queue.admission_flow_share_drops, 3 + 13);
    assert_eq!(queue.admission_buffer_drops, 1 + 17);
    assert_eq!(queue.admission_ecn_marked, 37 + 41);
    assert_eq!(queue.root_token_starvation_parks, 5 + 19);
    assert_eq!(queue.queue_token_starvation_parks, 7 + 23);
    assert_eq!(queue.tx_ring_full_submit_stalls, 11 + 29);
}

#[test]
fn build_worker_cos_statuses_sums_owner_profile_without_breaking_hist_invariant() {
    let mut forwarding = ForwardingState::default();
    forwarding
        .ifindex_to_config_name
        .insert(80, "reth0.80".to_string());
    forwarding.cos.interfaces.insert(
        80,
        CoSInterfaceConfig {
            queue_id_bitmap: [0; 4],
            shaping_rate_bytes: 1_250_000_000,
            burst_bytes: 256 * 1024,
            default_queue: 0,
            dscp_classifier: String::new(),
            ieee8021_classifier: String::new(),
            dscp_queue_by_dscp: [u8::MAX; 64],
            ieee8021_queue_by_pcp: [u8::MAX; 8],
            queue_by_forwarding_class: FastMap::default(),
            queues: vec![CoSQueueConfig {
                queue_id: 4,
                forwarding_class: "iperf-a".to_string(),
                priority: 1,
                transmit_rate_bytes: 1_250_000,
                guarantee_enabled: true,
                exact: true,
                surplus_sharing: false,
                equal_flow_enforcement: false,
                equal_flow_target_policy: EqualFlowTargetPolicy::Slowest,
                surplus_weight: 1,
                buffer_bytes: 32 * 1024,
            codel_target_ns: 0,
            }],
            oversubscription_policy: CoSOversubscriptionPolicy::Proportional,
            oversubscription_guarantee_fraction: 0.0,
            priority_low_min_share_bytes: 0,
            inet_precedence_classifier: String::new(),
            inet_precedence_queue_by_prec: [u8::MAX; 8],
        },
    );

    let make_root = || CoSInterfaceRuntime {
        shaping_rate_bytes: 1_250_000_000,
        burst_bytes: 256 * 1024,
        tokens: 0,
        nonexact_surplus_under_exact_tokens: 0,
        nonexact_surplus_under_exact_last_refill_ns: 0,
        parked_exact_demand: crate::afxdp::types::ExactDemandQueueMask::EMPTY,
        parked_v8_undergrant_demand: crate::afxdp::types::ExactDemandQueueMask::EMPTY,
        exact_consumable: Default::default(),
        exact_work_seen_ns: 0,
        next_root_retry_ns: 0,
        next_root_retry_priority: u8::MAX,
        next_root_retry_head_len: 0,
        nonexact_root_fair_tag: 0,
        nonexact_root_fair_reserved: 0,
        published_nonexact_active_flows: 0,
        nonexact_turn: false,
        v6_epoch: 0,
        v61_byte_credit: 0,
        v61_opp_credit: 0,
        v61_pace_share: 0,
        v6_anchor_ns: 0,
        v6_exact_at_epoch_start: 0,
        v6_turn_sent: 0,
        v6_credit_rem: 0,
        v6_credit_den: 0,
        v6_min_turn_done: false,
        v6_inflight_turn: false,
        v61_opp_rem: 0,
        v61_pace_valid: false,
        v61_test: Default::default(),
        default_queue: 0,
        nonempty_queues: 1,
        runnable_queues: 1,
        shared_root_lease: None,
        oversubscription_policy: CoSOversubscriptionPolicy::Proportional,
        oversubscription_guarantee_fraction: 0.0,
        priority_low_min_share_bytes: 0,
        priority_low_reserved_tokens: 0,
        priority_low_last_refill_ns: 0,
        exact_queues_by_rate_ascending: Vec::new(),
        waterfill_pass1_remaining_bytes: 0,
        waterfill_phase2_cursor: 0,
        waterfill_honored_epoch_bits: Vec::new(),
        waterfill_v_min_deferred_bits: Vec::new(),
        waterfill_epochs: 0,
        waterfill_phase1_budget_breaks: 0,
        waterfill_epoch_start_ns: 0,
        waterfill_epoch_wrap_pending: false,
        waterfill_v_min_skipped_epoch: false,
        exact_guarantee_rr: 0,
        nonexact_guarantee_rr: 0,
        #[cfg(test)]
        legacy_guarantee_rr: 0,
        queues: vec![CoSQueueRuntime {
            config: crate::afxdp::types::CoSQueueConfigState {
                queue_id: 4,
                priority: 1,
                transmit_rate_bytes: 1_250_000,
                guarantee_enabled: true,
                exact: true,
                surplus_sharing: false,
                equal_flow_enforcement: false,
                flow_fair_eligible: false,
                shared_exact: false,
                surplus_weight: 1,
                buffer_bytes: 32 * 1024,
            codel_target_ns: 0,
            },
            hot: crate::afxdp::types::CoSQueueHotState {
                surplus_deficit: 0,
                tokens: 0,
                last_refill_ns: 0,
                queued_bytes: 0,
                runnable: true,
                parked: false,
                next_wakeup_tick: 0,
                wheel_level: 0,
                wheel_slot: 0,
                items: VecDeque::new(),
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
        }],
        queue_indices_by_priority: std::array::from_fn(|_| Vec::new()),
        rr_index_by_priority: [0; COS_PRIORITY_LEVELS],
        timer_wheel: CoSTimerWheelRuntime {
            current_tick: 0,
            level0: std::array::from_fn(|_| Vec::new()),
            level1: std::array::from_fn(|_| Vec::new()),
            scratch: Default::default(),
        },
    };

    let live_a = BindingLiveState::new();
    // binding-scoped fields (unchanged by #751): redirect_acquire
    // histogram, owner_pps, peer_pps, drain_noop_invocations.
    live_a.owner_profile_peer.redirect_acquire_hist[1].store(3, Ordering::Relaxed);
    live_a
        .owner_profile_owner
        .drain_noop_invocations
        .store(1, Ordering::Relaxed);
    live_a
        .owner_profile_owner
        .owner_pps
        .store(100, Ordering::Relaxed);
    live_a
        .owner_profile_peer
        .peer_pps
        .store(40, Ordering::Relaxed);

    let live_b = BindingLiveState::new();
    live_b.owner_profile_peer.redirect_acquire_hist[2].store(13, Ordering::Relaxed);
    live_b
        .owner_profile_owner
        .drain_noop_invocations
        .store(2, Ordering::Relaxed);
    live_b
        .owner_profile_owner
        .owner_pps
        .store(200, Ordering::Relaxed);
    live_b
        .owner_profile_peer
        .peer_pps
        .store(50, Ordering::Relaxed);

    let mut first = FastMap::default();
    first.insert(80, make_root());
    // #751: seed per-queue drain stats directly on the first
    // worker's queue runtime. This is what the TX drain loop
    // writes in production (tx/drain.rs per-queue drain telemetry); tests pin the
    // aggregated value rather than the old binding-wide rollup.
    first.get_mut(&80).unwrap().queues[0]
        .telemetry
        .owner_profile
        .drain_latency_hist[0]
        .store(5, Ordering::Relaxed);
    first.get_mut(&80).unwrap().queues[0]
        .telemetry
        .owner_profile
        .drain_invocations
        .store(5, Ordering::Relaxed);

    let mut second = FastMap::default();
    second.insert(80, make_root());
    second.get_mut(&80).unwrap().queues[0]
        .telemetry
        .owner_profile
        .drain_latency_hist[7]
        .store(11, Ordering::Relaxed);
    second.get_mut(&80).unwrap().queues[0]
        .telemetry
        .owner_profile
        .drain_invocations
        .store(11, Ordering::Relaxed);

    let statuses = build_worker_cos_statuses_from_maps(
        [(&mut first, Some(&live_a)), (&mut second, Some(&live_b))],
        &forwarding,
        0,
    );
    let queue = &statuses[0].queues[0];

    // #751: drain_latency_hist + drain_invocations come from
    // per-queue atomics, summed across workers servicing the
    // same (ifindex, queue_id).
    assert_eq!(queue.drain_latency_hist[0], 5);
    assert_eq!(queue.drain_latency_hist[7], 11);
    assert_eq!(queue.drain_invocations, 16);
    assert_eq!(
        queue.drain_latency_hist.iter().copied().sum::<u64>(),
        queue.drain_invocations,
        "per-queue histogram must stay coherent with invocation count",
    );

    // Binding-scoped fields still attributed to the eligible
    // queue (there's only one in this fixture) and summed
    // across workers.
    assert_eq!(queue.redirect_acquire_hist[1], 3);
    assert_eq!(queue.redirect_acquire_hist[2], 13);
    assert_eq!(queue.drain_noop_invocations, 3);
    assert_eq!(queue.owner_pps, 300);
    assert_eq!(queue.peer_pps, 90);
}

#[test]
fn build_worker_cos_statuses_owner_profile_only_surfaces_on_unambiguous_owner_local_exact_queue() {
    let mut forwarding = ForwardingState::default();
    forwarding
        .ifindex_to_config_name
        .insert(80, "reth0.80".to_string());
    forwarding.cos.interfaces.insert(
        80,
        CoSInterfaceConfig {
            queue_id_bitmap: [0; 4],
            shaping_rate_bytes: 10_000_000_000 / 8,
            burst_bytes: 256 * 1024,
            default_queue: 0,
            dscp_classifier: String::new(),
            ieee8021_classifier: String::new(),
            dscp_queue_by_dscp: [u8::MAX; 64],
            ieee8021_queue_by_pcp: [u8::MAX; 8],
            queue_by_forwarding_class: FastMap::default(),
            queues: vec![
                CoSQueueConfig {
                    queue_id: 0,
                    forwarding_class: "best-effort".to_string(),
                    priority: 1,
                    transmit_rate_bytes: 100_000_000 / 8,
                    guarantee_enabled: true,
                    exact: false,
                    surplus_sharing: false,
                    equal_flow_enforcement: false,
                    equal_flow_target_policy: EqualFlowTargetPolicy::Slowest,
                    surplus_weight: 1,
                    buffer_bytes: 32 * 1024,
                codel_target_ns: 0,
                },
                CoSQueueConfig {
                    queue_id: 4,
                    forwarding_class: "iperf-a".to_string(),
                    priority: 1,
                    transmit_rate_bytes: OWNER_LOCAL_EXACT_RATE,
                    guarantee_enabled: true,
                    exact: true,
                    surplus_sharing: false,
                    equal_flow_enforcement: false,
                    equal_flow_target_policy: EqualFlowTargetPolicy::Slowest,
                    surplus_weight: 1,
                    buffer_bytes: 64 * 1024,
                codel_target_ns: 0,
                },
                CoSQueueConfig {
                    queue_id: 5,
                    forwarding_class: "iperf-b".to_string(),
                    priority: 1,
                    transmit_rate_bytes: SHARED_EXACT_RATE,
                    guarantee_enabled: true,
                    exact: true,
                    surplus_sharing: false,
                    equal_flow_enforcement: false,
                    equal_flow_target_policy: EqualFlowTargetPolicy::Slowest,
                    surplus_weight: 1,
                    buffer_bytes: 128 * 1024,
                codel_target_ns: 0,
                },
            ],
            oversubscription_policy: CoSOversubscriptionPolicy::Proportional,
            oversubscription_guarantee_fraction: 0.0,
            priority_low_min_share_bytes: 0,
            inet_precedence_classifier: String::new(),
            inet_precedence_queue_by_prec: [u8::MAX; 8],
        },
    );

    let root = CoSInterfaceRuntime {
        shaping_rate_bytes: 10_000_000_000 / 8,
        burst_bytes: 256 * 1024,
        tokens: 0,
        nonexact_surplus_under_exact_tokens: 0,
        nonexact_surplus_under_exact_last_refill_ns: 0,
        parked_exact_demand: crate::afxdp::types::ExactDemandQueueMask::EMPTY,
        parked_v8_undergrant_demand: crate::afxdp::types::ExactDemandQueueMask::EMPTY,
        exact_consumable: Default::default(),
        exact_work_seen_ns: 0,
        next_root_retry_ns: 0,
        next_root_retry_priority: u8::MAX,
        next_root_retry_head_len: 0,
        nonexact_root_fair_tag: 0,
        nonexact_root_fair_reserved: 0,
        published_nonexact_active_flows: 0,
        nonexact_turn: false,
        v6_epoch: 0,
        v61_byte_credit: 0,
        v61_opp_credit: 0,
        v61_pace_share: 0,
        v6_anchor_ns: 0,
        v6_exact_at_epoch_start: 0,
        v6_turn_sent: 0,
        v6_credit_rem: 0,
        v6_credit_den: 0,
        v6_min_turn_done: false,
        v6_inflight_turn: false,
        v61_opp_rem: 0,
        v61_pace_valid: false,
        v61_test: Default::default(),
        default_queue: 0,
        nonempty_queues: 0,
        runnable_queues: 0,
        shared_root_lease: None,
        oversubscription_policy: CoSOversubscriptionPolicy::Proportional,
        oversubscription_guarantee_fraction: 0.0,
        priority_low_min_share_bytes: 0,
        priority_low_reserved_tokens: 0,
        priority_low_last_refill_ns: 0,
        exact_queues_by_rate_ascending: Vec::new(),
        waterfill_pass1_remaining_bytes: 0,
        waterfill_phase2_cursor: 0,
        waterfill_honored_epoch_bits: Vec::new(),
        waterfill_v_min_deferred_bits: Vec::new(),
        waterfill_epochs: 0,
        waterfill_phase1_budget_breaks: 0,
        waterfill_epoch_start_ns: 0,
        waterfill_epoch_wrap_pending: false,
        waterfill_v_min_skipped_epoch: false,
        exact_guarantee_rr: 0,
        nonexact_guarantee_rr: 0,
        #[cfg(test)]
        legacy_guarantee_rr: 0,
        queues: vec![
            CoSQueueRuntime {
                config: crate::afxdp::types::CoSQueueConfigState {
                    queue_id: 0,
                    priority: 1,
                    transmit_rate_bytes: 100_000_000 / 8,
                    guarantee_enabled: true,
                    exact: false,
                    surplus_sharing: false,
                    equal_flow_enforcement: false,
                    flow_fair_eligible: false,
                    shared_exact: false,
                    surplus_weight: 1,
                    buffer_bytes: 32 * 1024,
                codel_target_ns: 0,
                },
                hot: crate::afxdp::types::CoSQueueHotState {
                    surplus_deficit: 0,
                    tokens: 0,
                    last_refill_ns: 0,
                    queued_bytes: 0,
                    runnable: false,
                    parked: false,
                    next_wakeup_tick: 0,
                    wheel_level: 0,
                    wheel_slot: 0,
                    items: VecDeque::new(),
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
            },
            CoSQueueRuntime {
                config: crate::afxdp::types::CoSQueueConfigState {
                    queue_id: 4,
                    priority: 1,
                    transmit_rate_bytes: OWNER_LOCAL_EXACT_RATE,
                    guarantee_enabled: true,
                    exact: true,
                    surplus_sharing: false,
                    equal_flow_enforcement: false,
                    flow_fair_eligible: false,
                    shared_exact: false,
                    surplus_weight: 1,
                    buffer_bytes: 64 * 1024,
                codel_target_ns: 0,
                },
                hot: crate::afxdp::types::CoSQueueHotState {
                    surplus_deficit: 0,
                    tokens: 0,
                    last_refill_ns: 0,
                    queued_bytes: 0,
                    runnable: false,
                    parked: false,
                    next_wakeup_tick: 0,
                    wheel_level: 0,
                    wheel_slot: 0,
                    items: VecDeque::new(),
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
            },
            CoSQueueRuntime {
                config: crate::afxdp::types::CoSQueueConfigState {
                    queue_id: 5,
                    priority: 1,
                    transmit_rate_bytes: SHARED_EXACT_RATE,
                    guarantee_enabled: true,
                    exact: true,
                    surplus_sharing: false,
                    equal_flow_enforcement: false,
                    flow_fair_eligible: false,
                    shared_exact: false,
                    surplus_weight: 1,
                    buffer_bytes: 128 * 1024,
                codel_target_ns: 0,
                },
                hot: crate::afxdp::types::CoSQueueHotState {
                    surplus_deficit: 0,
                    tokens: 0,
                    last_refill_ns: 0,
                    queued_bytes: 0,
                    runnable: false,
                    parked: false,
                    next_wakeup_tick: 0,
                    wheel_level: 0,
                    wheel_slot: 0,
                    items: VecDeque::new(),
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
            },
        ],
        queue_indices_by_priority: std::array::from_fn(|_| Vec::new()),
        rr_index_by_priority: [0; COS_PRIORITY_LEVELS],
        timer_wheel: CoSTimerWheelRuntime {
            current_tick: 0,
            level0: std::array::from_fn(|_| Vec::new()),
            level1: std::array::from_fn(|_| Vec::new()),
            scratch: Default::default(),
        },
    };

    let live = BindingLiveState::new();
    // Binding-scoped fields (unchanged by #751).
    live.owner_profile_owner
        .drain_noop_invocations
        .store(1, Ordering::Relaxed);
    live.owner_profile_peer.redirect_acquire_hist[4].store(7, Ordering::Relaxed);
    live.owner_profile_owner
        .owner_pps
        .store(123, Ordering::Relaxed);
    live.owner_profile_peer
        .peer_pps
        .store(45, Ordering::Relaxed);

    let mut cos_map = FastMap::default();
    cos_map.insert(80, root);
    // #751: seed per-queue drain stats on queue_id=4 only
    // (the owner-local exact queue in this fixture).
    {
        let runtime = cos_map.get_mut(&80).unwrap();
        let q4 = runtime
            .queues
            .iter_mut()
            .find(|q| q.queue_id() == 4)
            .unwrap();
        q4.telemetry.owner_profile.drain_latency_hist[2].store(9, Ordering::Relaxed);
        q4.telemetry
            .owner_profile
            .drain_invocations
            .store(9, Ordering::Relaxed);
    }

    let statuses =
        build_worker_cos_statuses_from_maps([(&mut cos_map, Some(&live))], &forwarding, 0);
    let queues = &statuses[0].queues;
    let q0 = queues.iter().find(|q| q.queue_id == 0).unwrap();
    let q4 = queues.iter().find(|q| q.queue_id == 4).unwrap();
    let q5 = queues.iter().find(|q| q.queue_id == 5).unwrap();

    // q0 is non-exact: no per-queue drain stats seeded and not
    // the eligible row for binding-scoped fields.
    assert_eq!(q0.drain_invocations, 0);
    assert_eq!(q0.owner_pps, 0);

    // q4 is the owner-local exact queue: it gets BOTH its own
    // per-queue drain stats (seeded on the runtime) AND the
    // binding-scoped fields (redirect_acquire, owner_pps,
    // peer_pps, drain_noop) because it's the unambiguous row.
    assert_eq!(q4.drain_latency_hist[2], 9);
    assert_eq!(q4.drain_invocations, 9);
    assert_eq!(q4.redirect_acquire_hist[4], 7);
    assert_eq!(q4.owner_pps, 123);
    assert_eq!(q4.peer_pps, 45);
    assert_eq!(q4.drain_noop_invocations, 1);

    // q5 is shared-exact (via SHARED_EXACT_RATE fixture): no
    // per-queue drain stats seeded, and it's not the eligible
    // row for binding-scoped fields.
    assert_eq!(q5.drain_invocations, 0);
    assert_eq!(q5.owner_pps, 0);
}

#[test]
fn build_worker_cos_statuses_owner_profile_stays_zero_for_ambiguous_multi_exact_binding() {
    let mut forwarding = ForwardingState::default();
    forwarding
        .ifindex_to_config_name
        .insert(80, "reth0.80".to_string());
    forwarding.cos.interfaces.insert(
        80,
        CoSInterfaceConfig {
            queue_id_bitmap: [0; 4],
            shaping_rate_bytes: 10_000_000_000 / 8,
            burst_bytes: 256 * 1024,
            default_queue: 4,
            dscp_classifier: String::new(),
            ieee8021_classifier: String::new(),
            dscp_queue_by_dscp: [u8::MAX; 64],
            ieee8021_queue_by_pcp: [u8::MAX; 8],
            queue_by_forwarding_class: FastMap::default(),
            queues: vec![
                CoSQueueConfig {
                    queue_id: 4,
                    forwarding_class: "iperf-a".to_string(),
                    priority: 1,
                    transmit_rate_bytes: OWNER_LOCAL_EXACT_RATE,
                    guarantee_enabled: true,
                    exact: true,
                    surplus_sharing: false,
                    equal_flow_enforcement: false,
                    equal_flow_target_policy: EqualFlowTargetPolicy::Slowest,
                    surplus_weight: 1,
                    buffer_bytes: 64 * 1024,
                codel_target_ns: 0,
                },
                CoSQueueConfig {
                    queue_id: 6,
                    forwarding_class: "iperf-c".to_string(),
                    priority: 1,
                    // Also owner-local-exact — any rate < boundary works;
                    // differ from queue 4 only for readability.
                    transmit_rate_bytes: OWNER_LOCAL_EXACT_RATE / 2,
                    guarantee_enabled: true,
                    exact: true,
                    surplus_sharing: false,
                    equal_flow_enforcement: false,
                    equal_flow_target_policy: EqualFlowTargetPolicy::Slowest,
                    surplus_weight: 1,
                    buffer_bytes: 64 * 1024,
                codel_target_ns: 0,
                },
            ],
            oversubscription_policy: CoSOversubscriptionPolicy::Proportional,
            oversubscription_guarantee_fraction: 0.0,
            priority_low_min_share_bytes: 0,
            inet_precedence_classifier: String::new(),
            inet_precedence_queue_by_prec: [u8::MAX; 8],
        },
    );

    let root = CoSInterfaceRuntime {
        shaping_rate_bytes: 10_000_000_000 / 8,
        burst_bytes: 256 * 1024,
        tokens: 0,
        nonexact_surplus_under_exact_tokens: 0,
        nonexact_surplus_under_exact_last_refill_ns: 0,
        parked_exact_demand: crate::afxdp::types::ExactDemandQueueMask::EMPTY,
        parked_v8_undergrant_demand: crate::afxdp::types::ExactDemandQueueMask::EMPTY,
        exact_consumable: Default::default(),
        exact_work_seen_ns: 0,
        next_root_retry_ns: 0,
        next_root_retry_priority: u8::MAX,
        next_root_retry_head_len: 0,
        nonexact_root_fair_tag: 0,
        nonexact_root_fair_reserved: 0,
        published_nonexact_active_flows: 0,
        nonexact_turn: false,
        v6_epoch: 0,
        v61_byte_credit: 0,
        v61_opp_credit: 0,
        v61_pace_share: 0,
        v6_anchor_ns: 0,
        v6_exact_at_epoch_start: 0,
        v6_turn_sent: 0,
        v6_credit_rem: 0,
        v6_credit_den: 0,
        v6_min_turn_done: false,
        v6_inflight_turn: false,
        v61_opp_rem: 0,
        v61_pace_valid: false,
        v61_test: Default::default(),
        default_queue: 4,
        nonempty_queues: 0,
        runnable_queues: 0,
        shared_root_lease: None,
        oversubscription_policy: CoSOversubscriptionPolicy::Proportional,
        oversubscription_guarantee_fraction: 0.0,
        priority_low_min_share_bytes: 0,
        priority_low_reserved_tokens: 0,
        priority_low_last_refill_ns: 0,
        exact_queues_by_rate_ascending: Vec::new(),
        waterfill_pass1_remaining_bytes: 0,
        waterfill_phase2_cursor: 0,
        waterfill_honored_epoch_bits: Vec::new(),
        waterfill_v_min_deferred_bits: Vec::new(),
        waterfill_epochs: 0,
        waterfill_phase1_budget_breaks: 0,
        waterfill_epoch_start_ns: 0,
        waterfill_epoch_wrap_pending: false,
        waterfill_v_min_skipped_epoch: false,
        exact_guarantee_rr: 0,
        nonexact_guarantee_rr: 0,
        #[cfg(test)]
        legacy_guarantee_rr: 0,
        queues: vec![
            CoSQueueRuntime {
                config: crate::afxdp::types::CoSQueueConfigState {
                    queue_id: 4,
                    priority: 1,
                    transmit_rate_bytes: OWNER_LOCAL_EXACT_RATE,
                    guarantee_enabled: true,
                    exact: true,
                    surplus_sharing: false,
                    equal_flow_enforcement: false,
                    flow_fair_eligible: false,
                    shared_exact: false,
                    surplus_weight: 1,
                    buffer_bytes: 64 * 1024,
                codel_target_ns: 0,
                },
                hot: crate::afxdp::types::CoSQueueHotState {
                    surplus_deficit: 0,
                    tokens: 0,
                    last_refill_ns: 0,
                    queued_bytes: 0,
                    runnable: false,
                    parked: false,
                    next_wakeup_tick: 0,
                    wheel_level: 0,
                    wheel_slot: 0,
                    items: VecDeque::new(),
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
            },
            CoSQueueRuntime {
                config: crate::afxdp::types::CoSQueueConfigState {
                    queue_id: 6,
                    priority: 1,
                    transmit_rate_bytes: OWNER_LOCAL_EXACT_RATE / 2,
                    guarantee_enabled: true,
                    exact: true,
                    surplus_sharing: false,
                    equal_flow_enforcement: false,
                    flow_fair_eligible: false,
                    shared_exact: false,
                    surplus_weight: 1,
                    buffer_bytes: 64 * 1024,
                codel_target_ns: 0,
                },
                hot: crate::afxdp::types::CoSQueueHotState {
                    surplus_deficit: 0,
                    tokens: 0,
                    last_refill_ns: 0,
                    queued_bytes: 0,
                    runnable: false,
                    parked: false,
                    next_wakeup_tick: 0,
                    wheel_level: 0,
                    wheel_slot: 0,
                    items: VecDeque::new(),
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
            },
        ],
        queue_indices_by_priority: std::array::from_fn(|_| Vec::new()),
        rr_index_by_priority: [0; COS_PRIORITY_LEVELS],
        timer_wheel: CoSTimerWheelRuntime {
            current_tick: 0,
            level0: std::array::from_fn(|_| Vec::new()),
            level1: std::array::from_fn(|_| Vec::new()),
            scratch: Default::default(),
        },
    };

    let live = BindingLiveState::new();
    live.owner_profile_owner.drain_latency_hist[1].store(5, Ordering::Relaxed);
    live.owner_profile_owner
        .drain_invocations
        .store(5, Ordering::Relaxed);
    live.owner_profile_owner
        .owner_pps
        .store(77, Ordering::Relaxed);

    let mut cos_map = FastMap::default();
    cos_map.insert(80, root);

    let statuses =
        build_worker_cos_statuses_from_maps([(&mut cos_map, Some(&live))], &forwarding, 0);
    for queue in &statuses[0].queues {
        assert_eq!(
            queue.drain_invocations, 0,
            "ambiguous binding-scoped profile must stay zero on queue {}",
            queue.queue_id
        );
        assert!(queue.drain_latency_hist.is_empty());
        assert_eq!(queue.owner_pps, 0);
    }
}

/// #753 Copilot review: the first revision of the export gate scoped
/// uniqueness per-interface, which missed the case where a binding
/// drains multiple interfaces each with exactly one owner-local
/// exact queue — the binding-level attribution is still ambiguous,
/// but the per-interface gate would stamp the same snapshot onto
/// both queue rows. This test drives that exact shape (two
/// interfaces, one owner-local exact queue each, same binding) and
/// asserts every queue stays zero.
#[test]
fn build_worker_cos_statuses_owner_profile_stays_zero_for_ambiguous_multi_interface_binding() {
    let mut forwarding = ForwardingState::default();
    forwarding
        .ifindex_to_config_name
        .insert(80, "reth0.80".to_string());
    forwarding
        .ifindex_to_config_name
        .insert(81, "reth0.81".to_string());

    // Two interfaces on the same binding, each carrying one
    // owner-local exact queue. Each interface on its own would
    // satisfy the old per-interface gate (single owner-local
    // exact). Together they're ambiguous at the binding level.
    let make_iface_config = || CoSInterfaceConfig {
        queue_id_bitmap: [0; 4],
        shaping_rate_bytes: SHARED_EXACT_RATE,
        burst_bytes: 256 * 1024,
        default_queue: 4,
        dscp_classifier: String::new(),
        ieee8021_classifier: String::new(),
        dscp_queue_by_dscp: [u8::MAX; 64],
        ieee8021_queue_by_pcp: [u8::MAX; 8],
        queue_by_forwarding_class: FastMap::default(),
        queues: vec![CoSQueueConfig {
            queue_id: 4,
            forwarding_class: "iperf-a".to_string(),
            priority: 1,
            transmit_rate_bytes: OWNER_LOCAL_EXACT_RATE,
            guarantee_enabled: true,
            exact: true,
            surplus_sharing: false,
            equal_flow_enforcement: false,
            equal_flow_target_policy: EqualFlowTargetPolicy::Slowest,
            surplus_weight: 1,
            buffer_bytes: 64 * 1024,
        codel_target_ns: 0,
        }],
        oversubscription_policy: CoSOversubscriptionPolicy::Proportional,
        oversubscription_guarantee_fraction: 0.0,
        priority_low_min_share_bytes: 0,
        inet_precedence_classifier: String::new(),
        inet_precedence_queue_by_prec: [u8::MAX; 8],
    };
    forwarding.cos.interfaces.insert(80, make_iface_config());
    forwarding.cos.interfaces.insert(81, make_iface_config());

    let make_runtime = || CoSInterfaceRuntime {
        shaping_rate_bytes: SHARED_EXACT_RATE,
        burst_bytes: 256 * 1024,
        tokens: 0,
        nonexact_surplus_under_exact_tokens: 0,
        nonexact_surplus_under_exact_last_refill_ns: 0,
        parked_exact_demand: crate::afxdp::types::ExactDemandQueueMask::EMPTY,
        parked_v8_undergrant_demand: crate::afxdp::types::ExactDemandQueueMask::EMPTY,
        exact_consumable: Default::default(),
        exact_work_seen_ns: 0,
        next_root_retry_ns: 0,
        next_root_retry_priority: u8::MAX,
        next_root_retry_head_len: 0,
        nonexact_root_fair_tag: 0,
        nonexact_root_fair_reserved: 0,
        published_nonexact_active_flows: 0,
        nonexact_turn: false,
        v6_epoch: 0,
        v61_byte_credit: 0,
        v61_opp_credit: 0,
        v61_pace_share: 0,
        v6_anchor_ns: 0,
        v6_exact_at_epoch_start: 0,
        v6_turn_sent: 0,
        v6_credit_rem: 0,
        v6_credit_den: 0,
        v6_min_turn_done: false,
        v6_inflight_turn: false,
        v61_opp_rem: 0,
        v61_pace_valid: false,
        v61_test: Default::default(),
        default_queue: 4,
        nonempty_queues: 0,
        runnable_queues: 0,
        shared_root_lease: None,
        oversubscription_policy: CoSOversubscriptionPolicy::Proportional,
        oversubscription_guarantee_fraction: 0.0,
        priority_low_min_share_bytes: 0,
        priority_low_reserved_tokens: 0,
        priority_low_last_refill_ns: 0,
        exact_queues_by_rate_ascending: Vec::new(),
        waterfill_pass1_remaining_bytes: 0,
        waterfill_phase2_cursor: 0,
        waterfill_honored_epoch_bits: Vec::new(),
        waterfill_v_min_deferred_bits: Vec::new(),
        waterfill_epochs: 0,
        waterfill_phase1_budget_breaks: 0,
        waterfill_epoch_start_ns: 0,
        waterfill_epoch_wrap_pending: false,
        waterfill_v_min_skipped_epoch: false,
        exact_guarantee_rr: 0,
        nonexact_guarantee_rr: 0,
        #[cfg(test)]
        legacy_guarantee_rr: 0,
        queues: vec![CoSQueueRuntime {
            config: crate::afxdp::types::CoSQueueConfigState {
                queue_id: 4,
                priority: 1,
                transmit_rate_bytes: OWNER_LOCAL_EXACT_RATE,
                guarantee_enabled: true,
                exact: true,
                surplus_sharing: false,
                equal_flow_enforcement: false,
                flow_fair_eligible: false,
                shared_exact: false,
                surplus_weight: 1,
                buffer_bytes: 64 * 1024,
            codel_target_ns: 0,
            },
            hot: crate::afxdp::types::CoSQueueHotState {
                surplus_deficit: 0,
                tokens: 0,
                last_refill_ns: 0,
                queued_bytes: 0,
                runnable: false,
                parked: false,
                next_wakeup_tick: 0,
                wheel_level: 0,
                wheel_slot: 0,
                items: VecDeque::new(),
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
        }],
        queue_indices_by_priority: std::array::from_fn(|_| Vec::new()),
        rr_index_by_priority: [0; COS_PRIORITY_LEVELS],
        timer_wheel: CoSTimerWheelRuntime {
            current_tick: 0,
            level0: std::array::from_fn(|_| Vec::new()),
            level1: std::array::from_fn(|_| Vec::new()),
            scratch: Default::default(),
        },
    };

    let live = BindingLiveState::new();
    live.owner_profile_owner.drain_latency_hist[2].store(11, Ordering::Relaxed);
    live.owner_profile_owner
        .drain_invocations
        .store(11, Ordering::Relaxed);
    live.owner_profile_owner
        .owner_pps
        .store(222, Ordering::Relaxed);
    live.owner_profile_peer
        .peer_pps
        .store(88, Ordering::Relaxed);

    let mut cos_map = FastMap::default();
    cos_map.insert(80, make_runtime());
    cos_map.insert(81, make_runtime());

    let statuses =
        build_worker_cos_statuses_from_maps([(&mut cos_map, Some(&live))], &forwarding, 0);
    assert_eq!(statuses.len(), 2, "both interfaces should appear in output");
    for iface in &statuses {
        for queue in &iface.queues {
            assert_eq!(
                queue.drain_invocations, 0,
                "binding drains multiple interfaces with owner-local exact queues \
                 — attribution is ambiguous at the binding level, export must stay \
                 zero on {}:{}",
                iface.interface_name, queue.queue_id,
            );
            assert!(queue.drain_latency_hist.is_empty());
            assert_eq!(queue.owner_pps, 0);
            assert_eq!(queue.peer_pps, 0);
        }
    }

    // Counter-factual: the pre-#753-Copilot-review per-interface
    // gate would have returned `Some(4)` for each interface
    // independently and stamped the snapshot onto both queue rows.
    // Pinning the NEW behaviour: the binding-wide scan returns
    // None because the eligible slot gets .replace()'d on the
    // second interface's queue 4.
    let row = unique_owner_profile_row(&cos_map, &forwarding);
    assert!(
        row.is_none(),
        "unique_owner_profile_row must return None when the binding has \
         multiple owner-local exact queues across interfaces; got {:?}",
        row
    );
}

/// #751 / #732: per-queue drain telemetry.
///
/// Pre-#751 (symptom of #732): the same drain_latency_hist /
/// drain_invocations read from BindingLiveState and stamped under
/// every queue row of a multi-queue binding. The on-wire status
/// repeated identical values on each queue even when the owner
/// worker was draining two queues with wildly different latency
/// profiles — e.g. a low-rate "iperf-a" queue with ~8 µs drains
/// and a high-rate "iperf-b" queue with ~1 µs drains collapsed
/// into a single flat shape.
///
/// Post-#751: each queue carries its own per-queue atomics
/// (CoSQueueRuntime::owner_profile). The snapshot reads from the
/// queue itself; distinct queues report distinct distributions.
///
/// This test pins that behaviour by seeding two owner-local
/// exact queues on the same binding with disjoint latency
/// histograms (non-overlapping bucket sets) and invocation
/// counts, running the snapshot path, and asserting the two
/// on-wire queue rows carry different values. The counter-factual
/// pre-#751 behaviour (both queues showing the same profile)
/// would fail the disjoint-bucket assertion loudly.
#[test]
fn build_worker_cos_statuses_surfaces_distinct_per_queue_drain_telemetry() {
    let mut forwarding = ForwardingState::default();
    forwarding
        .ifindex_to_config_name
        .insert(80, "reth0.80".to_string());
    forwarding.cos.interfaces.insert(
        80,
        CoSInterfaceConfig {
            queue_id_bitmap: [0; 4],
            shaping_rate_bytes: 10_000_000_000 / 8,
            burst_bytes: 256 * 1024,
            default_queue: 0,
            dscp_classifier: String::new(),
            ieee8021_classifier: String::new(),
            dscp_queue_by_dscp: [u8::MAX; 64],
            ieee8021_queue_by_pcp: [u8::MAX; 8],
            queue_by_forwarding_class: FastMap::default(),
            queues: vec![
                CoSQueueConfig {
                    queue_id: 4,
                    forwarding_class: "iperf-a".into(),
                    priority: 1,
                    transmit_rate_bytes: OWNER_LOCAL_EXACT_RATE,
                    guarantee_enabled: true,
                    exact: true,
                    surplus_sharing: false,
                    equal_flow_enforcement: false,
                    equal_flow_target_policy: EqualFlowTargetPolicy::Slowest,
                    surplus_weight: 1,
                    buffer_bytes: 64 * 1024,
                codel_target_ns: 0,
                },
                CoSQueueConfig {
                    queue_id: 6,
                    forwarding_class: "iperf-c".into(),
                    priority: 1,
                    // Also owner-local-exact — same shape as the
                    // ambiguous-multi-exact fixture above.
                    transmit_rate_bytes: OWNER_LOCAL_EXACT_RATE / 2,
                    guarantee_enabled: true,
                    exact: true,
                    surplus_sharing: false,
                    equal_flow_enforcement: false,
                    equal_flow_target_policy: EqualFlowTargetPolicy::Slowest,
                    surplus_weight: 1,
                    buffer_bytes: 64 * 1024,
                codel_target_ns: 0,
                },
            ],
            oversubscription_policy: CoSOversubscriptionPolicy::Proportional,
            oversubscription_guarantee_fraction: 0.0,
            priority_low_min_share_bytes: 0,
            inet_precedence_classifier: String::new(),
            inet_precedence_queue_by_prec: [u8::MAX; 8],
        },
    );

    let mut root = CoSInterfaceRuntime {
        shaping_rate_bytes: 10_000_000_000 / 8,
        burst_bytes: 256 * 1024,
        tokens: 0,
        nonexact_surplus_under_exact_tokens: 0,
        nonexact_surplus_under_exact_last_refill_ns: 0,
        parked_exact_demand: crate::afxdp::types::ExactDemandQueueMask::EMPTY,
        parked_v8_undergrant_demand: crate::afxdp::types::ExactDemandQueueMask::EMPTY,
        exact_consumable: Default::default(),
        exact_work_seen_ns: 0,
        next_root_retry_ns: 0,
        next_root_retry_priority: u8::MAX,
        next_root_retry_head_len: 0,
        nonexact_root_fair_tag: 0,
        nonexact_root_fair_reserved: 0,
        published_nonexact_active_flows: 0,
        nonexact_turn: false,
        v6_epoch: 0,
        v61_byte_credit: 0,
        v61_opp_credit: 0,
        v61_pace_share: 0,
        v6_anchor_ns: 0,
        v6_exact_at_epoch_start: 0,
        v6_turn_sent: 0,
        v6_credit_rem: 0,
        v6_credit_den: 0,
        v6_min_turn_done: false,
        v6_inflight_turn: false,
        v61_opp_rem: 0,
        v61_pace_valid: false,
        v61_test: Default::default(),
        default_queue: 0,
        nonempty_queues: 0,
        runnable_queues: 0,
        shared_root_lease: None,
        oversubscription_policy: CoSOversubscriptionPolicy::Proportional,
        oversubscription_guarantee_fraction: 0.0,
        priority_low_min_share_bytes: 0,
        priority_low_reserved_tokens: 0,
        priority_low_last_refill_ns: 0,
        exact_queues_by_rate_ascending: Vec::new(),
        waterfill_pass1_remaining_bytes: 0,
        waterfill_phase2_cursor: 0,
        waterfill_honored_epoch_bits: Vec::new(),
        waterfill_v_min_deferred_bits: Vec::new(),
        waterfill_epochs: 0,
        waterfill_phase1_budget_breaks: 0,
        waterfill_epoch_start_ns: 0,
        waterfill_epoch_wrap_pending: false,
        waterfill_v_min_skipped_epoch: false,
        exact_guarantee_rr: 0,
        nonexact_guarantee_rr: 0,
        #[cfg(test)]
        legacy_guarantee_rr: 0,
        queues: vec![
            CoSQueueRuntime {
                config: crate::afxdp::types::CoSQueueConfigState {
                    queue_id: 4,
                    priority: 1,
                    transmit_rate_bytes: OWNER_LOCAL_EXACT_RATE,
                    guarantee_enabled: true,
                    exact: true,
                    surplus_sharing: false,
                    equal_flow_enforcement: false,
                    flow_fair_eligible: false,
                    shared_exact: false,
                    surplus_weight: 1,
                    buffer_bytes: 64 * 1024,
                codel_target_ns: 0,
                },
                hot: crate::afxdp::types::CoSQueueHotState {
                    surplus_deficit: 0,
                    tokens: 0,
                    last_refill_ns: 0,
                    queued_bytes: 0,
                    runnable: false,
                    parked: false,
                    next_wakeup_tick: 0,
                    wheel_level: 0,
                    wheel_slot: 0,
                    items: VecDeque::new(),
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
            },
            CoSQueueRuntime {
                config: crate::afxdp::types::CoSQueueConfigState {
                    queue_id: 6,
                    priority: 1,
                    transmit_rate_bytes: OWNER_LOCAL_EXACT_RATE / 2,
                    guarantee_enabled: true,
                    exact: true,
                    surplus_sharing: false,
                    equal_flow_enforcement: false,
                    flow_fair_eligible: false,
                    shared_exact: false,
                    surplus_weight: 1,
                    buffer_bytes: 64 * 1024,
                codel_target_ns: 0,
                },
                hot: crate::afxdp::types::CoSQueueHotState {
                    surplus_deficit: 0,
                    tokens: 0,
                    last_refill_ns: 0,
                    queued_bytes: 0,
                    runnable: false,
                    parked: false,
                    next_wakeup_tick: 0,
                    wheel_level: 0,
                    wheel_slot: 0,
                    items: VecDeque::new(),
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
            },
        ],
        queue_indices_by_priority: std::array::from_fn(|_| Vec::new()),
        rr_index_by_priority: [0; COS_PRIORITY_LEVELS],
        timer_wheel: CoSTimerWheelRuntime {
            current_tick: 0,
            level0: std::array::from_fn(|_| Vec::new()),
            level1: std::array::from_fn(|_| Vec::new()),
            scratch: Default::default(),
        },
    };

    // Queue 4: "slow drain" profile — landings in high bucket.
    {
        let q = root.queues.iter_mut().find(|q| q.queue_id() == 4).unwrap();
        q.telemetry.owner_profile.drain_latency_hist[12].store(7, Ordering::Relaxed);
        q.telemetry
            .owner_profile
            .drain_invocations
            .store(7, Ordering::Relaxed);
    }
    // Queue 6: "fast drain" profile — landings in low bucket.
    // Disjoint from queue 4's bucket so a regression that collapses
    // to a single profile fails the per-queue distinctness check.
    {
        let q = root.queues.iter_mut().find(|q| q.queue_id() == 6).unwrap();
        q.telemetry.owner_profile.drain_latency_hist[2].store(23, Ordering::Relaxed);
        q.telemetry
            .owner_profile
            .drain_invocations
            .store(23, Ordering::Relaxed);
    }

    // Binding-scoped fields: ambiguous shape (two owner-local
    // exact queues), so these stay at zero on all queues
    // regardless of what we seed — the test does NOT seed
    // BindingLiveState to make that invariant explicit.
    let live = BindingLiveState::new();
    let mut cos_map = FastMap::default();
    cos_map.insert(80, root);

    let statuses =
        build_worker_cos_statuses_from_maps([(&mut cos_map, Some(&live))], &forwarding, 0);
    let queues = &statuses[0].queues;
    let q4 = queues.iter().find(|q| q.queue_id == 4).unwrap();
    let q6 = queues.iter().find(|q| q.queue_id == 6).unwrap();

    // Per-queue distinctness.
    assert_eq!(q4.drain_invocations, 7);
    assert_eq!(q4.drain_latency_hist[12], 7);
    assert_eq!(q4.drain_latency_hist[2], 0);

    assert_eq!(q6.drain_invocations, 23);
    assert_eq!(q6.drain_latency_hist[2], 23);
    assert_eq!(q6.drain_latency_hist[12], 0);

    // Counter-factual: if the snapshot collapsed both queues to
    // a shared profile (the pre-#751 / #732 behaviour), q4 would
    // carry q6's bucket[2] count and vice versa. Assert both
    // hists are disjoint in their non-zero buckets.
    assert!(
        q4.drain_latency_hist[12] > 0
            && q4.drain_latency_hist[2] == 0
            && q6.drain_latency_hist[2] > 0
            && q6.drain_latency_hist[12] == 0,
        "queues must surface their own per-queue hist, not share a \
         binding-wide rollup (pre-#751 regression)",
    );

    // Binding-scoped fields stay at zero on ambiguous shapes.
    assert_eq!(q4.owner_pps, 0);
    assert_eq!(q6.owner_pps, 0);
    assert_eq!(q4.peer_pps, 0);
    assert_eq!(q6.peer_pps, 0);
    assert_eq!(q4.drain_noop_invocations, 0);
    assert_eq!(q6.drain_noop_invocations, 0);
}

#[test]
fn build_worker_cos_owner_live_by_tx_ifindex_prefers_first_binding_per_tx_ifindex() {
    let live_a = Arc::new(BindingLiveState::new());
    let live_b = Arc::new(BindingLiveState::new());
    let live_c = Arc::new(BindingLiveState::new());
    let owners = build_worker_cos_owner_live_by_tx_ifindex([
        (12, live_a.clone()),
        (12, live_b.clone()),
        (13, live_c.clone()),
    ]);

    assert!(Arc::ptr_eq(owners.get(&12).unwrap(), &live_a));
    assert!(Arc::ptr_eq(owners.get(&13).unwrap(), &live_c));
}

#[test]
fn build_worker_cos_fast_interfaces_flattens_owner_and_lease_state() {
    let mut forwarding = ForwardingState::default();
    forwarding.cos.interfaces.insert(
        80,
        CoSInterfaceConfig {
            queue_id_bitmap: [0; 4],
            shaping_rate_bytes: 25_000_000_000 / 8,
            burst_bytes: 256 * 1024,
            default_queue: 5,
            dscp_classifier: String::new(),
            ieee8021_classifier: String::new(),
            dscp_queue_by_dscp: [u8::MAX; 64],
            ieee8021_queue_by_pcp: [u8::MAX; 8],
            queue_by_forwarding_class: FastMap::default(),
            queues: vec![
                CoSQueueConfig {
                    queue_id: 4,
                    forwarding_class: "best-effort".into(),
                    priority: 5,
                    transmit_rate_bytes: 1_000_000_000 / 8,
                    guarantee_enabled: true,
                    exact: false,
                    surplus_sharing: false,
                    equal_flow_enforcement: false,
                    equal_flow_target_policy: EqualFlowTargetPolicy::Slowest,
                    surplus_weight: 1,
                    buffer_bytes: 64 * 1024,
                codel_target_ns: 0,
                },
                CoSQueueConfig {
                    queue_id: 5,
                    forwarding_class: "iperf-b".into(),
                    priority: 5,
                    transmit_rate_bytes: 10_000_000_000 / 8,
                    guarantee_enabled: true,
                    exact: true,
                    surplus_sharing: false,
                    equal_flow_enforcement: false,
                    equal_flow_target_policy: EqualFlowTargetPolicy::Slowest,
                    surplus_weight: 1,
                    buffer_bytes: 128 * 1024,
                codel_target_ns: 0,
                },
            ],
            oversubscription_policy: CoSOversubscriptionPolicy::Proportional,
            oversubscription_guarantee_fraction: 0.0,
            priority_low_min_share_bytes: 0,
            inet_precedence_classifier: String::new(),
            inet_precedence_queue_by_prec: [u8::MAX; 8],
        },
    );
    forwarding.egress.insert(
        80,
        EgressInterface {
            bind_ifindex: 12,
            vlan_id: 80,
            mtu: 1500,
            src_mac: [0; 6],
            zone_id: TEST_WAN_ZONE_ID,
            redundancy_group: 0,
            primary_v4: None,
            primary_v6: None,
        },
    );

    let tx_owner_live = Arc::new(BindingLiveState::new());
    let queue_owner_live = Arc::new(BindingLiveState::new());
    let root_lease = Arc::new(SharedCoSRootLease::new(25_000_000_000 / 8, 256 * 1024, 4));
    let queue_lease = Arc::new(SharedCoSQueueLease::new(10_000_000_000 / 8, 128 * 1024, 4));

    let tx_owner_live_by_tx_ifindex = FastMap::from_iter([(12, tx_owner_live.clone())]);
    let owner_worker_by_queue = BTreeMap::from([((80, 5), 7)]);
    let owner_live_by_queue = BTreeMap::from([((80, 5), queue_owner_live.clone())]);
    let shared_root_leases = BTreeMap::from([(80, root_lease.clone())]);
    let shared_queue_leases = BTreeMap::from([((80, 5), queue_lease.clone())]);

    let fast = build_worker_cos_fast_interfaces(
        &forwarding,
        3,
        &tx_owner_live_by_tx_ifindex,
        &owner_worker_by_queue,
        &owner_live_by_queue,
        &shared_root_leases,
        &BTreeMap::new(),
        &shared_queue_leases,
        &BTreeMap::new(),
    );

    let iface = fast.get(&80).expect("fast cos interface");
    assert_eq!(iface.tx_ifindex, 12);
    assert_eq!(iface.default_queue_index, 1);
    assert!(Arc::ptr_eq(
        iface.tx_owner_live.as_ref().expect("tx owner live"),
        &tx_owner_live
    ));
    assert!(Arc::ptr_eq(
        iface.shared_root_lease.as_ref().expect("shared root lease"),
        &root_lease
    ));

    let queue4 = iface.queue_fast_path(Some(4)).expect("queue 4");
    assert!(!queue4.shared_exact);
    assert_eq!(queue4.owner_worker_id, 3);
    assert!(queue4.owner_live.is_none());
    assert!(queue4.shared_queue_lease.is_none());

    let queue5 = iface.queue_fast_path(Some(5)).expect("queue 5");
    assert!(queue5.shared_exact);
    assert_eq!(queue5.owner_worker_id, 7);
    assert!(Arc::ptr_eq(
        queue5.owner_live.as_ref().expect("queue owner live"),
        &queue_owner_live
    ));
    assert!(Arc::ptr_eq(
        queue5
            .shared_queue_lease
            .as_ref()
            .expect("shared queue lease"),
        &queue_lease
    ));
    assert!(std::ptr::eq(
        iface.queue_fast_path(None).expect("default queue"),
        queue5
    ));
}

#[test]
fn build_worker_cos_fast_interfaces_keeps_low_rate_exact_queue_owner_local() {
    let mut forwarding = ForwardingState::default();
    forwarding.cos.interfaces.insert(
        80,
        CoSInterfaceConfig {
            queue_id_bitmap: [0; 4],
            shaping_rate_bytes: 25_000_000_000 / 8,
            burst_bytes: 256 * 1024,
            default_queue: 4,
            dscp_classifier: String::new(),
            ieee8021_classifier: String::new(),
            dscp_queue_by_dscp: [u8::MAX; 64],
            ieee8021_queue_by_pcp: [u8::MAX; 8],
            queue_by_forwarding_class: FastMap::default(),
            queues: vec![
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
                codel_target_ns: 0,
                },
                CoSQueueConfig {
                    queue_id: 5,
                    forwarding_class: "iperf-b".into(),
                    priority: 5,
                    transmit_rate_bytes: 10_000_000_000 / 8,
                    guarantee_enabled: true,
                    exact: true,
                    surplus_sharing: false,
                    equal_flow_enforcement: false,
                    equal_flow_target_policy: EqualFlowTargetPolicy::Slowest,
                    surplus_weight: 1,
                    buffer_bytes: 128 * 1024,
                codel_target_ns: 0,
                },
            ],
            oversubscription_policy: CoSOversubscriptionPolicy::Proportional,
            oversubscription_guarantee_fraction: 0.0,
            priority_low_min_share_bytes: 0,
            inet_precedence_classifier: String::new(),
            inet_precedence_queue_by_prec: [u8::MAX; 8],
        },
    );
    forwarding.egress.insert(
        80,
        EgressInterface {
            bind_ifindex: 12,
            vlan_id: 80,
            mtu: 1500,
            src_mac: [0; 6],
            zone_id: TEST_WAN_ZONE_ID,
            redundancy_group: 0,
            primary_v4: None,
            primary_v6: None,
        },
    );

    let queue4_owner_live = Arc::new(BindingLiveState::new());
    let queue5_owner_live = Arc::new(BindingLiveState::new());
    let tx_owner_live_by_tx_ifindex = FastMap::from_iter([(12, queue4_owner_live.clone())]);
    let owner_worker_by_queue = BTreeMap::from([((80, 4), 4), ((80, 5), 7)]);
    let owner_live_by_queue = BTreeMap::from([
        ((80, 4), queue4_owner_live.clone()),
        ((80, 5), queue5_owner_live.clone()),
    ]);
    let shared_root_leases = BTreeMap::from([(
        80,
        Arc::new(SharedCoSRootLease::new(25_000_000_000 / 8, 256 * 1024, 4)),
    )]);
    let shared_queue_leases = BTreeMap::from([
        (
            (80, 4),
            Arc::new(SharedCoSQueueLease::new(1_000_000_000 / 8, 128 * 1024, 4)),
        ),
        (
            (80, 5),
            Arc::new(SharedCoSQueueLease::new(10_000_000_000 / 8, 128 * 1024, 4)),
        ),
    ]);

    let fast = build_worker_cos_fast_interfaces(
        &forwarding,
        3,
        &tx_owner_live_by_tx_ifindex,
        &owner_worker_by_queue,
        &owner_live_by_queue,
        &shared_root_leases,
        &BTreeMap::new(),
        &shared_queue_leases,
        &BTreeMap::new(),
    );

    let iface = fast.get(&80).expect("fast cos interface");
    let queue4 = iface.queue_fast_path(Some(4)).expect("queue 4");
    assert!(!queue4.shared_exact);
    assert_eq!(queue4.owner_worker_id, 4);
    assert!(queue4.shared_queue_lease.is_some());

    let queue5 = iface.queue_fast_path(Some(5)).expect("queue 5");
    assert!(queue5.shared_exact);
    assert_eq!(queue5.owner_worker_id, 7);
    assert!(queue5.shared_queue_lease.is_some());
}

#[test]
fn build_worker_cos_fast_interfaces_high_iface_rate_shards_mid_rate_exact_queue() {
    // #697 regression: a mid-rate exact queue on a >10g iface must end
    // up on the shared-worker path end-to-end. The helper predicate is
    // tested directly elsewhere in this module, but the runtime effect
    // of this PR lands in `build_worker_cos_fast_interfaces` and is
    // later consumed by `ensure_cos_interface_runtime` to set
    // `flow_fair` and by the dispatch path to pick shared vs owner-
    // local service. Pin the assembled output for the new regime
    // (`iface_rate / 4 > MIN`) so a future refactor of either the
    // predicate or the assembly cannot quietly re-introduce the
    // PR #680 collapse shape.
    //
    // Shape: 100g iface, 5g exact queue on queue_id=6. Under the
    // pre-fix policy the threshold was 25g and a 5g exact queue would
    // have assembled with `shared_exact=false` and `shared_queue_lease
    // = None`. Under the fix the 5g queue crosses the 2.5g absolute
    // floor and assembles as shared.
    let mut forwarding = ForwardingState::default();
    forwarding.cos.interfaces.insert(
        80,
        CoSInterfaceConfig {
            queue_id_bitmap: [0; 4],
            shaping_rate_bytes: 100_000_000_000 / 8,
            burst_bytes: 1 * 1024 * 1024,
            default_queue: 6,
            dscp_classifier: String::new(),
            ieee8021_classifier: String::new(),
            dscp_queue_by_dscp: [u8::MAX; 64],
            ieee8021_queue_by_pcp: [u8::MAX; 8],
            queue_by_forwarding_class: FastMap::default(),
            queues: vec![CoSQueueConfig {
                queue_id: 6,
                forwarding_class: "mid-rate".into(),
                priority: 5,
                transmit_rate_bytes: 5_000_000_000 / 8,
                guarantee_enabled: true,
                exact: true,
                surplus_sharing: false,
                equal_flow_enforcement: false,
                equal_flow_target_policy: EqualFlowTargetPolicy::Slowest,
                surplus_weight: 1,
                buffer_bytes: 256 * 1024,
            codel_target_ns: 0,
            }],
            oversubscription_policy: CoSOversubscriptionPolicy::Proportional,
            oversubscription_guarantee_fraction: 0.0,
            priority_low_min_share_bytes: 0,
            inet_precedence_classifier: String::new(),
            inet_precedence_queue_by_prec: [u8::MAX; 8],
        },
    );
    forwarding.egress.insert(
        80,
        EgressInterface {
            bind_ifindex: 12,
            vlan_id: 80,
            mtu: 1500,
            src_mac: [0; 6],
            zone_id: TEST_WAN_ZONE_ID,
            redundancy_group: 0,
            primary_v4: None,
            primary_v6: None,
        },
    );

    let queue_owner_live = Arc::new(BindingLiveState::new());
    let tx_owner_live = Arc::new(BindingLiveState::new());
    let tx_owner_live_by_tx_ifindex = FastMap::from_iter([(12, tx_owner_live.clone())]);
    let owner_worker_by_queue = BTreeMap::from([((80, 6), 5)]);
    let owner_live_by_queue = BTreeMap::from([((80, 6), queue_owner_live.clone())]);
    let shared_root_leases = BTreeMap::from([(
        80,
        Arc::new(SharedCoSRootLease::new(
            100_000_000_000 / 8,
            1 * 1024 * 1024,
            4,
        )),
    )]);
    let queue_lease = Arc::new(SharedCoSQueueLease::new(5_000_000_000 / 8, 256 * 1024, 4));
    let shared_queue_leases = BTreeMap::from([((80, 6), queue_lease.clone())]);

    let fast = build_worker_cos_fast_interfaces(
        &forwarding,
        3,
        &tx_owner_live_by_tx_ifindex,
        &owner_worker_by_queue,
        &owner_live_by_queue,
        &shared_root_leases,
        &BTreeMap::new(),
        &shared_queue_leases,
        &BTreeMap::new(),
    );

    let iface = fast.get(&80).expect("fast cos interface");
    let queue6 = iface.queue_fast_path(Some(6)).expect("queue 6");
    assert!(
        queue6.shared_exact,
        "5g exact queue on 100g iface must be classified as shared after #697"
    );
    assert!(
        queue6.shared_queue_lease.is_some(),
        "shared queue lease must be wired up for a sharded exact queue"
    );
    assert_eq!(queue6.owner_worker_id, 5);
}

#[test]
fn build_worker_cos_fast_interfaces_matches_live_loss_ha_3_queue_shape() {
    // #698 regression: end-to-end dispatch coverage for the exact
    // live loss HA CoS config every other PR in this series has
    // validated against. Prior predicate tests pin the
    // `queue_uses_shared_exact_service` output; the earlier 2-queue
    // assembly test pins the shared-lease plumbing for one mixed
    // case. Neither exercises all three production queues in
    // their production interface shape at once.
    //
    // Wiring matches what the coordinator actually produces.
    // `build_shared_cos_queue_leases_reusing_existing` creates a
    // `SharedCoSQueueLease` for *every* exact queue with a nonzero
    // rate — regardless of whether `shared_exact` is true. So on
    // the live path, owner-local exact queues (queues 0 and 4 here)
    // carry a shared queue lease *object* that simply isn't used
    // by their dispatch path. That's the real contract this test
    // pins: `shared_exact` flips the *execution* policy, not the
    // *lease presence*.
    //
    // Shape:
    //   reth0.80 shaper 10g
    //     queue 0  best-effort  100m exact
    //                  -> shared_exact=false (owner-local service)
    //                  -> shared_queue_lease=Some(_)  (coordinator always wires)
    //     queue 4  iperf-a      1g   exact
    //                  -> shared_exact=false (owner-local service)
    //                  -> shared_queue_lease=Some(_)
    //     queue 5  iperf-b      10g  exact
    //                  -> shared_exact=true  (sharded service)
    //                  -> shared_queue_lease=Some(_)
    //
    // Threshold on a 10g iface = `COS_SHARED_EXACT_MIN_RATE_BYTES`
    // = 2.5 Gbps. queues 0 and 4 are below; queue 5 is at 10g.
    let mut forwarding = ForwardingState::default();
    forwarding.cos.interfaces.insert(
        80,
        CoSInterfaceConfig {
            queue_id_bitmap: [0; 4],
            shaping_rate_bytes: 10_000_000_000 / 8,
            burst_bytes: 256 * 1024,
            default_queue: 0,
            dscp_classifier: String::new(),
            ieee8021_classifier: String::new(),
            dscp_queue_by_dscp: [u8::MAX; 64],
            ieee8021_queue_by_pcp: [u8::MAX; 8],
            queue_by_forwarding_class: FastMap::default(),
            queues: vec![
                CoSQueueConfig {
                    queue_id: 0,
                    forwarding_class: "best-effort".into(),
                    priority: 5,
                    transmit_rate_bytes: 100_000_000 / 8,
                    guarantee_enabled: true,
                    exact: true,
                    surplus_sharing: false,
                    equal_flow_enforcement: false,
                    equal_flow_target_policy: EqualFlowTargetPolicy::Slowest,
                    surplus_weight: 1,
                    buffer_bytes: 64 * 1024,
                codel_target_ns: 0,
                },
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
                codel_target_ns: 0,
                },
                CoSQueueConfig {
                    queue_id: 5,
                    forwarding_class: "iperf-b".into(),
                    priority: 5,
                    transmit_rate_bytes: 10_000_000_000 / 8,
                    guarantee_enabled: true,
                    exact: true,
                    surplus_sharing: false,
                    equal_flow_enforcement: false,
                    equal_flow_target_policy: EqualFlowTargetPolicy::Slowest,
                    surplus_weight: 1,
                    buffer_bytes: 256 * 1024,
                codel_target_ns: 0,
                },
            ],
            oversubscription_policy: CoSOversubscriptionPolicy::Proportional,
            oversubscription_guarantee_fraction: 0.0,
            priority_low_min_share_bytes: 0,
            inet_precedence_classifier: String::new(),
            inet_precedence_queue_by_prec: [u8::MAX; 8],
        },
    );
    forwarding.egress.insert(
        80,
        EgressInterface {
            bind_ifindex: 12,
            vlan_id: 80,
            mtu: 1500,
            src_mac: [0; 6],
            zone_id: TEST_WAN_ZONE_ID,
            redundancy_group: 0,
            primary_v4: None,
            primary_v6: None,
        },
    );

    let tx_owner_live = Arc::new(BindingLiveState::new());
    let q0_owner_live = Arc::new(BindingLiveState::new());
    let q4_owner_live = Arc::new(BindingLiveState::new());
    let q5_owner_live = Arc::new(BindingLiveState::new());

    let tx_owner_live_by_tx_ifindex = FastMap::from_iter([(12, tx_owner_live.clone())]);
    let owner_worker_by_queue = BTreeMap::from([((80, 0), 2), ((80, 4), 4), ((80, 5), 7)]);
    let owner_live_by_queue = BTreeMap::from([
        ((80, 0), q0_owner_live.clone()),
        ((80, 4), q4_owner_live.clone()),
        ((80, 5), q5_owner_live.clone()),
    ]);
    let shared_root_leases = BTreeMap::from([(
        80,
        Arc::new(SharedCoSRootLease::new(10_000_000_000 / 8, 256 * 1024, 4)),
    )]);
    // Coordinator wires a shared queue lease for every non-zero-rate
    // exact queue, not only the shared ones. Mirror that here so the
    // test exercises the live shape rather than a hand-pruned one.
    let q0_shared_queue_lease = Arc::new(SharedCoSQueueLease::new(100_000_000 / 8, 64 * 1024, 4));
    let q4_shared_queue_lease =
        Arc::new(SharedCoSQueueLease::new(1_000_000_000 / 8, 128 * 1024, 4));
    let q5_shared_queue_lease =
        Arc::new(SharedCoSQueueLease::new(10_000_000_000 / 8, 256 * 1024, 4));
    let shared_queue_leases = BTreeMap::from([
        ((80, 0), q0_shared_queue_lease.clone()),
        ((80, 4), q4_shared_queue_lease.clone()),
        ((80, 5), q5_shared_queue_lease.clone()),
    ]);

    let fast = build_worker_cos_fast_interfaces(
        &forwarding,
        3,
        &tx_owner_live_by_tx_ifindex,
        &owner_worker_by_queue,
        &owner_live_by_queue,
        &shared_root_leases,
        &BTreeMap::new(),
        &shared_queue_leases,
        &BTreeMap::new(),
    );

    let iface = fast.get(&80).expect("fast cos interface");
    assert_eq!(iface.tx_ifindex, 12);

    let q0 = iface.queue_fast_path(Some(0)).expect("queue 0");
    assert!(
        !q0.shared_exact,
        "best-effort 100m exact must be owner-local (single-owner service) on 10g iface"
    );
    assert_eq!(q0.owner_worker_id, 2);
    assert!(Arc::ptr_eq(
        q0.owner_live.as_ref().expect("q0 owner live"),
        &q0_owner_live,
    ));
    assert!(
        Arc::ptr_eq(
            q0.shared_queue_lease
                .as_ref()
                .expect("q0 shared queue lease"),
            &q0_shared_queue_lease,
        ),
        "coordinator wires a shared queue lease for every non-zero-rate exact queue, \
         including owner-local ones; the lease object must survive fast-path assembly"
    );

    let q4 = iface.queue_fast_path(Some(4)).expect("queue 4");
    assert!(
        !q4.shared_exact,
        "iperf-a 1g exact must be owner-local (single-owner service) on 10g iface"
    );
    assert_eq!(q4.owner_worker_id, 4);
    assert!(Arc::ptr_eq(
        q4.owner_live.as_ref().expect("q4 owner live"),
        &q4_owner_live,
    ));
    assert!(Arc::ptr_eq(
        q4.shared_queue_lease
            .as_ref()
            .expect("q4 shared queue lease"),
        &q4_shared_queue_lease,
    ));

    let q5 = iface.queue_fast_path(Some(5)).expect("queue 5");
    assert!(
        q5.shared_exact,
        "iperf-b 10g exact must be sharded on 10g iface"
    );
    assert_eq!(q5.owner_worker_id, 7);
    assert!(Arc::ptr_eq(
        q5.owner_live.as_ref().expect("q5 owner live"),
        &q5_owner_live,
    ));
    assert!(Arc::ptr_eq(
        q5.shared_queue_lease
            .as_ref()
            .expect("q5 shared queue lease"),
        &q5_shared_queue_lease
    ));
}

fn test_cos_iface_with_rate(shaping_bits: u64) -> CoSInterfaceConfig {
    CoSInterfaceConfig {
        queue_id_bitmap: [0; 4],
        shaping_rate_bytes: shaping_bits / 8,
        burst_bytes: 64 * 1024,
        default_queue: 0,
        dscp_classifier: String::new(),
        ieee8021_classifier: String::new(),
        dscp_queue_by_dscp: [u8::MAX; 64],
        ieee8021_queue_by_pcp: [u8::MAX; 8],
        queue_by_forwarding_class: FastMap::default(),
        queues: Vec::new(),
        oversubscription_policy: CoSOversubscriptionPolicy::Proportional,
        oversubscription_guarantee_fraction: 0.0,
        priority_low_min_share_bytes: 0,
        inet_precedence_classifier: String::new(),
        inet_precedence_queue_by_prec: [u8::MAX; 8],
    }
}

fn test_exact_queue_at_rate(queue_id: u8, rate_bits: u64) -> CoSQueueConfig {
    CoSQueueConfig {
        queue_id,
        forwarding_class: format!("q{queue_id}"),
        priority: 5,
        transmit_rate_bytes: rate_bits / 8,
        guarantee_enabled: true,
        exact: true,
        surplus_sharing: false,
        equal_flow_enforcement: false,
        equal_flow_target_policy: EqualFlowTargetPolicy::Slowest,
        surplus_weight: 1,
        buffer_bytes: 64 * 1024,
    codel_target_ns: 0,
    }
}

#[test]
fn queue_uses_shared_exact_service_admits_high_rate_non_exact_queue() {
    // #1598: non-exact queues whose `transmit_rate_bytes` is at or
    // above the per-worker UMEM ceiling
    // (`COS_SHARED_EXACT_MIN_RATE_BYTES`) MUST get the shared_exact
    // execution policy, otherwise the cross-binding redirect funnels
    // all class traffic to a single owner_worker_id and the AF_XDP
    // UMEM ceiling becomes the hard cap (~10 Gbps).
    //
    // For the production uncapped case (`scheduler-uncapped` with
    // only `priority low` configured), `forwarding_build/cos.rs:269-274`
    // sets `transmit_rate_bytes = iface.cos_shaping_rate_bytes_per_sec`
    // AND `guarantee_enabled = false`. The gate must fire on
    // `transmit_rate_bytes` alone, regardless of `guarantee_enabled`.
    // Fixture mirrors the production shape:
    //   - exact = false (no `transmit-rate exact`)
    //   - guarantee_enabled = false (no explicit transmit-rate)
    //   - transmit_rate_bytes = 10 Gbps (fallback from iface shaping)
    let iface = test_cos_iface_with_rate(10_000_000_000);
    let mut q = test_exact_queue_at_rate(4, 10_000_000_000);
    q.exact = false;
    q.guarantee_enabled = false;
    assert!(
        queue_uses_shared_exact_service(&iface, &q),
        "#1598: non-exact, no-transmit-rate queue at 10 Gbps fallback \
         rate must route via shared_exact to avoid the single-owner \
         UMEM funnel"
    );
}

#[test]
fn queue_uses_shared_exact_service_keeps_low_rate_non_exact_single_owner() {
    // #1598 regression-protection: non-exact queues BELOW the
    // threshold (e.g. a forwarding-class assigned via firewall filter
    // with no explicit transmit-rate, on a low-shape interface)
    // should stay single-owner. The funnel is invisible at
    // sub-ceiling rates and single-owner FIFO arbitration is
    // desirable at low rates (#680/#690 design rationale). Threshold
    // is 2.5 Gbps = 312 MB/s.
    //
    // Fixture mirrors the same uncapped-case shape as above
    // (exact=false, guarantee_enabled=false), just on a 1 Gbps iface
    // so the fallback rate sits below the threshold.
    let iface = test_cos_iface_with_rate(1_000_000_000);
    let mut q = test_exact_queue_at_rate(4, 1_000_000_000);
    q.exact = false;
    q.guarantee_enabled = false;
    assert!(
        !queue_uses_shared_exact_service(&iface, &q),
        "#1598: non-exact, no-transmit-rate queue at 1 Gbps fallback \
         rate must stay single-owner — below the per-worker UMEM \
         ceiling, no funnel to escape"
    );
}

#[test]
fn queue_uses_shared_exact_service_10g_iface_pins_5201_config_policy() {
    // Mirrors the live loss HA CoS config:
    //   reth0.80 shaper 10g
    //   best-effort 100m exact  -> single owner
    //   iperf-a     1.0g exact  -> single owner  (this is 5201)
    //   iperf-b     10.0g exact -> shared
    // Threshold is the absolute per-worker ceiling (2.5g) on any iface.
    let iface = test_cos_iface_with_rate(10_000_000_000);
    let be = test_exact_queue_at_rate(0, 100_000_000);
    let iperf_a = test_exact_queue_at_rate(4, 1_000_000_000);
    let iperf_b = test_exact_queue_at_rate(5, 10_000_000_000);
    assert!(!queue_uses_shared_exact_service(&iface, &be));
    assert!(!queue_uses_shared_exact_service(&iface, &iperf_a));
    assert!(queue_uses_shared_exact_service(&iface, &iperf_b));
}

#[test]
fn queue_uses_shared_exact_service_threshold_is_exactly_inclusive() {
    // Threshold = COS_SHARED_EXACT_MIN_RATE_BYTES (2.5 Gbps =
    // 312_500_000 bytes/s). Exactly at threshold selects the shared
    // path; one byte below stays single-owner. The boundary must be
    // deterministic — a fairness fix that accidentally flips
    // classification for a queue at the stated threshold will silently
    // regress 5201 or 5202. Pinned across a slow and a fast iface so
    // the boundary cannot re-gain an iface-dependent term without
    // being caught.
    for iface_bits in [1_000_000_000u64, 10_000_000_000, 100_000_000_000] {
        let iface = test_cos_iface_with_rate(iface_bits);
        let mut q = test_exact_queue_at_rate(4, 0);
        q.transmit_rate_bytes = COS_SHARED_EXACT_MIN_RATE_BYTES - 1;
        assert!(
            !queue_uses_shared_exact_service(&iface, &q),
            "iface {iface_bits}: one byte below threshold must stay single-owner"
        );
        q.transmit_rate_bytes = COS_SHARED_EXACT_MIN_RATE_BYTES;
        assert!(
            queue_uses_shared_exact_service(&iface, &q),
            "iface {iface_bits}: at threshold must be shared"
        );
    }
}

#[test]
fn queue_uses_shared_exact_service_slow_iface_below_threshold_is_single_owner() {
    // 1g iface, every exact queue is below the 2.5g ceiling → single
    // owner. Documents that the predicate does not depend on the
    // queue/iface ratio, only on the queue's absolute rate.
    let iface = test_cos_iface_with_rate(1_000_000_000);
    let q_100m = test_exact_queue_at_rate(0, 100_000_000);
    let q_1g = test_exact_queue_at_rate(4, 1_000_000_000);
    assert!(!queue_uses_shared_exact_service(&iface, &q_100m));
    assert!(!queue_uses_shared_exact_service(&iface, &q_1g));
}

#[test]
fn queue_uses_shared_exact_service_zero_rate_exact_queue_is_single_owner() {
    // Config validation should normally reject a 0-rate exact queue,
    // but if one ever reaches the predicate (race during reload, test
    // fixture, malformed journal replay) the policy is "single owner":
    // a queue with no budget cannot justify burning a shared-lease
    // slot, and the threshold is strictly positive.
    let iface_10g = test_cos_iface_with_rate(10_000_000_000);
    let iface_100g = test_cos_iface_with_rate(100_000_000_000);
    let mut q = test_exact_queue_at_rate(4, 0);
    q.transmit_rate_bytes = 0;
    assert!(!queue_uses_shared_exact_service(&iface_10g, &q));
    assert!(!queue_uses_shared_exact_service(&iface_100g, &q));
}

#[test]
fn queue_uses_shared_exact_service_threshold_does_not_scale_with_iface_rate() {
    // #697: the pre-fix policy was `max(iface_rate / 4, MIN)` which
    // scaled the threshold up with iface rate. A 10g exact queue on a
    // 100g iface got classified as single-owner (threshold was 25g),
    // routing a genuinely high-rate queue straight into PR #680's
    // throughput-collapse shape. The fix removes the `/ 4` term; the
    // threshold is now the absolute per-worker ceiling regardless of
    // iface rate. Exercise that: a 10g exact queue must be shared on
    // every realistic iface rate, not just on a 10g iface.
    let q_10g = test_exact_queue_at_rate(5, 10_000_000_000);
    for iface_bits in [10u64, 25, 40, 50, 100, 200, 400].map(|g| g * 1_000_000_000) {
        let iface = test_cos_iface_with_rate(iface_bits);
        assert!(
            queue_uses_shared_exact_service(&iface, &q_10g),
            "iface {iface_bits}: 10g exact queue must be shared — single-owner would \
             reintroduce the PR #680 throughput collapse"
        );
    }
}

#[test]
fn queue_uses_shared_exact_service_high_iface_rate_shards_mid_rate_queues() {
    // Same shape as the scale-invariance test but pinned byte-precise
    // at the threshold for a specific fast iface. On a 100g iface a
    // 2.5g exact queue must shard (it crosses the per-worker ceiling),
    // and a 2.5g-minus-one-byte queue must not. Under the pre-fix
    // policy this iface had threshold 25g and both of these would have
    // been single-owner.
    let iface = test_cos_iface_with_rate(100_000_000_000);
    let mut q = test_exact_queue_at_rate(4, 0);
    q.transmit_rate_bytes = COS_SHARED_EXACT_MIN_RATE_BYTES - 1;
    assert!(!queue_uses_shared_exact_service(&iface, &q));
    q.transmit_rate_bytes = COS_SHARED_EXACT_MIN_RATE_BYTES;
    assert!(queue_uses_shared_exact_service(&iface, &q));
    q.transmit_rate_bytes = 5_000_000_000 / 8; // 5 Gbps
    assert!(queue_uses_shared_exact_service(&iface, &q));
}

#[test]
fn queue_uses_shared_exact_service_zero_iface_rate_uses_absolute_threshold() {
    // Bootstrap / pathological case: iface shaper is 0 (unconfigured).
    // Predicate is iface-rate-independent, so this is just the absolute
    // threshold applied to the queue rate. Verifies there is no
    // divide-by-zero or underflow on any code path the previous
    // `saturating_div(4)` branch used to guard.
    let iface = test_cos_iface_with_rate(0);
    let q_2g = test_exact_queue_at_rate(4, 2_000_000_000);
    let q_3g = test_exact_queue_at_rate(5, 3_000_000_000);
    assert!(!queue_uses_shared_exact_service(&iface, &q_2g));
    assert!(queue_uses_shared_exact_service(&iface, &q_3g));
}

#[test]
fn queue_uses_shared_exact_service_queue_rate_above_iface_rate_uses_queue_rate() {
    // #698 misconfig pin. Junos config validation does not cap the
    // queue's `transmit-rate` at the iface `shaping-rate`, so a
    // 10g exact queue can appear on a 1g iface. The predicate does
    // not read iface rate, so classification is a function of the
    // queue's absolute rate only — in this case 10g ≥ 2.5g → shared.
    // Whether such a queue can actually achieve 10g on a 1g iface
    // is a separate shaper question; the predicate's job is to
    // produce a deterministic classification even under
    // malformed config, not to reject the config.
    let iface = test_cos_iface_with_rate(1_000_000_000);
    let q_10g = test_exact_queue_at_rate(5, 10_000_000_000);
    assert!(
        queue_uses_shared_exact_service(&iface, &q_10g),
        "a 10g exact queue on a 1g iface must classify on its own rate (shared), \
         not on queue/iface ratio"
    );
    // Same logic holds at the exact threshold — nothing about the
    // iface rate influences the decision.
    let mut q = test_exact_queue_at_rate(6, 0);
    q.transmit_rate_bytes = COS_SHARED_EXACT_MIN_RATE_BYTES;
    assert!(queue_uses_shared_exact_service(&iface, &q));
}

#[test]
fn cos_runtime_config_changed_detects_queue_rate_change() {
    let iface = CoSInterfaceConfig {
        queue_id_bitmap: [0; 4],
        shaping_rate_bytes: 1_250_000_000,
        burst_bytes: 1_000_000,
        default_queue: 0,
        dscp_classifier: String::new(),
        ieee8021_classifier: String::new(),
        dscp_queue_by_dscp: [u8::MAX; 64],
        ieee8021_queue_by_pcp: [u8::MAX; 8],
        queue_by_forwarding_class: [("iperf-b".to_string(), 5)].into_iter().collect(),
        queues: vec![CoSQueueConfig {
            queue_id: 5,
            forwarding_class: "iperf-b".into(),
            priority: 5,
            transmit_rate_bytes: 1_250_000_000,
            guarantee_enabled: true,
            exact: true,
            surplus_sharing: false,
            equal_flow_enforcement: false,
            equal_flow_target_policy: EqualFlowTargetPolicy::Slowest,
            surplus_weight: 1,
            buffer_bytes: 1_000_000,
        codel_target_ns: 0,
        }],
        oversubscription_policy: CoSOversubscriptionPolicy::Proportional,
        oversubscription_guarantee_fraction: 0.0,
        priority_low_min_share_bytes: 0,
        inet_precedence_classifier: String::new(),
        inet_precedence_queue_by_prec: [u8::MAX; 8],
    };
    let mut current = ForwardingState::default();
    current.cos.interfaces.insert(12, iface.clone());

    let mut next = current.clone();
    next.cos
        .interfaces
        .get_mut(&12)
        .expect("cos interface")
        .queues[0]
        .transmit_rate_bytes = 1_875_000_000;

    assert!(cos_runtime_config_changed(&current, &next));
    assert!(!cos_runtime_config_changed(&current, &current));
}

/// #784 regression pin: `active_flow_buckets_peak` aggregates across
/// worker instances of the same queue using MAX, not SUM. Codex
/// round-1 PLAN-NEEDS-MAJOR finding #3 flagged that this invariant
/// had no test coverage on the worker-status path. Two binding-less
/// runtimes for the same ifindex/queue with distinct peaks (7, 11)
/// must report 11 (max) in the merged status row, not 18 (sum).
#[test]
fn active_flow_buckets_peak_is_max_not_sum_across_workers() {
    let mut forwarding = ForwardingState::default();
    forwarding
        .ifindex_to_config_name
        .insert(80, "reth0.80".to_string());
    forwarding.cos.interfaces.insert(
        80,
        CoSInterfaceConfig {
            queue_id_bitmap: [0; 4],
            shaping_rate_bytes: 1_875_000,
            burst_bytes: 64 * 1024,
            default_queue: 0,
            dscp_classifier: String::new(),
            ieee8021_classifier: String::new(),
            dscp_queue_by_dscp: [u8::MAX; 64],
            ieee8021_queue_by_pcp: [u8::MAX; 8],
            queue_by_forwarding_class: FastMap::default(),
            queues: vec![CoSQueueConfig {
                queue_id: 4,
                forwarding_class: "bandwidth-10mb".to_string(),
                priority: 1,
                transmit_rate_bytes: 1_250_000,
                guarantee_enabled: true,
                exact: false,
                surplus_sharing: false,
                equal_flow_enforcement: false,
                equal_flow_target_policy: EqualFlowTargetPolicy::Slowest,
                surplus_weight: 1,
                buffer_bytes: 32 * 1024,
            codel_target_ns: 0,
            }],
            oversubscription_policy: CoSOversubscriptionPolicy::Proportional,
            oversubscription_guarantee_fraction: 0.0,
            priority_low_min_share_bytes: 0,
            inet_precedence_classifier: String::new(),
            inet_precedence_queue_by_prec: [u8::MAX; 8],
        },
    );

    let make_root = |peak: u16| {
        let mut ff = crate::afxdp::types::FlowFairState::new(0);
        ff.active_flow_buckets_peak = peak;
        CoSInterfaceRuntime {
            shaping_rate_bytes: 1_875_000,
            burst_bytes: 64 * 1024,
            tokens: 0,
            nonexact_surplus_under_exact_tokens: 0,
            nonexact_surplus_under_exact_last_refill_ns: 0,
            parked_exact_demand: crate::afxdp::types::ExactDemandQueueMask::EMPTY,
            parked_v8_undergrant_demand: crate::afxdp::types::ExactDemandQueueMask::EMPTY,
            exact_consumable: Default::default(),
            exact_work_seen_ns: 0,
        next_root_retry_ns: 0,
        next_root_retry_priority: u8::MAX,
        next_root_retry_head_len: 0,
        nonexact_root_fair_tag: 0,
        nonexact_root_fair_reserved: 0,
        published_nonexact_active_flows: 0,
            nonexact_turn: false,
            v6_epoch: 0,
            v61_byte_credit: 0,
            v61_opp_credit: 0,
            v61_pace_share: 0,
            v6_anchor_ns: 0,
            v6_exact_at_epoch_start: 0,
            v6_turn_sent: 0,
            v6_credit_rem: 0,
            v6_credit_den: 0,
            v6_min_turn_done: false,
            v6_inflight_turn: false,
            v61_opp_rem: 0,
            v61_pace_valid: false,
            v61_test: Default::default(),
            default_queue: 0,
            nonempty_queues: 0,
            runnable_queues: 0,
            shared_root_lease: None,
            oversubscription_policy: CoSOversubscriptionPolicy::Proportional,
            oversubscription_guarantee_fraction: 0.0,
            priority_low_min_share_bytes: 0,
            priority_low_reserved_tokens: 0,
            priority_low_last_refill_ns: 0,
            exact_queues_by_rate_ascending: Vec::new(),
        waterfill_pass1_remaining_bytes: 0,
        waterfill_phase2_cursor: 0,
        waterfill_honored_epoch_bits: Vec::new(),
        waterfill_v_min_deferred_bits: Vec::new(),
        waterfill_epochs: 0,
        waterfill_phase1_budget_breaks: 0,
        waterfill_epoch_start_ns: 0,
        waterfill_epoch_wrap_pending: false,
            waterfill_v_min_skipped_epoch: false,
            exact_guarantee_rr: 0,
            nonexact_guarantee_rr: 0,
            #[cfg(test)]
            legacy_guarantee_rr: 0,
            queues: vec![CoSQueueRuntime {
                config: crate::afxdp::types::CoSQueueConfigState {
                    queue_id: 4,
                    priority: 1,
                    transmit_rate_bytes: 1_250_000,
                    guarantee_enabled: true,
                    exact: false,
                    surplus_sharing: false,
                    equal_flow_enforcement: false,
                    flow_fair_eligible: true,
                    shared_exact: false,
                    surplus_weight: 1,
                    buffer_bytes: 32 * 1024,
                codel_target_ns: 0,
                },
                hot: crate::afxdp::types::CoSQueueHotState {
                    surplus_deficit: 0,
                    tokens: 0,
                    last_refill_ns: 0,
                    queued_bytes: 0,
                    runnable: false,
                    parked: false,
                    next_wakeup_tick: 0,
                    wheel_level: 0,
                    wheel_slot: 0,
                    items: VecDeque::new(),
                    local_item_count: 0,
                    cos_demote_empty_settles: 0,
                    pinned_fill_frames: 0,
                },
                flow_fair_state: Some(Box::new(ff)),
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
            }],
            queue_indices_by_priority: std::array::from_fn(|_| Vec::new()),
            rr_index_by_priority: [0; COS_PRIORITY_LEVELS],
            timer_wheel: CoSTimerWheelRuntime {
                current_tick: 0,
                level0: std::array::from_fn(|_| Vec::new()),
                level1: std::array::from_fn(|_| Vec::new()),
                scratch: Default::default(),
            },
        }
    };

    let mut first = FastMap::default();
    first.insert(80, make_root(7));
    let mut second = FastMap::default();
    second.insert(80, make_root(11));

    let statuses = build_worker_cos_statuses_from_maps(
        [(&mut first, None), (&mut second, None)],
        &forwarding,
        0,
    );
    assert_eq!(statuses.len(), 1);
    let iface = &statuses[0];
    assert_eq!(iface.queues.len(), 1);
    let queue = &iface.queues[0];
    assert_eq!(
        queue.active_flow_buckets_peak, 11,
        "active_flow_buckets_peak must aggregate by MAX across worker \
         instances (#784): observed peaks {{7, 11}} must report 11, \
         not 18 (sum). A regression that switches to saturating_add \
         here silently doubles the on-wire collision count."
    );
    assert!(
        queue.flow_fair,
        "flow_fair must propagate from any contributing worker so \
         operators can detect SFQ misconfiguration"
    );
}

// #1628 (code-review MAJOR regression): one worker holding TWO bindings
// for the same ifindex must compute the per-worker
// `waterfill_min_epochs_per_worker` as the MIN over its bindings WITH
// active exact backlog — NOT over the cross-binding epoch SUM. A healthy
// binding (epochs=1000) must not mask a sibling binding locked in Phase 2
// (epochs=3); the SUM (1003) would, the per-binding MIN must report 3.
#[test]
fn build_worker_cos_statuses_min_epochs_is_per_binding_not_sum() {
    let mut forwarding = ForwardingState::default();
    forwarding
        .ifindex_to_config_name
        .insert(80, "reth0.80".to_string());

    let exact_queue = || CoSQueueConfig {
        queue_id: 4,
        forwarding_class: "iperf-a".into(),
        priority: 5,
        transmit_rate_bytes: 125_000_000,
        guarantee_enabled: true,
        exact: true,
        surplus_sharing: false,
        equal_flow_enforcement: false,
        equal_flow_target_policy: EqualFlowTargetPolicy::Slowest,
        surplus_weight: 1,
        buffer_bytes: 4_000_000,
        codel_target_ns: 0,
    };

    // Binding A: healthy, many completed epochs, has backlog.
    let mut root_a = test_cos_runtime_with_queues(25_000_000_000 / 8, vec![exact_queue()]);
    root_a.waterfill_epochs = 1000;
    cos_queue_push_back(&mut root_a.queues[0], test_flow_cos_item(5201, 1500));
    let mut map_a = FastMap::default();
    map_a.insert(80, root_a);

    // Binding B: locked in Phase 2, epochs barely advanced, also backlogged.
    let mut root_b = test_cos_runtime_with_queues(25_000_000_000 / 8, vec![exact_queue()]);
    root_b.waterfill_epochs = 3;
    cos_queue_push_back(&mut root_b.queues[0], test_flow_cos_item(5202, 1500));
    let mut map_b = FastMap::default();
    map_b.insert(80, root_b);

    // Both bindings belong to the SAME worker snapshot call.
    let statuses = build_worker_cos_statuses_from_maps(
        [(&mut map_a, None), (&mut map_b, None)],
        &forwarding,
        0,
    );
    assert_eq!(statuses.len(), 1);
    let iface = &statuses[0];
    assert_eq!(
        iface.waterfill_epochs, 1003,
        "epochs SUM across the worker's bindings"
    );
    assert_eq!(
        iface.waterfill_min_epochs_per_worker, 3,
        "per-binding MIN must capture the locked binding, NOT the 1003 SUM"
    );

    // No active-backlog binding → worker reports the u64::MAX sentinel.
    let mut root_idle = test_cos_runtime_with_queues(25_000_000_000 / 8, vec![exact_queue()]);
    root_idle.waterfill_epochs = 42;
    // no items pushed → no backlog
    let mut map_idle = FastMap::default();
    map_idle.insert(80, root_idle);
    let idle_statuses =
        build_worker_cos_statuses_from_maps([(&mut map_idle, None)], &forwarding, 0);
    assert_eq!(
        idle_statuses[0].waterfill_min_epochs_per_worker,
        u64::MAX,
        "a worker with no active-backlog binding reports the MAX 'no candidate' sentinel"
    );
}

// #1829 Phase 1: worker-instance sojourn aggregation pin. Two queue
// instances of the same (ifindex, queue_id) on one worker snapshot
// MAX-merge their sojourn trio (worst instance), and the windowed-min
// export is evaluated against the SNAPSHOT pass's now_ns — an
// instance whose last pop is >= 2 windows old contributes 0, not its
// frozen last-busy reading.
#[test]
fn build_worker_cos_statuses_max_merges_sojourn_with_staleness() {
    use crate::afxdp::types::COS_SOJOURN_WINDOW_NS;

    let mut forwarding = ForwardingState::default();
    forwarding
        .ifindex_to_config_name
        .insert(80, "reth0.80".to_string());

    let exact_queue = || CoSQueueConfig {
        queue_id: 4,
        forwarding_class: "iperf-a".into(),
        priority: 5,
        transmit_rate_bytes: 125_000_000,
        guarantee_enabled: true,
        exact: true,
        surplus_sharing: false,
        equal_flow_enforcement: false,
        equal_flow_target_policy: EqualFlowTargetPolicy::Slowest,
        surplus_weight: 1,
        buffer_bytes: 4_000_000,
        codel_target_ns: 0,
    };

    let base = 100 * COS_SOJOURN_WINDOW_NS;
    // Instance A: fresh standing queue — 4 ms min, 6 ms peak.
    let mut root_a = test_cos_runtime_with_queues(25_000_000_000 / 8, vec![exact_queue()]);
    root_a.queues[0].telemetry.sojourn.record(base - 6_000_000, base);
    root_a.queues[0].telemetry.sojourn.record(base - 4_000_000, base);
    let mut map_a = FastMap::default();
    map_a.insert(80, root_a);
    // Instance B: larger readings, but recorded >= 2 windows before
    // the snapshot — its windowed min must read 0 (stale), while its
    // lifetime peak still MAX-merges.
    let stale = base - 3 * COS_SOJOURN_WINDOW_NS;
    let mut root_b = test_cos_runtime_with_queues(25_000_000_000 / 8, vec![exact_queue()]);
    root_b.queues[0].telemetry.sojourn.record(stale - 9_000_000, stale);
    let mut map_b = FastMap::default();
    map_b.insert(80, root_b);

    let statuses = build_worker_cos_statuses_from_maps(
        [(&mut map_a, None), (&mut map_b, None)],
        &forwarding,
        base,
    );
    assert_eq!(statuses.len(), 1);
    let q = &statuses[0].queues[0];
    assert_eq!(
        q.sojourn_windowed_min_ns, 4_000_000,
        "fresh instance's windowed min wins; the stale instance reads 0",
    );
    assert_eq!(
        q.sojourn_peak_ns, 9_000_000,
        "lifetime peak MAX-merges regardless of freshness",
    );
    assert_eq!(
        q.sojourn_window_peak_ns, 9_000_000,
        "first publish snapshots MAX window peak across worker instances",
    );
    assert!(q.sojourn_ewma_ns > 0);

    // #19024: publish reset both instances' window_peak_ns to 0 while
    // preserving lifetime peak_ns. An immediate second publish with no
    // new pops reports window_peak == 0 while lifetime peak stays 9 ms.
    let statuses_idle = build_worker_cos_statuses_from_maps(
        [(&mut map_a, None), (&mut map_b, None)],
        &forwarding,
        base + 1_000_000,
    );
    let q_idle = &statuses_idle[0].queues[0];
    assert_eq!(
        q_idle.sojourn_window_peak_ns, 0,
        "window peak must reset to 0 on status publish",
    );
    assert_eq!(
        q_idle.sojourn_peak_ns, 9_000_000,
        "lifetime peak must survive status publish reset",
    );

    // #19024: a subsequent LOWER spike (3 ms on instance A, 2 ms on
    // instance B) is visible in sojourn_window_peak_ns (MAX = 3 ms)
    // even though lifetime sojourn_peak_ns stays at 9 ms.
    let next_t = base + COS_SOJOURN_WINDOW_NS;
    map_a.get_mut(&80).unwrap().queues[0]
        .telemetry
        .sojourn
        .record(next_t - 3_000_000, next_t);
    map_b.get_mut(&80).unwrap().queues[0]
        .telemetry
        .sojourn
        .record(next_t - 2_000_000, next_t);
    let statuses_next = build_worker_cos_statuses_from_maps(
        [(&mut map_a, None), (&mut map_b, None)],
        &forwarding,
        next_t,
    );
    let q_next = &statuses_next[0].queues[0];
    assert_eq!(
        q_next.sojourn_window_peak_ns, 3_000_000,
        "subsequent lower spike must surface in window peak (MAX across instances)",
    );
    assert_eq!(
        q_next.sojourn_peak_ns, 9_000_000,
        "lifetime peak must stay at the 9 ms high-water mark",
    );

    // Snapshot taken >= 2 windows after BOTH instances' last pops:
    // the gate metric reads 0 across the row.
    let late = base + 2 * COS_SOJOURN_WINDOW_NS;
    let mut map_a = {
        let mut root = test_cos_runtime_with_queues(25_000_000_000 / 8, vec![exact_queue()]);
        root.queues[0].telemetry.sojourn.record(base - 4_000_000, base);
        let mut map = FastMap::default();
        map.insert(80, root);
        map
    };
    let statuses = build_worker_cos_statuses_from_maps([(&mut map_a, None)], &forwarding, late);
    assert_eq!(
        statuses[0].queues[0].sojourn_windowed_min_ns, 0,
        "a queue idle for >= 2 windows must not report a standing queue",
    );
}

// #19470: consumer-acknowledged sojourn_window_peak_ns retention on the
// worker publish path. Proves that multiple unread 100 ms worker publishes
// retain the peak until the coordinator advances acked_publish_seq, that a
// concurrent smaller spike in publish N+1 survives an ack of publish N, and
// that per-queue tracking remains bounded under adversarial unacked streaks
// and prunes vanished interfaces.
#[test]
fn publish_worker_cos_statuses_retains_window_peak_across_unread_publishes_19470() {
    use crate::afxdp::types::{
        COS_SOJOURN_WINDOW_NS, MAX_UNACKED_SOJOURN_PEAK_ENTRIES, WorkerCoSSojournPeakState,
        WorkerCoSStatusSlot,
    };

    let mut forwarding = ForwardingState::default();
    forwarding
        .ifindex_to_config_name
        .insert(80, "reth0.80".to_string());

    let exact_queue = || CoSQueueConfig {
        queue_id: 4,
        forwarding_class: "iperf-a".into(),
        priority: 5,
        transmit_rate_bytes: 125_000_000,
        guarantee_enabled: true,
        exact: true,
        surplus_sharing: false,
        equal_flow_enforcement: false,
        equal_flow_target_policy: EqualFlowTargetPolicy::Slowest,
        surplus_weight: 1,
        buffer_bytes: 4_000_000,
        codel_target_ns: 0,
    };

    let base = 200 * COS_SOJOURN_WINDOW_NS;
    let mut map = FastMap::default();
    map.insert(
        80,
        test_cos_runtime_with_queues(25_000_000_000 / 8, vec![exact_queue()]),
    );

    let slot = WorkerCoSStatusSlot::new();
    let mut peak_state = WorkerCoSSojournPeakState::default();

    // Publish 1: record 50 ms spike, publish into ArcSwap slot.
    map.get_mut(&80).unwrap().queues[0]
        .telemetry
        .sojourn
        .record(base - 50_000_000, base);
    let built1 = build_worker_cos_statuses_from_maps([(&mut map, None)], &forwarding, base);
    assert_eq!(
        map.get(&80).unwrap().queues[0]
            .telemetry
            .sojourn
            .window_peak_ns,
        0,
        "worker-local delta resets on snapshot build",
    );
    publish_built_worker_cos_statuses(built1, &slot, &mut peak_state);
    assert_eq!(
        slot.load_snapshot_for_test().statuses[0].queues[0].sojourn_window_peak_ns,
        50_000_000,
    );

    // Publishes 2 & 3 with NO new spikes and NO coordinator read:
    // snapshot MUST retain 50 ms across unread 100 ms publishes.
    for step in 1..=2u64 {
        let built = build_worker_cos_statuses_from_maps(
            [(&mut map, None)],
            &forwarding,
            base + step * COS_SOJOURN_WINDOW_NS,
        );
        publish_built_worker_cos_statuses(built, &slot, &mut peak_state);
        assert_eq!(
            slot.load_snapshot_for_test().statuses[0].queues[0].sojourn_window_peak_ns,
            50_000_000,
            "unread publish {step} must retain 50 ms spike until coordinator reads",
        );
    }

    // Publish 4: a larger 80 ms unread spike raises the retained peak to 80 ms.
    let t4 = base + 3 * COS_SOJOURN_WINDOW_NS;
    map.get_mut(&80).unwrap().queues[0]
        .telemetry
        .sojourn
        .record(t4 - 80_000_000, t4);
    let built4 = build_worker_cos_statuses_from_maps([(&mut map, None)], &forwarding, t4);
    publish_built_worker_cos_statuses(built4, &slot, &mut peak_state);
    assert_eq!(
        slot.load_snapshot_for_test().statuses[0].queues[0].sojourn_window_peak_ns,
        80_000_000,
    );

    // Coordinator consumes snapshot 4 -> observes 80 ms as fresh.
    let (snap, fresh) = slot.consume_snapshot();
    assert!(fresh, "first coordinator consume of seq 4 must be fresh");
    assert_eq!(snap.publish_seq, 4);
    assert_eq!(
        snap.statuses[0].queues[0].sojourn_window_peak_ns,
        80_000_000
    );

    // Immediate back-to-back consume before publish 5 -> NOT fresh.
    let (snap_repeat, fresh_repeat) = slot.consume_snapshot();
    assert!(
        !fresh_repeat,
        "back-to-back consume of already-acked seq 4 must report fresh=false",
    );
    assert_eq!(snap_repeat.publish_seq, 4);

    // Publish 5 with no new spikes -> sees acked_seq == 4 and resets to 0
    // (peak_seq == 0, so consume_snapshot reports fresh=false).
    let t5 = base + 4 * COS_SOJOURN_WINDOW_NS;
    let built5 = build_worker_cos_statuses_from_maps([(&mut map, None)], &forwarding, t5);
    publish_built_worker_cos_statuses(built5, &slot, &mut peak_state);
    let (snap5, fresh5) = slot.consume_snapshot();
    assert!(
        !fresh5,
        "quiet post-ack publish has peak_seq=0 (fresh=false)"
    );
    assert_eq!(snap5.publish_seq, 5);
    assert_eq!(snap5.peak_seq, 0);
    assert_eq!(snap5.statuses[0].queues[0].sojourn_window_peak_ns, 0);
    assert_eq!(snap5.statuses[0].queues[0].sojourn_peak_ns, 80_000_000);

    // Concurrent-race refutation: publish A has 50 ms (seq A), publish B has a
    // smaller 20 ms spike (seq B) BEFORE coordinator acks seq A. Simulate the
    // coordinator reading seq A (acking seq A) right after publish B already
    // loaded acked < A: publish C MUST prune seq A's 50 ms and surface seq B's
    // 20 ms rather than dropping the smaller spike.
    let mut race_state = WorkerCoSSojournPeakState::default();
    let make_row = |peak_ns: u64| {
        vec![crate::protocol::CoSInterfaceStatus {
            ifindex: 80,
            interface_name: "reth0.80".into(),
            queues: vec![crate::protocol::CoSQueueStatus {
                queue_id: 4,
                sojourn_window_peak_ns: peak_ns,
                ..Default::default()
            }],
            ..Default::default()
        }]
    };
    let mut s_a = make_row(50_000_000);
    let (seq_a, peak_seq_a) = race_state.apply_unacked_peaks(0, &mut s_a);
    assert_eq!(s_a[0].queues[0].sojourn_window_peak_ns, 50_000_000);
    assert_eq!(peak_seq_a, seq_a);
    let mut s_b = make_row(20_000_000);
    let (seq_b, peak_seq_b) = race_state.apply_unacked_peaks(0, &mut s_b);
    assert_eq!(s_b[0].queues[0].sojourn_window_peak_ns, 50_000_000);
    assert_eq!(peak_seq_b, seq_b);
    // Coordinator acked seq_a (it saw 50 ms, NOT 20 ms).
    let mut s_c = make_row(0);
    let (seq_c, peak_seq_c) = race_state.apply_unacked_peaks(seq_a, &mut s_c);
    assert_eq!(
        s_c[0].queues[0].sojourn_window_peak_ns, 20_000_000,
        "smaller concurrent spike from seq_b must survive ack of seq_a",
    );
    assert_eq!(peak_seq_c, seq_b);
    // Once coordinator acks seq_c, next quiet publish resets to 0.
    let mut s_d = make_row(0);
    let (_seq_d, peak_seq_d) = race_state.apply_unacked_peaks(seq_c, &mut s_d);
    assert_eq!(s_d[0].queues[0].sojourn_window_peak_ns, 0);
    assert_eq!(peak_seq_d, 0);

    // Concurrent quiet publish exact-once refutation (Seat 1 MINOR #2):
    // Publish 1 stores (seq=1, peak_seq=1, 50 ms). Publish 2 is built
    // concurrently BEFORE coordinator acks seq 1 (no new spike -> seq=2,
    // peak_seq=1, 50 ms). Coordinator Read 1 consumes seq 1 (acks 1), then
    // Publish 2 lands in the slot. Coordinator Read 2 sees peak_seq (1) <=
    // prev_acked (1) -> fresh=false (no double-report!).
    let race_slot = WorkerCoSStatusSlot::new();
    let mut exact_once_state = WorkerCoSSojournPeakState::default();
    let mut q1 = make_row(50_000_000);
    let (r_seq1, r_peak1) = exact_once_state.apply_unacked_peaks(0, &mut q1);
    race_slot.store(Arc::new(crate::afxdp::types::WorkerCoSStatusSnapshot {
        publish_seq: r_seq1,
        peak_seq: r_peak1,
        statuses: q1,
    }));
    // Quiet Publish 2 built against pre-ack acked_seq == 0.
    let mut q2 = make_row(0);
    let (r_seq2, r_peak2) = exact_once_state.apply_unacked_peaks(0, &mut q2);
    assert_eq!(
        r_peak2, r_seq1,
        "quiet re-publish must keep original peak_seq"
    );
    // Coordinator Read 1 consumes seq 1.
    let (rc1, r_fresh1) = race_slot.consume_snapshot();
    assert!(r_fresh1);
    assert_eq!(rc1.statuses[0].queues[0].sojourn_window_peak_ns, 50_000_000);
    // Quiet Publish 2 now stores into slot.
    race_slot.store(Arc::new(crate::afxdp::types::WorkerCoSStatusSnapshot {
        publish_seq: r_seq2,
        peak_seq: r_peak2,
        statuses: q2,
    }));
    // Coordinator Read 2 must suppress already-consumed peak (fresh=false).
    let (_rc2, r_fresh2) = race_slot.consume_snapshot();
    assert!(
        !r_fresh2,
        "concurrent quiet publish carrying already-acked peak_seq must not double-report",
    );

    // CoS reload (`cos_changed`) reset (Seat 1 MINOR #3): clear_unacked_peaks
    // drops retained peaks while preserving monotonic next_publish_seq so
    // `sojourn_window_peak_ns <= sojourn_peak_ns` holds after reload.
    let mut reload_state = WorkerCoSSojournPeakState::default();
    let mut before_reload = make_row(50_000_000);
    let (seq_before, _) = reload_state.apply_unacked_peaks(0, &mut before_reload);
    reload_state.clear_unacked_peaks();
    let mut after_reload = make_row(0);
    let (seq_after, peak_after) = reload_state.apply_unacked_peaks(0, &mut after_reload);
    assert!(
        seq_after > seq_before,
        "clear_unacked_peaks must preserve monotonic publish_seq",
    );
    assert_eq!(after_reload[0].queues[0].sojourn_window_peak_ns, 0);
    assert_eq!(peak_after, 0);

    // Multi-queue / multi-interface key isolation & partial vanished-queue
    // sweep (Seat 3 MINOR #4): (80,4), (80,5), (81,4) track independently, and
    // dropping (80,5) while siblings remain prunes ONLY (80,5).
    let mut multi = WorkerCoSSojournPeakState::default();
    let mut multi_rows = vec![
        crate::protocol::CoSInterfaceStatus {
            ifindex: 80,
            interface_name: "reth0.80".into(),
            queues: vec![
                crate::protocol::CoSQueueStatus {
                    queue_id: 4,
                    sojourn_window_peak_ns: 11_000_000,
                    ..Default::default()
                },
                crate::protocol::CoSQueueStatus {
                    queue_id: 5,
                    sojourn_window_peak_ns: 22_000_000,
                    ..Default::default()
                },
            ],
            ..Default::default()
        },
        crate::protocol::CoSInterfaceStatus {
            ifindex: 81,
            interface_name: "reth0.81".into(),
            queues: vec![crate::protocol::CoSQueueStatus {
                queue_id: 4,
                sojourn_window_peak_ns: 33_000_000,
                ..Default::default()
            }],
            ..Default::default()
        },
    ];
    multi.apply_unacked_peaks(0, &mut multi_rows);
    assert_eq!(multi.tracked_queue_count(), 3);
    // Drop (80, 5) while (80, 4) and (81, 4) stay present with quiet deltas.
    let mut partial_rows = vec![
        crate::protocol::CoSInterfaceStatus {
            ifindex: 80,
            interface_name: "reth0.80".into(),
            queues: vec![crate::protocol::CoSQueueStatus {
                queue_id: 4,
                sojourn_window_peak_ns: 0,
                ..Default::default()
            }],
            ..Default::default()
        },
        crate::protocol::CoSInterfaceStatus {
            ifindex: 81,
            interface_name: "reth0.81".into(),
            queues: vec![crate::protocol::CoSQueueStatus {
                queue_id: 4,
                sojourn_window_peak_ns: 0,
                ..Default::default()
            }],
            ..Default::default()
        },
    ];
    multi.apply_unacked_peaks(0, &mut partial_rows);
    assert_eq!(partial_rows[0].queues[0].sojourn_window_peak_ns, 11_000_000);
    assert_eq!(partial_rows[1].queues[0].sojourn_window_peak_ns, 33_000_000);
    assert_eq!(
        multi.tracked_queue_count(),
        2,
        "partial vanished-queue sweep must prune (80,5) while keeping (80,4) and (81,4)",
    );
    assert_eq!(multi.queue_entry_count(80, 5), 0);

    // Bounded memory + vanished interface pruning: feed >40 strictly
    // decreasing spikes with zero acks and confirm deque stays capped while
    // retaining the true maximum, then drop the interface and confirm pruning.
    let mut bounded = WorkerCoSSojournPeakState::default();
    for i in 0..(MAX_UNACKED_SOJOURN_PEAK_ENTRIES as u64 + 12) {
        let mut row = make_row(100_000_000 - i * 1_000_000);
        bounded.apply_unacked_peaks(0, &mut row);
        assert_eq!(row[0].queues[0].sojourn_window_peak_ns, 100_000_000);
        assert!(
            bounded.queue_entry_count(80, 4) <= MAX_UNACKED_SOJOURN_PEAK_ENTRIES,
            "unacked peak deque must stay bounded at MAX_UNACKED_SOJOURN_PEAK_ENTRIES",
        );
    }
    let mut empty: Vec<crate::protocol::CoSInterfaceStatus> = Vec::new();
    bounded.apply_unacked_peaks(0, &mut empty);
    assert_eq!(
        bounded.tracked_queue_count(),
        0,
        "vanished interface/queue must be pruned from worker peak state",
    );
}
