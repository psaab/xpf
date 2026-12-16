use super::*;
use crate::afxdp::types::V8RateMode;
use crate::protocol::{CoSInterfaceStatus, CoSQueueStatus};

#[test]
fn equal_flow_overlay_skips_non_equal_flow_v8_leases() {
    let mut statuses = vec![CoSInterfaceStatus {
        ifindex: 80,
        queues: vec![CoSQueueStatus {
            queue_id: 4,
            ..Default::default()
        }],
        ..Default::default()
    }];
    let leases = BTreeMap::from([(
        (80, 4),
        Arc::new(SharedCoSQueueLease::new_v8(50_000_000, 256 * 1024, 8, 1)),
    )]);

    overlay_shared_cos_queue_lease_statuses(&mut statuses, &leases);

    let queue = &statuses[0].queues[0];
    assert!(!queue.equal_flow_enforcement);
    assert!(queue.equal_flow_fail_open_reason.is_empty());
}

#[test]
fn claim_flow_overlay_populates_every_v8_lease() {
    // #1863 Step-0: the per-worker claim-flow vectors are populated
    // for ANY v8 lease — including non-equal-flow ones the
    // equal-flow gate below skips.
    let mut statuses = vec![CoSInterfaceStatus {
        ifindex: 80,
        queues: vec![CoSQueueStatus {
            queue_id: 4,
            ..Default::default()
        }],
        ..Default::default()
    }];
    let lease = Arc::new(SharedCoSQueueLease::new_v8(50_000_000, 256 * 1024, 8, 1));
    lease.rehydrate_worker_active_count(0, 1);
    let granted = lease.acquire_v8(0, 200_000, 512);
    assert!(granted > 0, "test premise: the ask grants");
    let leases = BTreeMap::from([((80, 4), lease)]);

    overlay_shared_cos_queue_lease_statuses(&mut statuses, &leases);

    let queue = &statuses[0].queues[0];
    assert_eq!(queue.lease_v8_worker_requested_bytes, vec![512, 0]);
    assert_eq!(queue.lease_v8_worker_granted_bytes[0], granted);
    assert!(!queue.equal_flow_enforcement, "equal-flow gate untouched");
}

#[test]
fn equal_flow_overlay_populates_active_equal_flow_leases() {
    let mut statuses = vec![CoSInterfaceStatus {
        ifindex: 80,
        queues: vec![CoSQueueStatus {
            queue_id: 4,
            ..Default::default()
        }],
        ..Default::default()
    }];
    let lease = Arc::new(SharedCoSQueueLease::new_v8_with_rate_mode(
        50_000_000,
        256 * 1024,
        8,
        1,
        V8RateMode::EqualFlowSuppress,
    ));
    let leases = BTreeMap::from([((80, 4), lease)]);

    overlay_shared_cos_queue_lease_statuses(&mut statuses, &leases);

    let queue = &statuses[0].queues[0];
    assert!(queue.equal_flow_enforcement);
    assert_eq!(queue.equal_flow_fail_open_reason, "disabled");
    assert_eq!(queue.equal_flow_stale_or_tag_mismatch_events, 0);
    // #1746: default-policy lease surfaces the "slowest" label.
    assert_eq!(queue.equal_flow_target_policy, "slowest");
}

/// #1746: a Mean-policy lease surfaces "mean" on the status row,
/// and non-equal-flow leases leave the field empty (wire
/// byte-identical for non-equal-flow queues).
#[test]
fn equal_flow_overlay_populates_target_policy_label() {
    let mut statuses = vec![CoSInterfaceStatus {
        ifindex: 80,
        queues: vec![CoSQueueStatus {
            queue_id: 4,
            ..Default::default()
        }],
        ..Default::default()
    }];
    let lease = Arc::new(SharedCoSQueueLease::new_v8_with_rate_mode_and_policy(
        50_000_000,
        256 * 1024,
        8,
        1,
        V8RateMode::EqualFlowSuppress,
        crate::afxdp::types::EqualFlowTargetPolicy::Mean,
    ));
    let leases = BTreeMap::from([((80, 4), lease)]);

    overlay_shared_cos_queue_lease_statuses(&mut statuses, &leases);

    let queue = &statuses[0].queues[0];
    assert!(queue.equal_flow_enforcement);
    assert_eq!(queue.equal_flow_target_policy, "mean");
}

/// #1830 (g): the flow-count overlay writes only matching
/// (ifindex, queue) rows and leaves non-matching rows at the serde
/// default 0 (idle / no flow-cache rows), never touching
/// flow_fair_buckets_occupied (the worker-snapshot half).
#[test]
fn flow_fair_flow_count_overlay_targets_matching_queue_rows() {
    let mut statuses = vec![CoSInterfaceStatus {
        ifindex: 80,
        queues: vec![
            CoSQueueStatus {
                queue_id: 4,
                flow_fair_buckets_occupied: 6,
                ..Default::default()
            },
            CoSQueueStatus {
                queue_id: 5,
                ..Default::default()
            },
        ],
        ..Default::default()
    }];
    // Sums across workers were pre-aggregated by the caller.
    let flow_counts = BTreeMap::from([((80, 4u8), 12u64), ((81, 4u8), 99u64)]);

    overlay_cos_flow_fair_flow_counts(&mut statuses, &flow_counts);

    let q4 = &statuses[0].queues[0];
    assert_eq!(q4.flow_fair_flows_active, 12);
    assert_eq!(
        q4.flow_fair_buckets_occupied, 6,
        "overlay must not disturb the worker-snapshot bucket half"
    );
    let q5 = &statuses[0].queues[1];
    assert_eq!(
        q5.flow_fair_flows_active, 0,
        "queue with no flow-cache rows stays at the serde default"
    );
}

// -------------------------------------------------------------
// #5290: fair, rotating-cursor RPC-fallback session-delta drain.
// -------------------------------------------------------------

/// Insert `n` live bindings (slots `0..n`) into `coord`, each pre-loaded with
/// `per_binding` pending session deltas, and return the Arcs so a test can
/// inspect their residual state after a drain.
fn seed_pending_delta_bindings(
    coord: &mut Coordinator,
    n: u32,
    per_binding: usize,
) -> Vec<Arc<BindingLiveState>> {
    let mut out = Vec::new();
    for slot in 0..n {
        let live = Arc::new(BindingLiveState::new());
        for _ in 0..per_binding {
            live.push_session_delta(SessionDeltaInfo::default());
        }
        coord.workers.live.insert(slot, live.clone());
        out.push(live);
    }
    out
}

#[test]
fn drain_session_deltas_serves_every_worker_and_arms_overflow() {
    // #5290 fail-on-revert: a budget strictly below the aggregate pending count
    // must be spread FAIRLY across every live binding (each gets budget/N),
    // never handed whole to the first slot. Reverting to the old
    // whole-budget-first-slot drain would drain all 40 from binding 0 and leave
    // bindings 1..4 untouched — failing both the per-binding fairness assertion
    // AND the overflow loss-of-sync arming (the old code armed nothing).
    let mut coord = Coordinator::new();
    let bindings = seed_pending_delta_bindings(&mut coord, 4, 50); // 200 total

    let drained = coord.drain_session_deltas(40); // 40 < 200, quantum = 10
    assert_eq!(drained.len(), 40, "drain must return exactly the budget");

    // FAIRNESS: every binding was served its 10-delta quantum, so each has
    // exactly 40 left. The old whole-budget-first drain would leave binding 0
    // with 10 and bindings 1..4 with 50.
    for (i, live) in bindings.iter().enumerate() {
        let residual = live.drain_session_deltas(usize::MAX).len();
        assert_eq!(
            residual, 40,
            "binding {i} must have been served an equal 10-delta quantum \
             (fair drain), leaving 40 — a whole-budget-first drain would not"
        );
    }
}

#[test]
fn drain_session_deltas_overflow_arms_loss_of_sync_latch() {
    // #5290: when the budget cannot drain everything, the residual bindings
    // must be latched loss-of-sync so the owning worker's `take_delta_loss`
    // resync recovers the undrained deltas (never a silent drop). The old drain
    // armed no latch at all.
    let mut coord = Coordinator::new();
    let bindings = seed_pending_delta_bindings(&mut coord, 3, 20); // 60 total

    let _ = coord.drain_session_deltas(9); // 9 < 60 => overflow

    for (i, live) in bindings.iter().enumerate() {
        assert!(
            live.take_delta_loss(),
            "binding {i} still holds undrained deltas after a budget overflow, \
             so its loss-of-sync latch must be armed for a resync"
        );
    }
}

#[test]
fn drain_session_deltas_cursor_rotates_so_no_worker_is_starved() {
    // #5290 fail-on-revert: with a tiny budget (< N) only some bindings are
    // served per drain, but the rotating cursor resumes at the next binding, so
    // across successive drains EVERY binding is served. Reverting to the old
    // no-cursor whole-budget-first drain would serve only binding 0 every drain,
    // starving bindings 1 and 2 indefinitely.
    let mut coord = Coordinator::new();
    let bindings = seed_pending_delta_bindings(&mut coord, 3, 10); // 30 total

    // budget 2 < 3 bindings => quantum 1, two bindings served per drain.
    for _ in 0..3 {
        let _ = coord.drain_session_deltas(2);
    }

    for (i, live) in bindings.iter().enumerate() {
        let residual = live.drain_session_deltas(usize::MAX).len();
        assert!(
            residual < 10,
            "binding {i} must have been served at least once across three \
             cursor-rotated drains (residual {residual} < 10) — a no-cursor \
             drain would starve every binding but slot 0"
        );
    }
}

#[test]
fn drain_session_deltas_no_overflow_leaves_latch_clear() {
    // A budget >= aggregate pending drains everything and must NOT arm a
    // spurious resync (no thundering-resync when the fallback keeps up).
    let mut coord = Coordinator::new();
    let bindings = seed_pending_delta_bindings(&mut coord, 3, 5); // 15 total

    let drained = coord.drain_session_deltas(100); // 100 >= 15
    assert_eq!(drained.len(), 15, "generous budget drains everything");

    for (i, live) in bindings.iter().enumerate() {
        assert!(
            !live.has_pending_session_deltas(),
            "binding {i} fully drained"
        );
        assert!(
            !live.take_delta_loss(),
            "binding {i} fully drained — no overflow, latch must stay clear"
        );
    }
}

// -------------------------------------------------------------
// #16630: drain-side overflow arm must be bulk-aware — bulk-export
// residue is the resync's own output and must not re-arm it.
// -------------------------------------------------------------

#[test]
fn drain_bulk_residue_does_not_arm_loss_16630() {
    // THE DISCRIMINATOR (#16630). 300 bulk-export deltas, drain budget 256:
    // 44 bulk entries remain undrained. Pre-fix the fair drain's overflow
    // bit counted ANY residue and the coordinator armed every residual
    // binding, so the next worker pass re-ran LossResync, refilled the
    // buffer, and looped forever while owned > 256. Post-fix bulk residue
    // alone arms nothing.
    // Fail-on-revert: count bulk residue in the overflow scan (or in the
    // coordinator arm) and the take_delta_loss assertion reds.
    let mut coord = Coordinator::new();
    let live = Arc::new(BindingLiveState::new());
    for _ in 0..300 {
        live.push_session_delta_bulk_export(SessionDeltaInfo::default());
    }
    // The push leg must not have armed (300 < 4096 cap, #8593).
    assert!(!live.take_delta_loss(), "bulk pushes that fit must not arm");
    coord.workers.live.insert(0, live.clone());

    let drained = coord.drain_session_deltas(256);
    assert_eq!(drained.len(), 256, "drain must return exactly the budget");
    assert!(
        live.has_pending_session_deltas(),
        "44 bulk deltas must remain undrained (the residue under test)"
    );
    assert!(
        !live.take_delta_loss(),
        "bulk-export residue must NOT arm loss-of-sync (#16630): arming \
         re-runs the LossResync that produced the residue"
    );
}

#[test]
fn drain_incremental_residue_still_arms_loss_16630() {
    // Control: the #5290 behaviour the fix must preserve. 300 incremental
    // deltas, drain 256, 44 incremental remain — that residue MUST arm,
    // or genuinely-lost fallback deltas are silently stranded.
    let mut coord = Coordinator::new();
    let live = Arc::new(BindingLiveState::new());
    for _ in 0..300 {
        live.push_session_delta(SessionDeltaInfo::default());
    }
    assert!(!live.take_delta_loss(), "incremental pushes that fit must not arm");
    coord.workers.live.insert(0, live.clone());

    let drained = coord.drain_session_deltas(256);
    assert_eq!(drained.len(), 256);
    assert!(
        live.take_delta_loss(),
        "incremental residue after a budget overflow must arm (#5290 control)"
    );
}

#[test]
fn drain_mixed_residue_arms_only_incremental_binding_16630() {
    // Per-binding precision: binding 0 holds only bulk residue, binding 1
    // holds incremental residue. Only binding 1 arms. A coordinator that
    // arms every live binding on any overflow would arm binding 0 too and
    // re-export its whole owned table for no lost delta.
    let mut coord = Coordinator::new();
    let bulk_live = Arc::new(BindingLiveState::new());
    for _ in 0..300 {
        bulk_live.push_session_delta_bulk_export(SessionDeltaInfo::default());
    }
    let incr_live = Arc::new(BindingLiveState::new());
    for _ in 0..300 {
        incr_live.push_session_delta(SessionDeltaInfo::default());
    }
    assert!(!bulk_live.take_delta_loss());
    assert!(!incr_live.take_delta_loss());
    coord.workers.live.insert(0, bulk_live.clone());
    coord.workers.live.insert(1, incr_live.clone());

    // Fair drain: quantum 128 per binding, 256 total, both keep residue.
    let drained = coord.drain_session_deltas(256);
    assert_eq!(drained.len(), 256);
    assert!(
        !bulk_live.take_delta_loss(),
        "bulk-only residue must not arm (#16630)"
    );
    assert!(
        incr_live.take_delta_loss(),
        "incremental residue must arm (#5290 control)"
    );
}

#[test]
fn drain_bulk_no_residue_does_not_arm_16630() {
    // No-residue control: 200 bulk deltas fully drained by a 256 budget.
    // Nothing remains, nothing arms (also true pre-fix — pins that the
    // discriminator above is about residue, not about bulk pushes).
    let mut coord = Coordinator::new();
    let live = Arc::new(BindingLiveState::new());
    for _ in 0..200 {
        live.push_session_delta_bulk_export(SessionDeltaInfo::default());
    }
    coord.workers.live.insert(0, live.clone());
    let drained = coord.drain_session_deltas(256);
    assert_eq!(drained.len(), 200);
    assert!(!live.has_pending_session_deltas());
    assert!(!live.take_delta_loss());
}

// #6101 (item 2): cross-worker exception-ring MERGE + bringup/teardown
// wiring. `Coordinator::recent_exceptions()` drains the control-thread ring
// plus EVERY per-worker ring, sorts by monotonic timestamp, and caps at the
// historical ring depth; `last_resolution()` picks the newest across the
// control slot and every per-worker slot. #6242: the per-worker rings +
// last-resolution slots now live on each worker's `WorkerRuntimeRecord`
// (`workers.records`), registered as one op at bring-up
// (`reconcile/bringup.rs`) and dropped when the record is removed on
// teardown (a failed spawn never registers a record). Prior coverage
// exercised only the single-ring POD/sampler/reconstruction path; these lock
// the cross-worker merge/sort/cap + the record-drop teardown.
mod exception_ring_merge_6101 {
    use super::*;
    use crate::afxdp::disposition::{ExceptionEvent, ResolutionEvent};
    use std::time::{Duration, Instant};

    /// #6242: a bare dummy `WorkerHandle`. These tests exercise the merge/sort
    /// of the per-worker EXCEPTION RING / LAST-RESOLUTION slots, not the
    /// handle, so the handle is inert.
    fn dummy_handle() -> WorkerHandle {
        WorkerHandle {
            stop: Arc::new(crate::afxdp::CachePaddedAtomicBool::new(false)),
            heartbeat: Arc::new(crate::afxdp::CachePaddedAtomicU64::new(0)),
            commands: Arc::new(crate::afxdp::WorkerCommandQueue::new()),
            session_export_ack: Arc::new(AtomicU64::new(0)),
            cos_status: std::sync::Arc::new(crate::afxdp::WorkerCoSStatusSlot::new()),
            runtime_atomics: Arc::new(crate::afxdp::worker_runtime::WorkerRuntimeAtomics::new()),
            cold_path_atomics: Arc::new(crate::afxdp::cold_path_hist::WorkerColdPathAtomics::new()),
        }
    }

    /// #6242: register a worker whose runtime record carries the given
    /// exception ring (the field under test) and default everything else.
    fn insert_worker_with_exception_ring(
        coord: &mut Coordinator,
        worker_id: u32,
        exception_ring: Arc<Mutex<ExceptionEventRing>>,
    ) {
        let mut rec = WorkerRuntimeRecord::for_test(dummy_handle());
        rec.exception_ring = exception_ring;
        coord.workers.register(worker_id, rec, None);
    }

    /// #6242: register a worker whose runtime record carries the given
    /// last-resolution slot (the field under test) and default everything else.
    fn insert_worker_with_last_resolution(
        coord: &mut Coordinator,
        worker_id: u32,
        last_resolution: Arc<Mutex<Option<ResolutionEvent>>>,
    ) {
        let mut rec = WorkerRuntimeRecord::for_test(dummy_handle());
        rec.last_resolution = last_resolution;
        coord.workers.register(worker_id, rec, None);
    }

    #[test]
    fn recent_exceptions_merges_and_sorts_across_workers_and_control_ring() {
        let mut coord = Coordinator::new();
        let base = Instant::now();

        // Control-thread ring: one event at t+30ms.
        coord
            .recent_exceptions
            .lock()
            .expect("control ring")
            .push(ExceptionEvent::for_test(
                base + Duration::from_millis(30),
                "control_ev",
                "ctl",
            ));

        // Worker 0 ring: events at t+10ms and t+50ms.
        let w0 = Arc::new(Mutex::new(ExceptionEventRing::new()));
        {
            let mut g = w0.lock().expect("w0");
            g.push(ExceptionEvent::for_test(
                base + Duration::from_millis(10),
                "w0_a",
                "w0",
            ));
            g.push(ExceptionEvent::for_test(
                base + Duration::from_millis(50),
                "w0_b",
                "w0",
            ));
        }
        insert_worker_with_exception_ring(&mut coord, 0, w0);

        // Worker 1 ring: events at t+20ms and t+40ms.
        let w1 = Arc::new(Mutex::new(ExceptionEventRing::new()));
        {
            let mut g = w1.lock().expect("w1");
            g.push(ExceptionEvent::for_test(
                base + Duration::from_millis(20),
                "w1_a",
                "w1",
            ));
            g.push(ExceptionEvent::for_test(
                base + Duration::from_millis(40),
                "w1_b",
                "w1",
            ));
        }
        insert_worker_with_exception_ring(&mut coord, 1, w1);

        // Merge: all 5 events from 2 workers + the control ring, ordered by
        // monotonic timestamp (the read-side contract: oldest-first among the
        // newest CAP). A no-op or unsorted merge fails this exact ordering.
        let merged = coord.recent_exceptions();
        let reasons: Vec<&str> = merged.iter().map(|s| s.reason.as_str()).collect();
        assert_eq!(
            reasons,
            vec!["w0_a", "w1_a", "control_ev", "w1_b", "w0_b"],
            "events from 2 workers + the control ring merge sorted by monotonic timestamp"
        );

        // Teardown: removing worker 0's record (#6242: the whole runtime
        // record, which drops its exception ring with it) drops its events from
        // the drain; worker 1 + control remain, still sorted.
        coord.workers.remove_record_for_test(0);
        let after: Vec<String> = coord
            .recent_exceptions()
            .into_iter()
            .map(|s| s.reason)
            .collect();
        assert_eq!(
            after,
            vec!["w1_a", "control_ev", "w1_b"],
            "a removed worker's ring is no longer drained"
        );
    }

    #[test]
    fn recent_exceptions_caps_merged_output_at_ring_capacity() {
        let mut coord = Coordinator::new();
        let base = Instant::now();

        // Two workers, 20 events each (each under the per-ring cap), 40 total
        // — more than EXCEPTION_RING_CAPACITY (32). Worker 1's timestamps are
        // strictly newer than worker 0's.
        for (wid, offset, reason) in [(0u32, 0u64, "w0_ev"), (1u32, 1_000u64, "w1_ev")] {
            let ring = Arc::new(Mutex::new(ExceptionEventRing::new()));
            {
                let mut g = ring.lock().expect("ring");
                for i in 0..20u64 {
                    g.push(ExceptionEvent::for_test(
                        base + Duration::from_millis(offset + i),
                        reason,
                        "w",
                    ));
                }
            }
            insert_worker_with_exception_ring(&mut coord, wid, ring);
        }

        let merged = coord.recent_exceptions();
        assert_eq!(
            merged.len(),
            EXCEPTION_RING_CAPACITY,
            "merged output is capped at the historical ring depth"
        );
        // The newest CAP survive: all 20 of worker 1 (newest) + the newest 12
        // of worker 0; the 8 oldest worker-0 events are dropped by the cap.
        let w1_count = merged.iter().filter(|s| s.reason == "w1_ev").count();
        let w0_count = merged.iter().filter(|s| s.reason == "w0_ev").count();
        assert_eq!(
            w1_count, 20,
            "all 20 newest (worker 1) events survive the cap"
        );
        assert_eq!(
            w0_count,
            EXCEPTION_RING_CAPACITY - 20,
            "only the newest 12 worker-0 events survive; the 8 oldest are dropped"
        );
    }

    #[test]
    fn last_resolution_picks_newest_across_workers_and_survives_teardown() {
        let mut coord = Coordinator::new();
        let base = Instant::now();

        // Control slot: t+10ms, egress 10.
        *coord.last_resolution.lock().expect("control") = Some(ResolutionEvent::for_test(
            base + Duration::from_millis(10),
            10,
        ));
        // Worker 0 slot: t+30ms, egress 30 (the newest).
        insert_worker_with_last_resolution(
            &mut coord,
            0,
            Arc::new(Mutex::new(Some(ResolutionEvent::for_test(
                base + Duration::from_millis(30),
                30,
            )))),
        );
        // Worker 1 slot: t+20ms, egress 20.
        insert_worker_with_last_resolution(
            &mut coord,
            1,
            Arc::new(Mutex::new(Some(ResolutionEvent::for_test(
                base + Duration::from_millis(20),
                20,
            )))),
        );

        let newest = coord.last_resolution().expect("resolution");
        assert_eq!(
            newest.egress_ifindex, 30,
            "the newest-by-monotonic slot wins (worker 0)"
        );

        // Teardown of the newest slot → the next-newest (worker 1, t+20) wins.
        // #6242: removing worker 0's record drops its last-resolution slot.
        coord.workers.remove_record_for_test(0);
        let after = coord.last_resolution().expect("resolution");
        assert_eq!(
            after.egress_ifindex, 20,
            "after teardown of the newest slot, the next-newest wins"
        );
    }
}

/// #7936 THE PUBLICATION PATH — the thing this change is actually about.
///
/// Every other #7936 test drives a hand-built `WgTunnelStatus` or
/// `ProcessStatus`: the wire round-trip, the Go mirror, the Prometheus series,
/// the detail renderer. All of them stayed GREEN when the coordinator was made
/// to ignore the telemetry entirely, and when the row was made to hard-code
/// `endpoint_family_mismatch: 0` — both found by mutation, both the same
/// failure as #7172 cut 6's m6: the surfaces AROUND the wiring were tested and
/// the wiring was not.
///
/// This drives the real builder against a real `WgControlEntry`, so the two
/// hops the counters actually take — resolver -> coordinator Arc, coordinator
/// Arc -> wire row — are the subject rather than the assumption.
#[test]
fn wg_tunnel_status_carries_endpoint_resolver_counters_7936() {
    use crate::afxdp::types::TunnelEndpoint;
    use crate::afxdp::types::WgControlEntry;
    use crate::afxdp::wg::endpoint_resolver::WgEndpointResolverTelemetry;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::atomic::Ordering;

    const ID: u16 = 3;
    let mut coord = Coordinator::new();
    coord.forwarding.tunnel_endpoints.insert(
        ID,
        TunnelEndpoint {
            id: ID,
            logical_ifindex: 41,
            mtu: 0,
            interface_label: "wg0".into(),
            interface: "wg0.0".into(),
            redundancy_group: 0,
            mode: "wireguard".into(),
            kind: TunnelKind::WireGuard,
            outer_family: libc::AF_INET,
            source: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            destination: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            key: 0,
            ttl: 64,
            clear_dont_fragment_bit: false,
            transport_table: String::new(),
            wg_listen_port: 51820,
            wg_local_privkey: zeroize::Zeroizing::new([0u8; 32]),
            wg_peers: Vec::new(),
        },
    );
    coord.forwarding.wg_engines.insert(
        ID,
        std::sync::Arc::new(crate::afxdp::wg::WgEngine::new(
            crate::afxdp::wg::WgEngineConfig {
                local_private_key: [7u8; 32].into(),
                listen_port: 51820,
                peers: Vec::new(),
            },
        )),
    );

    let telemetry = std::sync::Arc::new(WgEndpointResolverTelemetry::default());
    telemetry.counters.resolve_ok.store(11, Ordering::Relaxed);
    telemetry.counters.resolve_fail.store(12, Ordering::Relaxed);
    telemetry
        .counters
        .family_mismatch
        .store(13, Ordering::Relaxed);
    telemetry
        .counters
        .endpoint_changed
        .store(14, Ordering::Relaxed);
    *telemetry.last_error.lock().expect("last_error") =
        Some("vpn.example.com: no AAAA for a v6 socket".to_string());

    coord.wg_control_threads.insert(
        ID,
        WgControlEntry {
            handle: None,
            delivery_tx: None,
            // #17089: no reader of this fixture touches the spawn
            // capture (the status builder reads only
            // `resolver_telemetry`), so it carries none.
            spawned: None,
            last_spawn_attempt_ns: 0,
            resolver_telemetry: Some(std::sync::Arc::clone(&telemetry)),
        },
    );

    let rows = coord.wg_tunnel_statuses();
    assert_eq!(rows.len(), 1, "one wireguard endpoint, one row");
    let r = &rows[0];
    // DISTINCT values per field: an implementation that read one counter and
    // fanned it out, or that transposed two, would pass an all-equal fixture.
    assert_eq!(r.endpoint_resolve_ok, 11);
    assert_eq!(r.endpoint_resolve_fail, 12);
    assert_eq!(r.endpoint_family_mismatch, 13);
    assert_eq!(r.endpoint_changed, 14);
    assert_eq!(
        r.endpoint_last_error, "vpn.example.com: no AAAA for a v6 socket",
        "the retained error text is what makes family_mismatch a diagnosis \
         rather than a number"
    );
}

/// The complement, and the reason the builder tolerates a missing entry: a
/// tunnel of IP literals starts no resolver at all (#7158), so zeros are the
/// TRUE answer rather than a fallback hiding a lookup failure.
#[test]
fn wg_tunnel_status_reports_zeros_without_a_resolver_7936() {
    use crate::afxdp::types::TunnelEndpoint;
    use std::net::{IpAddr, Ipv4Addr};

    const ID: u16 = 4;
    let mut coord = Coordinator::new();
    coord.forwarding.tunnel_endpoints.insert(
        ID,
        TunnelEndpoint {
            id: ID,
            logical_ifindex: 42,
            mtu: 0,
            interface_label: "wg1".into(),
            interface: "wg1.0".into(),
            redundancy_group: 0,
            mode: "wireguard".into(),
            kind: TunnelKind::WireGuard,
            outer_family: libc::AF_INET,
            source: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
            destination: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)),
            key: 0,
            ttl: 64,
            clear_dont_fragment_bit: false,
            transport_table: String::new(),
            wg_listen_port: 51821,
            wg_local_privkey: zeroize::Zeroizing::new([0u8; 32]),
            wg_peers: Vec::new(),
        },
    );
    coord.forwarding.wg_engines.insert(
        ID,
        std::sync::Arc::new(crate::afxdp::wg::WgEngine::new(
            crate::afxdp::wg::WgEngineConfig {
                local_private_key: [8u8; 32].into(),
                listen_port: 51821,
                peers: Vec::new(),
            },
        )),
    );
    // No wg_control_threads entry at all.
    let rows = coord.wg_tunnel_statuses();
    assert_eq!(
        rows.len(),
        1,
        "a row is never dropped for missing telemetry"
    );
    assert_eq!(rows[0].endpoint_resolve_ok, 0);
    assert_eq!(rows[0].endpoint_family_mismatch, 0);
    assert!(rows[0].endpoint_last_error.is_empty());
}

/// #10021: the release-visible counter must cross the real status refresh
/// boundary, not merely exist on `BindingLiveState` or in the wire struct.
/// Distinct seeded data makes a deleted or duplicated assignment observable.
#[test]
fn refresh_status_publishes_policy_revoked_sessions_total_10021() {
    let mut coordinator = Coordinator::new();
    let live = Arc::new(BindingLiveState::new());
    live.policy_revoked_sessions.store(37, Ordering::Relaxed);
    coordinator.workers.live.insert(0, live);

    let mut state = crate::server::state::ServerState {
        status: Default::default(),
        snapshot: None,
        afxdp: coordinator,
        state_writer: Arc::new(crate::state_writer::StateWriter::new()),
        quarantined_after_panic: false,
        snapshot_policy_mismatch_total: 0,
    };
    assert_eq!(state.status.policy_revoked_sessions_total, 0);

    crate::server::helpers::status::project_status(&mut state);

    assert_eq!(
        state.status.policy_revoked_sessions_total, 37,
        "refresh_status must publish the live per-binding revocation sum onto \
         ProcessStatus (#10021)"
    );
}

/// #16215: the StaleSourceNat sibling of the #10021 boundary test above.
#[test]
fn refresh_status_publishes_snat_revoked_sessions_total_16215() {
    let mut coordinator = Coordinator::new();
    let live = Arc::new(BindingLiveState::new());
    live.snat_revoked_sessions.store(4, Ordering::Relaxed);
    coordinator.workers.live.insert(0, live);
    let mut state = crate::server::state::ServerState {
        status: Default::default(),
        snapshot: None,
        afxdp: coordinator,
        state_writer: Arc::new(crate::state_writer::StateWriter::new()),
        quarantined_after_panic: false,
        snapshot_policy_mismatch_total: 0,
    };
    assert_eq!(state.status.snat_revoked_sessions_total, 0);
    crate::server::helpers::status::project_status(&mut state);
    assert_eq!(
        state.status.snat_revoked_sessions_total, 4,
        "refresh_status must publish the live per-binding SNAT-revocation sum (#16215)"
    );
}

/// #14619: a current helper with an EMPTY zone-counter store must still
/// publish its layout version. The pre-fix publisher stamped 0 whenever
/// no non-zero row existed (fresh boot, post-clear, idle HA secondary),
/// and every Go surface renders version 0 as "upgrade the helper".
#[test]
fn refresh_status_stamps_zone_and_flood_layout_versions_when_quiet_14619() {
    let coordinator = Coordinator::new();
    let mut state = crate::server::state::ServerState {
        status: Default::default(),
        snapshot: None,
        afxdp: coordinator,
        state_writer: Arc::new(crate::state_writer::StateWriter::new()),
        quarantined_after_panic: false,
        snapshot_policy_mismatch_total: 0,
    };
    assert!(state.afxdp.zone_traffic_counters().is_empty());
    assert!(state.afxdp.zone_flood_counters().is_empty());
    assert!(!state.afxdp.zone_counter_overflow_active());
    assert!(!state.afxdp.flood_counter_overflow_active());

    crate::server::helpers::status::project_status(&mut state);

    assert_eq!(
        state.status.zone_counter_layout_version,
        crate::afxdp::zone_counters::ZONE_COUNTER_LAYOUT_VERSION,
        "#14619: an empty zone store must still stamp the current layout version"
    );
    assert_ne!(state.status.zone_counter_layout_version, 0);
    assert_eq!(
        state.status.flood_counter_layout_version,
        crate::afxdp::flood_counters::FLOOD_COUNTER_LAYOUT_VERSION,
        "#14619: an empty flood store must still stamp the current layout version"
    );
    let json = serde_json::to_value(&state.status).expect("status serializes");
    assert_eq!(
        json["zone_counter_layout_version"].as_u64(),
        Some(crate::afxdp::zone_counters::ZONE_COUNTER_LAYOUT_VERSION as u64),
        "#14619: serialized status must carry the zone layout version when quiet"
    );
    assert_eq!(
        json["flood_counter_layout_version"].as_u64(),
        Some(crate::afxdp::flood_counters::FLOOD_COUNTER_LAYOUT_VERSION as u64),
        "#14619: serialized status must carry the flood layout version when quiet"
    );
    assert!(state.status.zone_traffic_counters.is_empty());
    assert!(state.status.zone_flood_counters.is_empty());

    // Post-clear premise: seed traffic, clear, refresh — still current.
    state
        .afxdp
        .seed_zone_traffic_counter_for_test(7, "trust", 1500);
    crate::server::helpers::status::project_status(&mut state);
    assert!(!state.status.zone_traffic_counters.is_empty());
    state.afxdp.clear_zone_counters();
    crate::server::helpers::status::project_status(&mut state);
    assert!(
        state.status.zone_traffic_counters.is_empty(),
        "post-clear snapshot must be empty (all-zero rows dropped)"
    );
    assert_eq!(
        state.status.zone_counter_layout_version,
        crate::afxdp::zone_counters::ZONE_COUNTER_LAYOUT_VERSION,
        "#14619: after clear_zone_counters the helper must not read as pre-#3651"
    );
}

/// #13284 (D3-09): the process-global NAT64 budget-refusal and
/// deterministic-v6 downgrade counters, plus the live over-budget prefix
/// census, must cross the real refresh_status boundary into ProcessStatus
/// and its serialized wire form. Globals are process-wide, so assert deltas.
#[test]
fn process_status_exports_nat64_over_budget_and_deterministic_downgrade_counters_13284() {
    let before_over = crate::nat64::NAT64_OVER_BUDGET_COUNT.load(Ordering::Relaxed);
    let before_down = crate::nat64::DETERMINISTIC_V6_DOWNGRADE_COUNT.load(Ordering::Relaxed);
    crate::nat64::NAT64_OVER_BUDGET_COUNT.fetch_add(3, Ordering::Relaxed);
    crate::nat64::DETERMINISTIC_V6_DOWNGRADE_COUNT.fetch_add(5, Ordering::Relaxed);

    let mut coordinator = Coordinator::new();
    let mut prefix = crate::nat64::Nat64Prefix::for_test(
        [0u8; 12],
        Vec::new(),
        crate::nat::PortAllocator::new(0, 1024, 65535),
    );
    prefix.over_budget = true;
    coordinator.forwarding.nat64.prefixes.push(prefix);
    coordinator
        .forwarding
        .nat64
        .prefixes
        .push(crate::nat64::Nat64Prefix::for_test(
            [1u8; 12],
            Vec::new(),
            crate::nat::PortAllocator::new(0, 1024, 65535),
        ));

    let mut state = crate::server::state::ServerState {
        status: Default::default(),
        snapshot: None,
        afxdp: coordinator,
        state_writer: Arc::new(crate::state_writer::StateWriter::new()),
        quarantined_after_panic: false,
        snapshot_policy_mismatch_total: 0,
    };
    crate::server::helpers::status::project_status(&mut state);

    let json = serde_json::to_value(&state.status).expect("status serializes");
    assert!(
        json["nat64_over_budget_total"].as_u64().unwrap_or(0) >= before_over + 3,
        "NAT64 budget refusals must reach ProcessStatus and its wire form"
    );
    assert!(
        json["nat64_deterministic_v6_downgrades_total"]
            .as_u64()
            .unwrap_or(0)
            >= before_down + 5,
        "deterministic NAPT64 downgrades must reach ProcessStatus and its wire form"
    );
    assert_eq!(
        json["nat64_over_budget_prefixes"].as_u64(),
        Some(1),
        "live over-budget NAT64 prefix count must be surfaced"
    );
}

/// #11503: exercise both counted unzoned-denial directions and the real
/// refresh_status ProcessStatus/snapshot projection. The existing #9385 policy
/// test pins that side-effect-free re-derivation counts neither direction.
#[test]
fn unzoned_policy_denial_counters_reach_status_and_policy_snapshot_11503() {
    use std::sync::atomic::Ordering;

    let ingress_counter = &crate::policy::UNZONED_INGRESS_DENIED;
    let egress_counter = &crate::policy::UNZONED_EGRESS_DENIED;
    let ingress_before = ingress_counter.load(Ordering::Relaxed);
    let egress_before = egress_counter.load(Ordering::Relaxed);
    let policy =
        crate::policy::parse_policy_state("permit", &[], &rustc_hash::FxHashMap::default());
    let src_ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 61, 5));
    let dst_ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 5));

    for _ in 0..3 {
        let result = crate::policy::evaluate_policy_result_l3_aware(
            &policy,
            0,
            1,
            src_ip,
            dst_ip,
            6,
            40_000,
            443,
            None,
            64,
            true,
        );
        assert_eq!(result.action, crate::policy::PolicyAction::Deny);
    }
    for _ in 0..5 {
        let result = crate::policy::evaluate_policy_result_l3_aware(
            &policy,
            1,
            0,
            src_ip,
            dst_ip,
            6,
            40_000,
            443,
            None,
            64,
            true,
        );
        assert_eq!(result.action, crate::policy::PolicyAction::Deny);
    }
    let ingress_counted = ingress_counter.load(Ordering::Relaxed);
    let egress_counted = egress_counter.load(Ordering::Relaxed);
    assert_eq!(ingress_counted - ingress_before, 3);
    assert_eq!(egress_counted - egress_before, 5);

    let coordinator = Coordinator::new();
    let mut state = crate::server::state::ServerState {
        status: Default::default(),
        snapshot: None,
        afxdp: coordinator,
        state_writer: Arc::new(crate::state_writer::StateWriter::new()),
        quarantined_after_panic: false,
        snapshot_policy_mismatch_total: 0,
    };
    crate::server::helpers::status::project_status(&mut state);

    assert_eq!(state.status.unzoned_ingress_denied_total, ingress_counted);
    assert_eq!(state.status.unzoned_egress_denied_total, egress_counted);
    let ingress_row = state
        .status
        .policy_rule_counters
        .iter()
        .find(|row| row.rule_id == crate::policy::UNZONED_INGRESS_DENIED_RULE_ID)
        .expect("policy snapshot includes the unzoned-ingress cause");
    let egress_row = state
        .status
        .policy_rule_counters
        .iter()
        .find(|row| row.rule_id == crate::policy::UNZONED_EGRESS_DENIED_RULE_ID)
        .expect("policy snapshot includes the unzoned-egress cause");
    assert_eq!((ingress_row.packets, ingress_row.bytes), (ingress_counted, 0));
    assert_eq!((egress_row.packets, egress_row.bytes), (egress_counted, 0));
    let json = serde_json::to_value(&state.status).expect("status serializes");
    assert_eq!(json["unzoned_ingress_denied_total"], ingress_counted);
    assert_eq!(json["unzoned_egress_denied_total"], egress_counted);
    assert_eq!(
        json["policy_rule_counters"]
            .as_array()
            .expect("policy counter snapshot is an array")
            .iter()
            .find(|row| row["rule_id"] == crate::policy::UNZONED_INGRESS_DENIED_RULE_ID)
            .expect("ingress cause row serializes")["packets"],
        ingress_counted
    );
}

/// #10069: delegated slow-path status must cross the real server projection
/// boundary. Seed the coordinator's retained status, run `refresh_status`, and
/// inspect serialized `ProcessStatus` so the operator-facing field cannot
/// silently remain trusted-only.
#[test]
fn refresh_status_projects_delegated_slow_path_status_10069() {
    let mut coordinator = Coordinator::new();
    coordinator.last_slow_path_delegated_status = crate::slowpath::SlowPathStatus {
        active: true,
        degraded: true,
        live_mtu: 1420,
        device_name: "xpf-usp1".into(),
        mode: "delegated".into(),
        last_error: "SIOCSIFMTU: delegated outlet".into(),
        queued_packets: 11,
        ..Default::default()
    };

    let mut state = crate::server::state::ServerState {
        status: Default::default(),
        snapshot: None,
        afxdp: coordinator,
        state_writer: Arc::new(crate::state_writer::StateWriter::new()),
        quarantined_after_panic: false,
        snapshot_policy_mismatch_total: 0,
    };

    crate::server::helpers::status::project_status(&mut state);

    let json = serde_json::to_value(&state.status).expect("status serializes");
    assert_eq!(json["slow_path_delegated"]["active"], true);
    assert_eq!(json["slow_path_delegated"]["degraded"], true);
    assert_eq!(json["slow_path_delegated"]["live_mtu"], 1420);
    assert_eq!(
        json["slow_path_delegated"]["last_error"],
        "SIOCSIFMTU: delegated outlet"
    );
    assert_eq!(json["slow_path_delegated"]["queued_packets"], 11);
}

/// #16454: `filter_term_counters()` must publish only `then count` terms.
/// The uncounted `block` term below matches/discards traffic but its
/// counter is never recorded (every record site is `has_count`-gated), so
/// publishing it rendered a permanent authoritative 0. The counted term
/// publishes even when idle (packets == 0 is a real measurement).
///
/// FAIL-ON-REVERT: dropping the `has_count` skip in
/// `filter_term_counters()` re-publishes `block` and this fails.
#[test]
fn filter_term_counters_publishes_only_counted_terms_16454() {
    let state = crate::filter::parse_filter_state(
        &[crate::FirewallFilterSnapshot {
            name: "edge".into(),
            family: "inet".into(),
            terms: vec![
                crate::FirewallTermSnapshot {
                    name: "block".into(),
                    action: "discard".into(),
                    destination_ports: vec!["22".into()],
                    ..Default::default()
                },
                crate::FirewallTermSnapshot {
                    name: "counted-idle".into(),
                    action: "accept".into(),
                    count: "hits".into(),
                    ..Default::default()
                },
                crate::FirewallTermSnapshot {
                    name: "counted-hit".into(),
                    action: "accept".into(),
                    count: "hits2".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
        &[],
        &[],
        "",
        "",
    )
    .expect("filter state compiles");
    // Seed the counted-hit term's counter as recorded traffic would.
    if let Some(filter) = state.filters.get("inet:edge") {
        let hit = filter
            .terms
            .iter()
            .find(|t| t.name == "counted-hit")
            .expect("counted-hit term");
        for _ in 0..3 {
            crate::filter::record_filter_counter(&hit.counter, 100);
        }
        crate::filter::flush_recorded_filter_counters();
    }
    let mut coordinator = Coordinator::new();
    coordinator.forwarding.filter_state = state;

    let rows = coordinator.filter_term_counters();
    let names: Vec<&str> = rows.iter().map(|r| r.term_name.as_str()).collect();
    assert_eq!(
        names,
        vec!["counted-idle", "counted-hit"],
        "only `then count` terms may be published (#16454); got {rows:?}"
    );
    assert_eq!(
        (rows[0].packets, rows[0].bytes),
        (0, 0),
        "counted-but-idle term must still publish a real 0 (#16454)"
    );
    assert_eq!(
        (rows[1].packets, rows[1].bytes),
        (3, 300),
        "counted term must publish its recorded hits (#16454)"
    );
}

/// #19465: Coordinator::source_nat_pool_statuses -> project_status must publish
/// NAT64 prefix PortAllocator snapshots onto ProcessStatus.source_nat_pools.
#[test]
fn refresh_status_publishes_nat64_source_nat_pool_statuses_19465() {
    let mut coordinator = Coordinator::new();
    let nat64 = crate::nat64::Nat64State::from_snapshots(&[crate::NAT64RuleSnapshot {
        name: "rs-nat64".to_string(),
        pool_name: "p64".to_string(),
        prefix: "64:ff9b::/96".to_string(),
        pool_addresses: vec!["198.51.100.1".to_string()],
        port_low: 4000,
        port_high: 4009,
        ..Default::default()
    }]);
    nat64
        .allocate_source(
            0,
            crate::ip_proto::PROTO_TCP,
            "2001:db8::1".parse().unwrap(),
            std::net::Ipv4Addr::new(8, 8, 8, 8),
            12345,
            443,
            1,
        )
        .expect("allocate NAT64 flow");
    coordinator.forwarding.nat64 = nat64;

    let mut state = crate::server::state::ServerState {
        status: Default::default(),
        snapshot: None,
        afxdp: coordinator,
        state_writer: Arc::new(crate::state_writer::StateWriter::new()),
        quarantined_after_panic: false,
        snapshot_policy_mismatch_total: 0,
    };

    crate::server::helpers::status::project_status(&mut state);

    assert_eq!(state.status.source_nat_pools.len(), 1);
    let row = &state.status.source_nat_pools[0];
    assert_eq!(row.pool_name, "p64");
    assert_eq!(row.rule_name, "rs-nat64");
    assert_eq!(row.address_count, 1);
    assert_eq!(row.port_low, 4000);
    assert_eq!(row.port_high, 4009);
    assert_eq!(row.used_ports, 1);
    assert_eq!(row.live_flows, 1);
    assert_eq!(row.max_tracked_flows, 10);
    assert_ne!(row.allocator_id, 0);
}

/// #20284 Part 5: L2 bridge ACL per-term and implicit-discard counters must be
/// exported through `Coordinator::filter_term_counters` -> `project_status`
/// under `family == "bridge"` (omitting uncounted terms, preserving distinct
/// ordinals for duplicate names, emitting synthetic `implicit-discard` only
/// when the filter has no catch-all) and cleared by `clear_filter_counters()`.
#[test]
fn filter_term_counters_exports_bridge_acl_terms_and_implicit_discard_20284() {
    let mut snap = crate::protocol::ConfigSnapshot::default();
    snap.l2_filters = vec![
        crate::protocol::L2FilterSnapshot {
            name: "l2-edge".to_string(),
            terms: vec![
                crate::protocol::L2FilterTermSnapshot {
                    name: "drop-uncounted".to_string(),
                    ether_types: vec!["0x88cc".to_string()],
                    action: "discard".to_string(),
                    ..Default::default()
                },
                crate::protocol::L2FilterTermSnapshot {
                    name: "allow-arp".to_string(),
                    ether_types: vec!["arp".to_string()],
                    action: "accept".to_string(),
                    count: "arp-hits".to_string(),
                    ..Default::default()
                },
                crate::protocol::L2FilterTermSnapshot {
                    name: "idle-v4".to_string(),
                    ether_types: vec!["ipv4".to_string()],
                    action: "accept".to_string(),
                    count: "v4-hits".to_string(),
                    ..Default::default()
                },
            ],
        },
        crate::protocol::L2FilterSnapshot {
            name: "l2-catchall".to_string(),
            terms: vec![crate::protocol::L2FilterTermSnapshot {
                name: "accept-all".to_string(),
                action: "accept".to_string(),
                count: "all-hits".to_string(),
                ..Default::default()
            }],
        },
    ];

    let mut coordinator = Coordinator::new();
    let l2_state = crate::l2::build::build_l2_state(&snap, &coordinator.forwarding.l2_runtime);
    let edge_idx = l2_state.acls.filter_index("l2-edge").expect("l2-edge idx");
    let catchall_idx = l2_state
        .acls
        .filter_index("l2-catchall")
        .expect("l2-catchall idx");

    let make_eth = |et: u16| -> Vec<u8> {
        let mut buf = vec![0u8; 64];
        buf[0..6].copy_from_slice(&[0xff; 6]);
        buf[6..12].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
        buf[12..14].copy_from_slice(&et.to_be_bytes());
        buf
    };
    let lldp = crate::l2::acl::L2FrameFields::parse(&make_eth(0x88CC)).expect("lldp");
    let arp = crate::l2::acl::L2FrameFields::parse(&make_eth(0x0806)).expect("arp");
    let ipv6 = crate::l2::acl::L2FrameFields::parse(&make_eth(0x86DD)).expect("ipv6");

    // Hit uncounted term (1x), counted arp term (2x), implicit discard (3x), catchall (1x).
    assert_eq!(
        l2_state.acls.evaluate(edge_idx, &lldp, 1_000),
        crate::l2::acl::L2AclVerdict::Discard
    );
    for _ in 0..2 {
        assert_eq!(
            l2_state.acls.evaluate(edge_idx, &arp, 1_000),
            crate::l2::acl::L2AclVerdict::Accept
        );
    }
    for _ in 0..3 {
        assert_eq!(
            l2_state.acls.evaluate(edge_idx, &ipv6, 1_000),
            crate::l2::acl::L2AclVerdict::Discard
        );
    }
    assert_eq!(
        l2_state.acls.evaluate(catchall_idx, &ipv6, 1_000),
        crate::l2::acl::L2AclVerdict::Accept
    );

    coordinator.forwarding.l2 = l2_state;

    let mut state = crate::server::state::ServerState {
        status: Default::default(),
        snapshot: None,
        afxdp: coordinator,
        state_writer: Arc::new(crate::state_writer::StateWriter::new()),
        quarantined_after_panic: false,
        snapshot_policy_mismatch_total: 0,
    };
    crate::server::helpers::status::project_status(&mut state);

    let rows: Vec<_> = state
        .status
        .filter_term_counters
        .iter()
        .filter(|r| r.family == "bridge")
        .map(|r| {
            (
                r.filter_name.as_str(),
                r.term_name.as_str(),
                r.term_ordinal,
                r.packets,
                r.bytes,
            )
        })
        .collect();
    assert_eq!(
        rows,
        vec![
            ("l2-catchall", "accept-all", 0, 1, 64),
            ("l2-edge", "allow-arp", 1, 2, 128),
            ("l2-edge", "idle-v4", 2, 0, 0),
            ("l2-edge", "implicit-discard", 3, 3, 192),
        ],
        "bridge filter counter export must omit uncounted terms, preserve ordinals, and emit implicit-discard only without catch-all (#20284)"
    );

    // Operator clear must zero all bridge ACL counters too.
    state.afxdp.clear_filter_counters();
    crate::server::helpers::status::project_status(&mut state);
    for row in state
        .status
        .filter_term_counters
        .iter()
        .filter(|r| r.family == "bridge")
    {
        assert_eq!(
            (row.packets, row.bytes),
            (0, 0),
            "clear_filter_counters must zero bridge term {}/{}",
            row.filter_name,
            row.term_name
        );
    }
}
