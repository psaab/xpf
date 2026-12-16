//! #19222 regression tests: cross-binding inline cache-hit TX must bound the
//! target's `pending_tx_prepared` queue with a live shared-recycle sink and
//! route every evicted cross-slot `FillOnSlot*` frame back to its owning
//! binding's `pending_fill_frames` rather than migrating ingress RX fill
//! buffers into the target's `free_tx_frames`.

use super::*;
use crate::afxdp::tx::remember_prepared_recycle;
use crate::afxdp::types::{PreparedTxRecycle, PreparedTxRequest};

fn prepared_req(offset: u64, len: u32, recycle: PreparedTxRecycle) -> PreparedTxRequest {
    PreparedTxRequest {
        offset,
        len,
        recycle,
        expected_ports: None,
        expected_addr_family: libc::AF_INET as u8,
        expected_protocol: PROTO_TCP,
        flow_key: Some(test_key()),
        egress_ifindex: EGRESS_IFINDEX,
        cos_queue_id: None,
        dscp_rewrite: None,
        mirror_clone: false,
        overlap_admissions: None,
        enqueue_ns: 0,
    }
}

fn setup_flow_and_session(
    entry: FlowCacheEntry,
) -> (WorkerFlowCacheState, SessionTable, SessionFlow) {
    let mut sessions = SessionTable::new();
    assert!(
        sessions.install_with_protocol(
            entry.key.clone(),
            entry.decision.clone(),
            entry.metadata.clone(),
            0,
            PROTO_TCP,
            crate::tcp_flags::TCP_ACK,
        ),
        "fixture invalid: session install failed"
    );
    let flow = SessionFlow {
        src_ip: test_key().src_ip,
        dst_ip: test_key().dst_ip,
        forward_key: test_key(),
    };
    let mut flow_state = WorkerFlowCacheState {
        flow_cache: FlowCache::new(),
        lb_flow_cache: crate::lb::WorkerLbFlowCache::default(),
        last_fwd_group_epoch: 0,
    };
    flow_state.flow_cache.insert(entry);
    (flow_state, sessions, flow)
}

fn stage_one_frame_at_offset(
    area: &UmemAreaHandle,
    frame_offset: u64,
    frame: &[u8],
) -> (XdpDesc, UserspaceDpMeta) {
    unsafe {
        area.area()
            .slice_mut_unchecked(frame_offset as usize, frame.len())
            .expect("UMEM slice for staged test frame")
            .copy_from_slice(frame);
    }
    let desc = XdpDesc {
        addr: frame_offset,
        len: frame.len() as u32,
        options: 0,
    };
    (desc, test_meta(frame))
}

/// #19222 primary acceptance repro: two shared-UMEM bindings where target's
/// `pending_tx_prepared` is already at `max_pending_tx` with
/// `FillOnSlot*(ingress_slot)` entries. One cross-binding inline cache hit
/// triggers `bound_target`, which must route the evicted ingress RX fill
/// offset back to `ingress.pending_fill_frames` while leaving
/// `target.free_tx_frames` untouched — and with zero heap allocations.
///
/// RED pre-fix: `bound_target` passed `None` to `bound_pending_tx_prepared`,
/// so `recycle_cancelled_prepared_offset_with_shared` masked the evicted
/// `FillOnSlotWithOffset` offset and pushed it into `target.free_tx_frames`,
/// permanently migrating an ingress RX fill frame into the egress TX pool.
#[test]
fn transit_cross_binding_inline_bound_target_routes_evicted_fill_to_ingress_19222() {
    let mut fixture = LiveCallSiteFixture::new(MirrorTargetQueue::WithRoom);
    // Clear the fixture's mirror config so the hot-path allocation check measures
    // purely the cross-binding inline TX + bound_target overflow recycle path.
    fixture.forwarding.mirror_configs.clear();
    fixture.binding_lookup.by_slot.insert(0, 0);
    fixture.binding_lookup.by_slot.insert(1, 1);

    let frame = tcp_v4_ack_frame();
    let mut entry = transit_entry();
    entry.descriptor.target_binding_index = Some(1);
    let (mut flow_state, mut sessions, flow) = setup_flow_and_session(entry);

    let ingress_umem = WorkerUmem::new_for_test(256).expect("shared test umem");
    let area = UmemAreaHandle::from_umem(&ingress_umem);

    let mut ingress_tx_pipeline = tx_pipeline();
    ingress_tx_pipeline.pending_fill_frames = VecDeque::with_capacity(64);
    let mut ingress_tx_counters = tx_counters();

    let mut target_binding = BindingWorker::new_for_mirror_test(1, 0, EGRESS_IFINDEX, 0);
    target_binding.umem = ingress_umem.clone();
    target_binding.tx_pipeline.max_pending_tx = 4;
    target_binding.tx_pipeline.pending_tx_prepared = VecDeque::with_capacity(16);
    let initial_target_free_tx: Vec<u64> = vec![0x10_000, 0x11_000, 0x12_000];
    target_binding.tx_pipeline.free_tx_frames = initial_target_free_tx.iter().copied().collect();
    target_binding.tx_pipeline.pending_fill_frames.clear();

    // Front entry uses FillOnSlotWithOffset (post-headroom RX addr 0x2000+512,
    // shifted TX offset 0x2000+516) to verify exact original recycle offset routing.
    let evicted_rx_addr: u64 = 0x2000 + 512;
    let evicted_tx_offset: u64 = 0x2000 + 516;

    let new_rx_addr: u64 = 0x8000 + 512;
    let (desc, meta) = stage_one_frame_at_offset(&area, new_rx_addr, &frame);
    let raw_frame = area
        .area()
        .slice(new_rx_addr as usize, frame.len())
        .expect("raw frame in shared UMEM");

    // Pre-size scratch_post_recycles as production WorkerScratch::pre_sized does.
    let mut scratch_state = scratch();
    scratch_state.scratch_post_recycles = Vec::with_capacity(RX_BATCH_SIZE as usize);
    let post_recycles_cap = scratch_state.scratch_post_recycles.capacity();

    let mut owned_packet_frame = None;
    let mut mirror_sample_counter = 0u64;
    let mut last_learned_neighbor = LearnedNeighborDedup::default();
    let mut dbg = DebugPollCounters::default();
    let mut counters = BatchCounters::default();
    let mut telemetry = TelemetryContext {
        dbg: &mut dbg,
        counters: &mut counters,
    };

    // Warm the dynamic-neighbor dedup entry once on a separate UMEM slot so the
    // measured overflow call isolates the inline TX + bound_target recycle path.
    let warmup_rx_addr: u64 = 0x7000 + 512;
    let (warm_desc, warm_meta) = stage_one_frame_at_offset(&area, warmup_rx_addr, &frame);
    let warm_raw = area
        .area()
        .slice(warmup_rx_addr as usize, frame.len())
        .expect("warmup raw frame in shared UMEM");
    {
        let mut warm_tx = InlineTxBindings {
            ingress: InlineTxTarget {
                tx_pipeline: &mut ingress_tx_pipeline,
                tx_counters: &mut ingress_tx_counters,
            },
            left: &mut [],
            right: std::slice::from_mut(&mut target_binding),
        };
        let warm_outcome = stage_flow_cache_hit(
            &mut flow_state,
            &mut warm_tx,
            &mut scratch_state,
            &mut mirror_sample_counter,
            &fixture.ingress_live,
            0,
            BINDING_INDEX,
            &ingress_umem,
            warm_desc,
            &area,
            warm_raw,
            &mut owned_packet_frame,
            warm_meta,
            &flow,
            false,
            None,
            false,
            false,
            ValidationState::default(),
            &mut sessions,
            crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD,
            -1,
            500,
            1,
            &fixture.worker_ctx(),
            &mut last_learned_neighbor,
            &mut telemetry,
            FlowCacheHitHints::default(),
        );
        assert!(matches!(warm_outcome, FlowCacheOutcome::Consumed));
    }
    // Reset target queue, ingress fill queue, and target counters after warmup.
    target_binding.tx_pipeline.pending_tx_prepared.clear();
    target_binding.tx_pipeline.pending_fill_frames.clear();
    target_binding.tx_pipeline.free_tx_frames = initial_target_free_tx.iter().copied().collect();
    target_binding.live.pending_tx_local_overflow_drops.store(0, Ordering::Relaxed);
    target_binding.live.tx_errors.store(0, Ordering::Relaxed);
    ingress_tx_pipeline.pending_fill_frames.clear();
    target_binding
        .tx_pipeline
        .pending_tx_prepared
        .push_back(prepared_req(
            evicted_tx_offset,
            frame.len() as u32,
            PreparedTxRecycle::fill_on_slot(0, evicted_tx_offset, evicted_rx_addr),
        ));
    for i in 1..4u64 {
        let addr = (0x2000 + i * 0x1000) + 512;
        target_binding
            .tx_pipeline
            .pending_tx_prepared
            .push_back(prepared_req(
                addr,
                frame.len() as u32,
                PreparedTxRecycle::FillOnSlot(0),
            ));
    }
    assert_eq!(target_binding.tx_pipeline.pending_tx_prepared.len(), 4);

    let mut inline_tx = InlineTxBindings {
        ingress: InlineTxTarget {
            tx_pipeline: &mut ingress_tx_pipeline,
            tx_counters: &mut ingress_tx_counters,
        },
        left: &mut [],
        right: std::slice::from_mut(&mut target_binding),
    };

    let (outcome, stage_allocs) = crate::test_alloc::count_allocs(|| {
        stage_flow_cache_hit(
            &mut flow_state,
            &mut inline_tx,
            &mut scratch_state,
            &mut mirror_sample_counter,
            &fixture.ingress_live,
            0,
            BINDING_INDEX,
            &ingress_umem,
            desc,
            &area,
            raw_frame,
            &mut owned_packet_frame,
            meta,
            &flow,
            false,
            None,
            false,
            false,
            ValidationState::default(),
            &mut sessions,
            crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD,
            -1,
            1_000,
            1,
            &fixture.worker_ctx(),
            &mut last_learned_neighbor,
            &mut telemetry,
            FlowCacheHitHints::default(),
        )
    });

    assert!(
        matches!(outcome, FlowCacheOutcome::Consumed),
        "cross-binding cache hit must be consumed"
    );
    #[cfg(not(feature = "debug-log"))]
    assert_eq!(
        stage_allocs, 0,
        "#19222: cross-binding inline TX bound_target overflow must perform zero heap allocations"
    );
    #[cfg(feature = "debug-log")]
    let _ = stage_allocs;
    assert_eq!(
        target_binding.tx_pipeline.pending_tx_prepared.len(),
        4,
        "target prepared queue must stay bounded at max_pending_tx"
    );
    assert_eq!(
        ingress_tx_pipeline.pending_fill_frames.iter().copied().collect::<Vec<_>>(),
        vec![evicted_rx_addr],
        "#19222: evicted ingress RX fill offset must route back to ingress pending_fill_frames"
    );
    assert_eq!(
        target_binding
            .tx_pipeline
            .free_tx_frames
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        initial_target_free_tx,
        "#19222: target free_tx_frames must NEVER absorb evicted ingress RX fill frames"
    );
    assert!(
        target_binding.tx_pipeline.pending_fill_frames.is_empty(),
        "#19222: target pending_fill_frames must not receive ingress's fill frame"
    );
    assert!(
        scratch_state.scratch_post_recycles.is_empty(),
        "scratch_post_recycles must be drained immediately"
    );
    assert_eq!(
        scratch_state.scratch_post_recycles.capacity(),
        post_recycles_cap,
        "scratch_post_recycles capacity must be preserved without reallocation"
    );
    assert_eq!(
        target_binding
            .live
            .pending_tx_local_overflow_drops
            .load(Ordering::Relaxed),
        1,
        "overflow drop must still be attributed on target"
    );
    assert_eq!(
        target_binding.live.tx_errors.load(Ordering::Relaxed),
        1,
        "overflow tx_error must still be attributed on target"
    );
}

/// #19222 multi-binding conservation test: three bindings (`left[0]` slot 10,
/// `ingress` slot 20, `target` slot 30) share one `WorkerUmem`. Pre-fill
/// `target.pending_tx_prepared` with all four recycle provenances:
/// third-sibling `FillOnSlot(10)`, current-ingress `FillOnSlotWithOffset(20)`,
/// target-local hairpin `FillOnSlot(30)`, and `FreeTxFrame`. Drive 4
/// cross-binding inline cache hits to evict all 4, then simulate TX submit +
/// completion of the 4 surviving entries and verify exact per-binding RX fill
/// and TX free-pool conservation with zero cross-pool migration.
#[test]
fn transit_cross_binding_inline_bound_target_conserves_frames_across_three_bindings_and_completion_19222() {
    const LEFT_SLOT: u32 = 10;
    const INGRESS_SLOT: u32 = 20;
    const TARGET_SLOT: u32 = 30;
    const INGRESS_INDEX: usize = 1;
    const TARGET_INDEX: usize = 2;

    let mut fixture = LiveCallSiteFixture::new(MirrorTargetQueue::WithRoom);
    fixture.ident.slot = INGRESS_SLOT;
    fixture.binding_lookup.by_slot.insert(LEFT_SLOT, 0);
    fixture.binding_lookup.by_slot.insert(INGRESS_SLOT, INGRESS_INDEX);
    fixture.binding_lookup.by_slot.insert(TARGET_SLOT, TARGET_INDEX);

    let frame = tcp_v4_ack_frame();
    let mut entry = transit_entry();
    entry.descriptor.target_binding_index = Some(TARGET_INDEX);
    let (mut flow_state, mut sessions, flow) = setup_flow_and_session(entry);

    let shared_umem = WorkerUmem::new_for_test(256).expect("shared test umem");
    let area = UmemAreaHandle::from_umem(&shared_umem);

    let mut left_binding = BindingWorker::new_for_mirror_test(LEFT_SLOT, 0, 5, 0);
    left_binding.umem = shared_umem.clone();
    left_binding.tx_pipeline.pending_fill_frames.clear();
    let initial_left_free_tx = left_binding.tx_pipeline.free_tx_frames.len();

    let mut ingress_binding = BindingWorker::new_for_mirror_test(INGRESS_SLOT, 0, PHYS_INGRESS_IFINDEX, 0);
    ingress_binding.umem = shared_umem.clone();
    ingress_binding.tx_pipeline.pending_fill_frames = VecDeque::with_capacity(64);
    let initial_ingress_free_tx = ingress_binding.tx_pipeline.free_tx_frames.len();

    let mut target_binding = BindingWorker::new_for_mirror_test(TARGET_SLOT, 0, EGRESS_IFINDEX, 0);
    target_binding.umem = shared_umem.clone();
    target_binding.tx_pipeline.max_pending_tx = 4;
    let initial_target_free_tx: Vec<u64> = vec![0x30_000, 0x31_000];
    target_binding.tx_pipeline.free_tx_frames = initial_target_free_tx.iter().copied().collect();
    target_binding.tx_pipeline.pending_fill_frames.clear();

    let left_rx_addr: u64 = 0x1000 + 512;
    let ingress_pre_rx_addr: u64 = 0x2000 + 512;
    let ingress_pre_tx_offset: u64 = 0x2000 + 508;
    let target_hairpin_rx_addr: u64 = 0x3000 + 512;
    let target_own_tx_frame: u64 = 0x4000;

    target_binding
        .tx_pipeline
        .pending_tx_prepared
        .push_back(prepared_req(
            left_rx_addr,
            frame.len() as u32,
            PreparedTxRecycle::FillOnSlot(LEFT_SLOT),
        ));
    target_binding
        .tx_pipeline
        .pending_tx_prepared
        .push_back(prepared_req(
            ingress_pre_tx_offset,
            frame.len() as u32,
            PreparedTxRecycle::fill_on_slot(
                INGRESS_SLOT,
                ingress_pre_tx_offset,
                ingress_pre_rx_addr,
            ),
        ));
    target_binding
        .tx_pipeline
        .pending_tx_prepared
        .push_back(prepared_req(
            target_hairpin_rx_addr,
            frame.len() as u32,
            PreparedTxRecycle::FillOnSlot(TARGET_SLOT),
        ));
    target_binding
        .tx_pipeline
        .pending_tx_prepared
        .push_back(prepared_req(
            target_own_tx_frame,
            frame.len() as u32,
            PreparedTxRecycle::FreeTxFrame,
        ));

    let mut scratch_state = scratch();
    scratch_state.scratch_post_recycles = Vec::with_capacity(RX_BATCH_SIZE as usize);
    let mut mirror_sample_counter = 1u64;
    let mut last_learned_neighbor = LearnedNeighborDedup::default();
    let mut dbg = DebugPollCounters::default();
    let mut counters = BatchCounters::default();
    let mut telemetry = TelemetryContext {
        dbg: &mut dbg,
        counters: &mut counters,
    };

    let mut inline_tx = InlineTxBindings {
        ingress: InlineTxTarget {
            tx_pipeline: &mut ingress_binding.tx_pipeline,
            tx_counters: &mut ingress_binding.tx_counters,
        },
        left: std::slice::from_mut(&mut left_binding),
        right: std::slice::from_mut(&mut target_binding),
    };

    let incoming_rx_addrs: [u64; 4] = [
        0x5000 + 512,
        0x6000 + 512,
        0x7000 + 512,
        0x8000 + 512,
    ];
    for (idx, &rx_addr) in incoming_rx_addrs.iter().enumerate() {
        let (desc, meta) = stage_one_frame_at_offset(&area, rx_addr, &frame);
        let raw_frame = area
            .area()
            .slice(rx_addr as usize, frame.len())
            .expect("raw frame in shared UMEM");
        let mut owned_packet_frame = None;
        let outcome = stage_flow_cache_hit(
            &mut flow_state,
            &mut inline_tx,
            &mut scratch_state,
            &mut mirror_sample_counter,
            &fixture.ingress_live,
            INGRESS_SLOT,
            INGRESS_INDEX,
            &shared_umem,
            desc,
            &area,
            raw_frame,
            &mut owned_packet_frame,
            meta,
            &flow,
            false,
            None,
            false,
            false,
            ValidationState::default(),
            &mut sessions,
            crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD,
            -1,
            2_000 + idx as u64,
            1,
            &fixture.worker_ctx(),
            &mut last_learned_neighbor,
            &mut telemetry,
            FlowCacheHitHints::default(),
        );
        assert!(matches!(outcome, FlowCacheOutcome::Consumed));
    }

    // All 4 pre-filled items were evicted to their exact owners.
    assert_eq!(
        left_binding
            .tx_pipeline
            .pending_fill_frames
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        vec![left_rx_addr],
        "#19222: third-sibling FillOnSlot(10) must route to left_binding.pending_fill_frames"
    );
    assert_eq!(
        left_binding.tx_pipeline.free_tx_frames.len(),
        initial_left_free_tx,
        "left_binding free_tx_frames must remain unchanged"
    );
    assert_eq!(
        ingress_binding
            .tx_pipeline
            .pending_fill_frames
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        vec![ingress_pre_rx_addr],
        "#19222: ingress FillOnSlotWithOffset(20) must route to ingress.pending_fill_frames"
    );
    assert_eq!(
        ingress_binding.tx_pipeline.free_tx_frames.len(),
        initial_ingress_free_tx,
        "ingress_binding free_tx_frames must remain unchanged"
    );
    assert_eq!(
        target_binding
            .tx_pipeline
            .pending_fill_frames
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        vec![target_hairpin_rx_addr],
        "target's own hairpin FillOnSlot(30) must stay in target.pending_fill_frames"
    );
    assert_eq!(
        target_binding
            .tx_pipeline
            .free_tx_frames
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        vec![0x30_000, 0x31_000, target_own_tx_frame],
        "#19222: target free_tx_frames must receive ONLY its own FreeTxFrame, zero RX fill frames"
    );

    // Simulate TX submit + completion reap for the 4 surviving prepared requests on target.
    let mut completion_recycles = Vec::new();
    let mut submitted_offsets = Vec::new();
    while let Some(req) = target_binding.tx_pipeline.pending_tx_prepared.pop_front() {
        submitted_offsets.push(req.offset);
        remember_prepared_recycle(
            &mut target_binding.tx_pipeline.in_flight_prepared_recycles,
            &mut target_binding.tx_pipeline.in_flight_untracked_tx,
            &req,
        );
    }
    assert_eq!(submitted_offsets.len(), 4);
    for completed_offset in submitted_offsets {
        crate::afxdp::tx::recycle_completed_tx_offset(
            &mut target_binding,
            &mut completion_recycles,
            completed_offset,
        );
    }
    assert!(target_binding.tx_pipeline.in_flight_prepared_recycles.is_empty());
    assert_eq!(completion_recycles.len(), 4);
    crate::afxdp::tx::dispatch::apply_shared_recycles(
        std::slice::from_mut(&mut left_binding),
        INGRESS_INDEX,
        &mut ingress_binding,
        std::slice::from_mut(&mut target_binding),
        &fixture.binding_lookup,
        &mut completion_recycles,
    );

    // End-to-end conservation: all 5 ingress RX fill frames returned to ingress,
    // target TX pool gained zero RX fill frames.
    let expected_ingress_fill = vec![
        ingress_pre_rx_addr,
        incoming_rx_addrs[0],
        incoming_rx_addrs[1],
        incoming_rx_addrs[2],
        incoming_rx_addrs[3],
    ];
    assert_eq!(
        ingress_binding
            .tx_pipeline
            .pending_fill_frames
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        expected_ingress_fill,
        "#19222: ingress RX fill pool count and exact offsets must be 100% conserved across eviction + completion"
    );
    assert_eq!(
        target_binding
            .tx_pipeline
            .free_tx_frames
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        vec![0x30_000, 0x31_000, target_own_tx_frame],
        "#19222: target TX pool must have zero net migration from ingress RX fill pool"
    );
}

/// #19222 unknown-slot policy check: when `bound_target` evicts an entry with
/// an unknown `FillOnSlot`, `apply_shared_recycles_split` must apply the same
/// single-region rescue / mixed-region fail-closed drop contract as
/// `apply_shared_recycles` and must never migrate the frame into
/// `target.free_tx_frames`.
#[test]
fn transit_cross_binding_inline_bound_target_unknown_slot_respects_region_policy_19222() {
    const UNKNOWN_SLOT: u32 = 999;
    let unknown_rx_addr: u64 = 0x9000 + 512;
    let frame = tcp_v4_ack_frame();

    // Case A: single-region worker -> rescued to ingress pending_fill_frames.
    {
        let mut fixture = LiveCallSiteFixture::new(MirrorTargetQueue::WithRoom);
        fixture.binding_lookup.by_slot.insert(0, 0);
        fixture.binding_lookup.by_slot.insert(1, 1);

        let mut entry = transit_entry();
        entry.descriptor.target_binding_index = Some(1);
        let (mut flow_state, mut sessions, flow) = setup_flow_and_session(entry);

        let shared_umem = WorkerUmem::new_for_test(256).expect("shared test umem");
        let area = UmemAreaHandle::from_umem(&shared_umem);

        let mut ingress_tx_pipeline = tx_pipeline();
        ingress_tx_pipeline.pending_fill_frames.clear();
        let mut ingress_tx_counters = tx_counters();

        let mut target_binding = BindingWorker::new_for_mirror_test(1, 0, EGRESS_IFINDEX, 0);
        target_binding.umem = shared_umem.clone();
        target_binding.tx_pipeline.max_pending_tx = 1;
        let initial_target_free_tx = target_binding.tx_pipeline.free_tx_frames.len();
        target_binding
            .tx_pipeline
            .pending_tx_prepared
            .push_back(prepared_req(
                unknown_rx_addr,
                frame.len() as u32,
                PreparedTxRecycle::FillOnSlot(UNKNOWN_SLOT),
            ));

        let new_rx_addr: u64 = 0xA000 + 512;
        let (desc, meta) = stage_one_frame_at_offset(&area, new_rx_addr, &frame);
        let raw_frame = area
            .area()
            .slice(new_rx_addr as usize, frame.len())
            .expect("raw frame");
        let mut scratch_state = scratch();
        scratch_state.scratch_post_recycles = Vec::with_capacity(RX_BATCH_SIZE as usize);
        let mut owned_packet_frame = None;
        let mut mirror_sample_counter = 1u64;
        let mut last_learned_neighbor = LearnedNeighborDedup::default();
        let mut dbg = DebugPollCounters::default();
        let mut counters = BatchCounters::default();
        let mut telemetry = TelemetryContext {
            dbg: &mut dbg,
            counters: &mut counters,
        };
        let mut inline_tx = InlineTxBindings {
            ingress: InlineTxTarget {
                tx_pipeline: &mut ingress_tx_pipeline,
                tx_counters: &mut ingress_tx_counters,
            },
            left: &mut [],
            right: std::slice::from_mut(&mut target_binding),
        };

        let outcome = stage_flow_cache_hit(
            &mut flow_state,
            &mut inline_tx,
            &mut scratch_state,
            &mut mirror_sample_counter,
            &fixture.ingress_live,
            0,
            0,
            &shared_umem,
            desc,
            &area,
            raw_frame,
            &mut owned_packet_frame,
            meta,
            &flow,
            false,
            None,
            false,
            false,
            ValidationState::default(),
            &mut sessions,
            crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD,
            -1,
            3_000,
            1,
            &fixture.worker_ctx(),
            &mut last_learned_neighbor,
            &mut telemetry,
            FlowCacheHitHints::default(),
        );
        assert!(matches!(outcome, FlowCacheOutcome::Consumed));
        assert_eq!(
            ingress_tx_pipeline
                .pending_fill_frames
                .iter()
                .copied()
                .collect::<Vec<_>>(),
            vec![unknown_rx_addr],
            "single-region unknown slot must rescue to ingress pending_fill_frames"
        );
        assert_eq!(
            target_binding.tx_pipeline.free_tx_frames.len(),
            initial_target_free_tx,
            "unknown slot must never migrate into target free_tx_frames"
        );
        assert_eq!(
            fixture
                .ingress_live
                .tx_shared_recycle_unknown_slot_rescued
                .load(Ordering::Relaxed),
            1
        );
        assert_eq!(
            fixture
                .ingress_live
                .tx_shared_recycle_unknown_slot_drops
                .load(Ordering::Relaxed),
            0
        );
        assert_eq!(fixture.ingress_live.tx_errors.load(Ordering::Relaxed), 1);
    }

    // Case B: mixed-region worker (left[0] has a private UMEM) -> fail-closed drop.
    {
        let mut fixture = LiveCallSiteFixture::new(MirrorTargetQueue::WithRoom);
        fixture.binding_lookup.by_slot.insert(10, 0);
        fixture.binding_lookup.by_slot.insert(20, 1);
        fixture.binding_lookup.by_slot.insert(30, 2);

        let mut entry = transit_entry();
        entry.descriptor.target_binding_index = Some(2);
        let (mut flow_state, mut sessions, flow) = setup_flow_and_session(entry);

        let shared_umem = WorkerUmem::new_for_test(256).expect("shared test umem");
        let area = UmemAreaHandle::from_umem(&shared_umem);

        // Private UMEM on left[0] makes this a mixed-region worker.
        let mut left_private = BindingWorker::new_for_mirror_test(10, 0, 5, 0);
        left_private.tx_pipeline.pending_fill_frames.clear();

        let mut ingress_tx_pipeline = tx_pipeline();
        ingress_tx_pipeline.pending_fill_frames.clear();
        let mut ingress_tx_counters = tx_counters();

        let mut target_binding = BindingWorker::new_for_mirror_test(30, 0, EGRESS_IFINDEX, 0);
        target_binding.umem = shared_umem.clone();
        target_binding.tx_pipeline.max_pending_tx = 1;
        let initial_target_free_tx = target_binding.tx_pipeline.free_tx_frames.len();
        target_binding
            .tx_pipeline
            .pending_tx_prepared
            .push_back(prepared_req(
                unknown_rx_addr,
                frame.len() as u32,
                PreparedTxRecycle::FillOnSlot(UNKNOWN_SLOT),
            ));

        let new_rx_addr: u64 = 0xB000 + 512;
        let (desc, meta) = stage_one_frame_at_offset(&area, new_rx_addr, &frame);
        let raw_frame = area
            .area()
            .slice(new_rx_addr as usize, frame.len())
            .expect("raw frame");
        let mut scratch_state = scratch();
        scratch_state.scratch_post_recycles = Vec::with_capacity(RX_BATCH_SIZE as usize);
        let mut owned_packet_frame = None;
        let mut mirror_sample_counter = 1u64;
        let mut last_learned_neighbor = LearnedNeighborDedup::default();
        let mut dbg = DebugPollCounters::default();
        let mut counters = BatchCounters::default();
        let mut telemetry = TelemetryContext {
            dbg: &mut dbg,
            counters: &mut counters,
        };
        let mut inline_tx = InlineTxBindings {
            ingress: InlineTxTarget {
                tx_pipeline: &mut ingress_tx_pipeline,
                tx_counters: &mut ingress_tx_counters,
            },
            left: std::slice::from_mut(&mut left_private),
            right: std::slice::from_mut(&mut target_binding),
        };

        let outcome = stage_flow_cache_hit(
            &mut flow_state,
            &mut inline_tx,
            &mut scratch_state,
            &mut mirror_sample_counter,
            &fixture.ingress_live,
            20,
            1,
            &shared_umem,
            desc,
            &area,
            raw_frame,
            &mut owned_packet_frame,
            meta,
            &flow,
            false,
            None,
            false,
            false,
            ValidationState::default(),
            &mut sessions,
            crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD,
            -1,
            4_000,
            1,
            &fixture.worker_ctx(),
            &mut last_learned_neighbor,
            &mut telemetry,
            FlowCacheHitHints::default(),
        );
        assert!(matches!(outcome, FlowCacheOutcome::Consumed));
        assert!(
            ingress_tx_pipeline.pending_fill_frames.is_empty(),
            "mixed-region unknown slot must drop fail-closed, not rescue into ingress"
        );
        assert!(
            left_private.tx_pipeline.pending_fill_frames.is_empty(),
            "mixed-region unknown slot must not enter private sibling"
        );
        assert_eq!(
            target_binding.tx_pipeline.free_tx_frames.len(),
            initial_target_free_tx,
            "mixed-region unknown slot must never migrate into target free_tx_frames"
        );
        assert_eq!(
            fixture
                .ingress_live
                .tx_shared_recycle_unknown_slot_drops
                .load(Ordering::Relaxed),
            1
        );
        assert_eq!(
            fixture
                .ingress_live
                .tx_shared_recycle_unknown_slot_rescued
                .load(Ordering::Relaxed),
            0
        );
        assert_eq!(fixture.ingress_live.tx_errors.load(Ordering::Relaxed), 1);
    }
}

/// #19222 `ingress_bi > target_bi` coverage: `target` sits at index 0 in
/// `self.left` (slot 10), `ingress` sits at index 1 (slot 20), and a third
/// sibling sits at index 2 in `self.right` (slot 30), all sharing one UMEM.
/// Exercises `self.left.get_mut(target_bi)` in `InlineTxBindings::bound_target`
/// and both `target_index > current_index` (`self.right`) and
/// `target_index == current_index` (`ingress`) routing in `SplitBindingParts`.
#[test]
fn transit_cross_binding_inline_bound_target_left_target_routes_right_sibling_and_ingress_19222() {
    const TARGET_SLOT: u32 = 10;
    const INGRESS_SLOT: u32 = 20;
    const RIGHT_SLOT: u32 = 30;
    const TARGET_INDEX: usize = 0;
    const INGRESS_INDEX: usize = 1;
    const RIGHT_INDEX: usize = 2;

    let mut fixture = LiveCallSiteFixture::new(MirrorTargetQueue::WithRoom);
    fixture.ident.slot = INGRESS_SLOT;
    fixture.binding_lookup.by_slot.insert(TARGET_SLOT, TARGET_INDEX);
    fixture.binding_lookup.by_slot.insert(INGRESS_SLOT, INGRESS_INDEX);
    fixture.binding_lookup.by_slot.insert(RIGHT_SLOT, RIGHT_INDEX);

    let frame = tcp_v4_ack_frame();
    let mut entry = transit_entry();
    entry.descriptor.target_binding_index = Some(TARGET_INDEX);
    let (mut flow_state, mut sessions, flow) = setup_flow_and_session(entry);

    let shared_umem = WorkerUmem::new_for_test(256).expect("shared test umem");
    let area = UmemAreaHandle::from_umem(&shared_umem);

    // Target is in `left[0]` (index 0 < ingress index 1).
    let mut target_binding = BindingWorker::new_for_mirror_test(TARGET_SLOT, 0, EGRESS_IFINDEX, 0);
    target_binding.umem = shared_umem.clone();
    target_binding.tx_pipeline.max_pending_tx = 2;
    let initial_target_free_tx: Vec<u64> = vec![0x40_000, 0x41_000];
    target_binding.tx_pipeline.free_tx_frames = initial_target_free_tx.iter().copied().collect();
    target_binding.tx_pipeline.pending_fill_frames.clear();

    let mut ingress_tx_pipeline = tx_pipeline();
    ingress_tx_pipeline.pending_fill_frames = VecDeque::with_capacity(64);
    let mut ingress_tx_counters = tx_counters();

    // Third sibling is in `right[0]` (index 2 > ingress index 1).
    let mut right_binding = BindingWorker::new_for_mirror_test(RIGHT_SLOT, 0, 9, 0);
    right_binding.umem = shared_umem.clone();
    right_binding.tx_pipeline.pending_fill_frames.clear();
    let initial_right_free_tx = right_binding.tx_pipeline.free_tx_frames.len();

    let right_rx_addr: u64 = 0x1000 + 512;
    let ingress_pre_rx_addr: u64 = 0x2000 + 512;
    let ingress_pre_tx_offset: u64 = 0x2000 + 516;
    target_binding
        .tx_pipeline
        .pending_tx_prepared
        .push_back(prepared_req(
            right_rx_addr,
            frame.len() as u32,
            PreparedTxRecycle::FillOnSlot(RIGHT_SLOT),
        ));
    target_binding
        .tx_pipeline
        .pending_tx_prepared
        .push_back(prepared_req(
            ingress_pre_tx_offset,
            frame.len() as u32,
            PreparedTxRecycle::fill_on_slot(
                INGRESS_SLOT,
                ingress_pre_tx_offset,
                ingress_pre_rx_addr,
            ),
        ));

    let mut scratch_state = scratch();
    scratch_state.scratch_post_recycles = Vec::with_capacity(RX_BATCH_SIZE as usize);
    let mut mirror_sample_counter = 1u64;
    let mut last_learned_neighbor = LearnedNeighborDedup::default();
    let mut dbg = DebugPollCounters::default();
    let mut counters = BatchCounters::default();
    let mut telemetry = TelemetryContext {
        dbg: &mut dbg,
        counters: &mut counters,
    };

    let mut inline_tx = InlineTxBindings {
        ingress: InlineTxTarget {
            tx_pipeline: &mut ingress_tx_pipeline,
            tx_counters: &mut ingress_tx_counters,
        },
        left: std::slice::from_mut(&mut target_binding),
        right: std::slice::from_mut(&mut right_binding),
    };

    let incoming_rx_addrs: [u64; 2] = [0x5000 + 512, 0x6000 + 512];
    for (idx, &rx_addr) in incoming_rx_addrs.iter().enumerate() {
        let (desc, meta) = stage_one_frame_at_offset(&area, rx_addr, &frame);
        let raw_frame = area
            .area()
            .slice(rx_addr as usize, frame.len())
            .expect("raw frame in shared UMEM");
        let mut owned_packet_frame = None;
        let outcome = stage_flow_cache_hit(
            &mut flow_state,
            &mut inline_tx,
            &mut scratch_state,
            &mut mirror_sample_counter,
            &fixture.ingress_live,
            INGRESS_SLOT,
            INGRESS_INDEX,
            &shared_umem,
            desc,
            &area,
            raw_frame,
            &mut owned_packet_frame,
            meta,
            &flow,
            false,
            None,
            false,
            false,
            ValidationState::default(),
            &mut sessions,
            crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD,
            -1,
            5_000 + idx as u64,
            1,
            &fixture.worker_ctx(),
            &mut last_learned_neighbor,
            &mut telemetry,
            FlowCacheHitHints::default(),
        );
        assert!(matches!(outcome, FlowCacheOutcome::Consumed));
    }

    assert_eq!(
        right_binding
            .tx_pipeline
            .pending_fill_frames
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        vec![right_rx_addr],
        "#19222: evicted right-sibling FillOnSlot(30) must route to right_binding.pending_fill_frames"
    );
    assert_eq!(
        right_binding.tx_pipeline.free_tx_frames.len(),
        initial_right_free_tx,
        "right_binding free_tx_frames must remain unchanged"
    );
    assert_eq!(
        ingress_tx_pipeline
            .pending_fill_frames
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        vec![ingress_pre_rx_addr],
        "#19222: evicted ingress FillOnSlotWithOffset(20) must route to ingress.pending_fill_frames"
    );
    assert_eq!(
        target_binding
            .tx_pipeline
            .free_tx_frames
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        initial_target_free_tx,
        "#19222: left target free_tx_frames must NEVER absorb evicted RX fill buffers"
    );
    assert!(
        target_binding.tx_pipeline.pending_fill_frames.is_empty(),
        "#19222: left target pending_fill_frames must remain empty"
    );
    assert_eq!(
        target_binding.tx_pipeline.pending_tx_prepared.len(),
        2,
        "left target prepared queue must stay bounded at max_pending_tx"
    );
    for (req, &expected_addr) in target_binding
        .tx_pipeline
        .pending_tx_prepared
        .iter()
        .zip(incoming_rx_addrs.iter())
    {
        assert_eq!(req.recycle.fill_slot(), Some(INGRESS_SLOT));
        assert_eq!(req.recycle.recycle_offset(req.offset), expected_addr);
    }
    assert!(
        scratch_state.scratch_post_recycles.is_empty(),
        "scratch_post_recycles must be drained immediately"
    );
}
