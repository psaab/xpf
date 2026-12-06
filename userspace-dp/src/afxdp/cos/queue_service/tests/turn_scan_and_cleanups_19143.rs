//! #19143: CoS `#19100` follow-ups:
//! 1. O(1) credit-gate early exit and single-walk head checks in
//!    `build_colocated_nonexact_turn_batch`, pinned with >= 1,024 active flow
//!    buckets via `front_scan_probe::count()` (plus a 4,096-bucket report-only
//!    measurement).
//! 2. Elimination of the 2 KiB `saved_deficits` stack array and save/restore
//!    loops via non-mutating `SurplusPass::Colocated` deficit handling in
//!    `select_cos_surplus_batch_filtered` and non-charging turn settle, pinned
//!    by asserting DRR deficits are bit-for-bit unchanged before and after a
//!    colocated turn.

use super::*;
use super::cos_drain_sim::{
    EXACT_QUEUE_IDS, FRAME, GBIT, IFX, NONEXACT_QUEUE, SHAPING_BYTES, lab_runtime, queue_config,
    sim_enqueue, sim_item,
};
use crate::afxdp::cos::builders::build_cos_interface_runtime;
use crate::afxdp::cos::queue_ops::front_scan_probe;
use crate::afxdp::types::{CoSInterfaceConfig, CoSPendingTxItem};

const EXACT_IDX: usize = 0;
const NONEXACT_IDX: usize = 1;

/// Build a colocated binding with a flow-fair exact queue holding at least
/// `min_active_buckets` distinct active flow buckets and a non-exact queue
/// holding `nonexact_packets` packets.
fn flow_fair_colocated_binding(
    min_active_buckets: usize,
    nonexact_packets: usize,
    now: u64,
) -> BindingWorker {
    let mut runtime = lab_runtime(&[24 * GBIT], SHAPING_BYTES / 100);
    // Large enough queue buffer to admit >= 4,096 distinct flow buckets.
    runtime.queues[EXACT_IDX].config.buffer_bytes = 64 * 1024 * 1024;
    runtime.queues[NONEXACT_IDX].config.surplus_weight = 16;
    let fast = test_cos_fast_interfaces(
        IFX,
        IFX,
        NONEXACT_QUEUE,
        vec![
            (EXACT_QUEUE_IDS[0], test_queue_fast_path(true, 0, None, None)),
            (NONEXACT_QUEUE, test_queue_fast_path(true, 0, None, None)),
        ],
        None,
        None,
    );
    let fast_path = fast.get(&IFX).expect("fast path").clone();
    apply_cos_queue_flow_fair_promotion(&mut runtime, &fast_path.queue_fast_path, 0);
    runtime.tokens = 1_000_000;
    // Keep exact tokens = 0 during bulk enqueue so `publish_cos_exact_backlog`
    // does not run an O(active_buckets) head scan on every enqueue. Let
    // `sim_enqueue` drive `nonempty_queues` and `runnable_queues` transitions.
    runtime.queues[EXACT_IDX].hot.tokens = 0;

    let mut binding = BindingWorker::new_for_cos_drain_test(0, 0, IFX, runtime, fast_path);
    // Enqueue one packet per distinct empty flow bucket until the exact queue
    // reaches `min_active_buckets` (up to all 4,096 buckets).
    let hash_seed = binding.cos.cos_interfaces[&IFX].queues[EXACT_IDX]
        .flow_fair_state
        .as_ref()
        .expect("flow_fair")
        .flow_hash_seed;
    let mut occupied = [false; 4_096];
    let mut active_count = 0usize;
    // Bucket 0 is reserved for keyless traffic (`COS_FLOW_FAIR_KEYLESS_BUCKET`),
    // so reaching all 4,096 buckets requires one keyless packet plus 4,095 keyed flows.
    if min_active_buckets >= 4_096 {
        occupied[0] = true;
        active_count += 1;
        let keyless = CoSPendingTxItem::Local(TxRequest {
            bytes: vec![0; FRAME].into(),
            expected_ports: None,
            expected_addr_family: libc::AF_INET as u8,
            expected_protocol: PROTO_TCP,
            flow_key: None,
            egress_ifindex: IFX,
            cos_queue_id: Some(EXACT_QUEUE_IDS[0]),
            dscp_rewrite: None,
            mirror_clone: false,
            overlap_admissions: None,
            enqueue_ns: now,
        });
        assert!(
            sim_enqueue(&mut binding, EXACT_QUEUE_IDS[0], keyless),
            "premise: keyless exact item admitted for bucket 0"
        );
    }
    let mut flow_seq = 1u32;
    while active_count < min_active_buckets {
        let src_port = ((flow_seq & 0xffff) as u16).max(1);
        let dst_port = 5200u16.wrapping_add((flow_seq >> 16) as u16);
        let key = test_session_key(src_port, dst_port);
        let bucket = cos_flow_bucket_index(hash_seed, Some(&key));
        flow_seq += 1;
        if occupied[bucket] {
            continue;
        }
        occupied[bucket] = true;
        active_count += 1;
        let item = CoSPendingTxItem::Local(TxRequest {
            bytes: vec![0; FRAME].into(),
            expected_ports: None,
            expected_addr_family: libc::AF_INET as u8,
            expected_protocol: PROTO_TCP,
            flow_key: Some(key),
            egress_ifindex: IFX,
            cos_queue_id: Some(EXACT_QUEUE_IDS[0]),
            dscp_rewrite: None,
            mirror_clone: false,
            overlap_admissions: None,
            enqueue_ns: now,
        });
        let ok = sim_enqueue(&mut binding, EXACT_QUEUE_IDS[0], item);
        assert!(ok, "premise: exact item admitted for bucket {bucket}");
    }
    for i in 0..nonexact_packets {
        let ok = sim_enqueue(
            &mut binding,
            NONEXACT_QUEUE,
            sim_item(NONEXACT_QUEUE, 50_000 + i as u16, now),
        );
        assert!(ok, "premise: nonexact item {i} admitted");
    }
    let root = binding.cos.cos_interfaces.get_mut(&IFX).expect("root");
    root.tokens = 1_000_000;
    root.queues[EXACT_IDX].hot.tokens = 1_000_000;
    assert_eq!(root.nonempty_queues, 2, "premise: both queues nonempty");
    assert_eq!(root.runnable_queues, 2, "premise: both queues runnable");
    binding
}

/// #19143 item 1: pin `cos_queue_front` active-bucket scans per turn attempt
/// and per drain pass on a flow-fair exact queue with >= 1,024 active buckets.
///
/// Before #19143:
/// - credit-ineligible turn attempt: 2 scans (mask + exact_holds_tokens), 4 per drain
///   on `lab_runtime`'s GuaranteeRate selector (2 turn + 2 waterfill);
/// - minimum-turn attempt: 2 scans;
/// - funded-turn opening pace window: 2 scans;
/// - funded-turn behind pace: 2 scans (plus 1 settle scan on private root);
/// - funded-turn ahead of pace / < 100 us: 2 scans.
///
/// After #19143:
/// - credit-ineligible turn attempt: 0 scans (O(1) early exit), 2 per drain on
///   `lab_runtime` (exact selector only, matching `nonexact_turn = false`);
/// - minimum-turn attempt: 0 scans;
/// - funded-turn opening pace window: 1 scan;
/// - funded-turn behind pace: 1 scan (single walk), 1 per drain when Local or
///   Prepared turn submits on a private root (0 settle scans);
/// - funded-turn inside pace window before 100 us or ahead of pace: 0 scans;
/// - root-parked exact queue funded-behind (`parked_exact_demand` set, tokens > 0
///   or tokens == 0): 0 scans;
/// - non-exact guarantee settle on private root: 0 scans.
#[test]
fn turn_attempt_scan_counts_with_1k_active_buckets_19143() {
    let base_now = 2_000_000_000u64 + 50_000;
    let epoch = base_now / 1_000_000;

    // Case A: credit-ineligible (`!funded_credits && v6_min_turn_done`),
    // pace window valid and > 100 us elapsed.
    {
        let mut binding = flow_fair_colocated_binding(1_024, 8, base_now);
        let active = binding.cos.cos_interfaces[&IFX].queues[EXACT_IDX]
            .flow_fair_state
            .as_ref()
            .expect("flow_fair")
            .flow_rr_buckets
            .len();
        assert!(active >= 1_024, "premise: {active} active buckets, want >= 1024");
        {
            let root = binding.cos.cos_interfaces.get_mut(&IFX).expect("root");
            root.nonexact_turn = true;
            root.v6_epoch = epoch;
            root.v6_min_turn_done = true;
            root.v61_byte_credit = 0;
            root.v61_opp_credit = 0;
            root.v61_pace_valid = true;
            root.v61_pace_share = 24 * GBIT;
            root.v6_anchor_ns = base_now;
        }
        front_scan_probe::reset();
        let turn = build_colocated_nonexact_turn_batch(&mut binding, IFX, base_now + 200_000);
        let turn_scans = front_scan_probe::count();
        assert!(turn.is_none(), "premise: credit-ineligible turn returns None");
        assert_eq!(
            turn_scans, 0,
            "credit-ineligible turn attempt must exit O(1) with 0 head scans (got {turn_scans})"
        );

        // Full drain pass with `nonexact_turn = true` (credit-ineligible) must
        // add ZERO head scans compared to `nonexact_turn = false` (only the
        // exact selector's own scans run — 2 on `lab_runtime`'s GuaranteeRate
        // Phase-1-miss -> Phase-2 fallback, vs 4 pre-#19143).
        let mut recycles = Vec::new();
        front_scan_probe::reset();
        let drained = drain_shaped_tx(&mut binding, base_now + 200_000, &mut recycles);
        let drain_scans_pending = front_scan_probe::count();
        assert!(drained.is_some(), "premise: exact queue serviced");

        // Control: same drain pass with `nonexact_turn = false`.
        let mut ctrl = flow_fair_colocated_binding(1_024, 8, base_now);
        {
            let root = ctrl.cos.cos_interfaces.get_mut(&IFX).expect("root");
            root.nonexact_turn = false;
            root.v6_epoch = epoch;
            root.v6_min_turn_done = true;
        }
        front_scan_probe::reset();
        let ctrl_drained = drain_shaped_tx(&mut ctrl, base_now + 200_000, &mut recycles);
        let drain_scans_off = front_scan_probe::count();
        assert!(ctrl_drained.is_some(), "control premise: exact queue serviced");
        assert_eq!(
            drain_scans_pending, drain_scans_off,
            "credit-ineligible nonexact_turn=true ({drain_scans_pending} scans) must match \
             nonexact_turn=false ({drain_scans_off} scans)"
        );
    }

    // Case B: minimum-turn eligible (`!funded_credits && !v6_min_turn_done && credits >= 0`).
    {
        let mut binding = flow_fair_colocated_binding(1_024, 8, base_now);
        {
            let root = binding.cos.cos_interfaces.get_mut(&IFX).expect("root");
            root.nonexact_turn = true;
            root.v6_epoch = epoch;
            root.v6_min_turn_done = false;
            root.v61_byte_credit = 0;
            root.v61_opp_credit = 0;
            root.v61_pace_valid = true;
            root.v61_pace_share = 24 * GBIT;
            root.v6_anchor_ns = base_now;
        }
        front_scan_probe::reset();
        let turn = build_colocated_nonexact_turn_batch(&mut binding, IFX, base_now + 200_000);
        let min_scans = front_scan_probe::count();
        assert!(turn.is_some(), "premise: minimum turn built");
        assert_eq!(
            min_scans, 0,
            "minimum-turn attempt needs no flow-bucket head scan (got {min_scans})"
        );
    }

    // Case C: funded-turn eligible, opening the pace window (`!v61_pace_valid`).
    {
        let mut binding = flow_fair_colocated_binding(1_024, 8, base_now);
        {
            let root = binding.cos.cos_interfaces.get_mut(&IFX).expect("root");
            root.nonexact_turn = true;
            root.v6_epoch = epoch;
            root.v6_min_turn_done = true;
            root.v61_byte_credit = (4 * FRAME as i64) << V61_CREDIT_SHIFT;
            root.v61_opp_credit = 4i64 << V61_CREDIT_SHIFT;
            root.v61_pace_valid = false;
        }
        front_scan_probe::reset();
        let turn = build_colocated_nonexact_turn_batch(&mut binding, IFX, base_now);
        let open_scans = front_scan_probe::count();
        assert!(turn.is_none(), "premise: opening pace window has elapsed=0 < 100 us");
        assert!(
            binding.cos.cos_interfaces[&IFX].v61_pace_valid,
            "premise: pace window opened"
        );
        assert_eq!(
            open_scans, 1,
            "opening pace window must run at most 1 head scan (got {open_scans})"
        );

        // Case E: inside pace window with elapsed < 100 us -> 0 scans.
        front_scan_probe::reset();
        let early = build_colocated_nonexact_turn_batch(&mut binding, IFX, base_now + 50_000);
        let early_scans = front_scan_probe::count();
        assert!(early.is_none(), "premise: elapsed 50 us < 100 us");
        assert_eq!(
            early_scans, 0,
            "turn check before 100 us pace threshold must run 0 head scans (got {early_scans})"
        );

        // Case D: behind pace (`elapsed >= 100 us && committed < pace`) -> 1 scan (single walk!).
        front_scan_probe::reset();
        let funded = build_colocated_nonexact_turn_batch(&mut binding, IFX, base_now + 200_000);
        let funded_scans = front_scan_probe::count();
        assert!(funded.is_some(), "premise: funded turn built");
        assert_eq!(
            binding.cos.cos_interfaces[&IFX].v61_test.funded_builds, 1,
            "premise: built a funded turn"
        );
        assert_eq!(
            funded_scans, 1,
            "funded turn behind pace must run at most 1 head scan (single walk), got {funded_scans}"
        );
    }

    // Case D (full drain pass): funded turn submits on the drain -> 1 scan total.
    {
        let mut binding = flow_fair_colocated_binding(1_024, 8, base_now);
        {
            let root = binding.cos.cos_interfaces.get_mut(&IFX).expect("root");
            root.nonexact_turn = true;
            root.v6_epoch = epoch;
            root.v6_min_turn_done = true;
            root.v61_byte_credit = (4 * FRAME as i64) << V61_CREDIT_SHIFT;
            root.v61_opp_credit = 4i64 << V61_CREDIT_SHIFT;
            root.v61_pace_valid = true;
            root.v61_pace_share = 24 * GBIT;
            root.v6_anchor_ns = base_now;
        }
        let mut recycles = Vec::new();
        front_scan_probe::reset();
        let drained = drain_shaped_tx(&mut binding, base_now + 200_000, &mut recycles);
        let drain_scans_funded = front_scan_probe::count();
        assert!(drained.is_some(), "premise: funded turn drained");
        assert_eq!(
            binding.cos.cos_interfaces[&IFX].v61_test.funded_builds, 1,
            "premise: drain ran the funded turn"
        );
        // Case D (full drain pass, Local): funded turn submits on the drain -> 1 scan total.
        assert_eq!(
            drain_scans_funded, 1,
            "full drain pass taking a Local funded turn must run 1 head scan total, got {drain_scans_funded}"
        );
    }

    // Case F: funded-turn eligible, inside pace window (`elapsed >= 100 us`),
    // AHEAD of pace (`committed >= pace`) -> 0 head scans.
    {
        let mut binding = flow_fair_colocated_binding(1_024, 8, base_now);
        {
            let root = binding.cos.cos_interfaces.get_mut(&IFX).expect("root");
            root.nonexact_turn = true;
            root.v6_epoch = epoch;
            root.v6_min_turn_done = true;
            root.v61_byte_credit = (4 * FRAME as i64) << V61_CREDIT_SHIFT;
            root.v61_opp_credit = 4i64 << V61_CREDIT_SHIFT;
            root.v61_pace_valid = true;
            root.v61_pace_share = 24 * GBIT;
            root.v6_anchor_ns = base_now;
            // At 24 Gb/s for 200 us, pace = 24 * 125_000_000 * 200_000 * 98 / 100 / 1e9 = 588_000 B.
            root.v6_turn_sent = 1_000_000;
        }
        front_scan_probe::reset();
        let turn = build_colocated_nonexact_turn_batch(&mut binding, IFX, base_now + 200_000);
        let ahead_scans = front_scan_probe::count();
        assert!(turn.is_none(), "premise: ahead of pace returns None");
        assert_eq!(
            ahead_scans, 0,
            "funded turn check ahead of pace must run 0 head scans (got {ahead_scans})"
        );
    }

    // Case G: Prepared funded turn full drain + settle (`apply_cos_prepared_result`)
    // on >= 1,024 active buckets -> 1 scan total (1 build + 0 settle on private root).
    {
        let mut binding = flow_fair_colocated_binding(1_024, 1, base_now);
        {
            let root = binding.cos.cos_interfaces.get_mut(&IFX).expect("root");
            // Replace non-exact queue items with Prepared frames.
            let nonexact = &mut root.queues[NONEXACT_IDX];
            nonexact.hot.items.clear();
            for frame in 8..12u64 {
                nonexact
                    .hot
                    .items
                    .push_back(CoSPendingTxItem::Prepared(PreparedTxRequest {
                        offset: frame << 12,
                        len: FRAME as u32,
                        recycle: PreparedTxRecycle::FreeTxFrame,
                        expected_ports: None,
                        expected_addr_family: libc::AF_INET as u8,
                        expected_protocol: PROTO_TCP,
                        flow_key: None,
                        egress_ifindex: IFX,
                        cos_queue_id: Some(NONEXACT_QUEUE),
                        dscp_rewrite: None,
                        mirror_clone: false,
                        overlap_admissions: None,
                        enqueue_ns: base_now,
                    }));
            }
            nonexact.hot.queued_bytes = 4 * FRAME as u64;
            nonexact.hot.runnable = true;
            root.nonempty_queues = 2;
            root.runnable_queues = 2;
            root.nonexact_turn = true;
            root.v6_epoch = epoch;
            root.v6_min_turn_done = true;
            root.v61_byte_credit = (4 * FRAME as i64) << V61_CREDIT_SHIFT;
            root.v61_opp_credit = 4i64 << V61_CREDIT_SHIFT;
            root.v61_pace_valid = true;
            root.v61_pace_share = 24 * GBIT;
            root.v6_anchor_ns = base_now;
        }
        let mut recycles = Vec::new();
        front_scan_probe::reset();
        let drained = drain_shaped_tx(&mut binding, base_now + 200_000, &mut recycles);
        let prepared_drain_scans = front_scan_probe::count();
        assert!(drained.is_some(), "premise: Prepared funded turn drained");
        let root = &binding.cos.cos_interfaces[&IFX];
        assert_eq!(root.v61_test.funded_builds, 1, "premise: Prepared funded turn built");
        assert!(
            root.v61_test.turn_packets >= 1,
            "premise: Prepared funded turn settled through apply_cos_prepared_result"
        );
        assert_eq!(
            prepared_drain_scans, 1,
            "full drain pass taking a Prepared funded turn must run 1 head scan total \
             (1 build + 0 settle), got {prepared_drain_scans}"
        );
    }

    // Case H: non-exact guarantee settle runs 0 head scans on private root.
    {
        let mut binding = flow_fair_colocated_binding(1_024, 4, base_now);
        {
            let root = binding.cos.cos_interfaces.get_mut(&IFX).expect("root");
            let nonexact = &mut root.queues[NONEXACT_IDX];
            nonexact.config.guarantee_enabled = true;
            nonexact.config.transmit_rate_bytes = GBIT;
            nonexact.hot.tokens = 100_000;
            nonexact.hot.last_refill_ns = base_now;
        }
        let batch = build_nonexact_cos_batch_with_demand(
            &mut binding,
            IFX,
            base_now + 1_000,
            ExactDemandQueueMask::EMPTY,
        )
        .expect("premise: non-exact guarantee batch built");
        assert!(
            matches!(batch, CoSBatch::Local { phase: CoSServicePhase::Guarantee, .. }),
            "premise: Guarantee-phase batch"
        );
        let mut recycles = Vec::new();
        front_scan_probe::reset();
        assert!(
            submit_cos_batch(&mut binding, IFX, batch, base_now + 1_000, &mut recycles),
            "premise: non-exact guarantee batch settled"
        );
        let guar_settle_scans = front_scan_probe::count();
        assert_eq!(
            guar_settle_scans, 0,
            "non-exact guarantee settle must run 0 exact head scans (got {guar_settle_scans})"
        );
    }

    // Case I: root-parked exact queue (`parked_exact_demand` bit set) on funded-behind
    // turn check runs 0 head scans — both when `tokens > 0` (builds funded turn via
    // O(1) cached bit) and when `tokens == 0` (exits O(1) without building).
    for (exact_tokens, expect_built) in [(1_000_000u64, true), (0u64, false)] {
        let mut binding = flow_fair_colocated_binding(1_024, 4, base_now);
        {
            let root = binding.cos.cos_interfaces.get_mut(&IFX).expect("root");
            root.queues[EXACT_IDX].hot.parked = true;
            root.queues[EXACT_IDX].hot.runnable = false;
            root.queues[EXACT_IDX].hot.tokens = exact_tokens;
            root.parked_exact_demand = ExactDemandQueueMask::EMPTY.with_queue(EXACT_IDX);
            root.nonexact_turn = true;
            root.v6_epoch = epoch;
            root.v6_min_turn_done = true;
            root.v61_byte_credit = (4 * FRAME as i64) << V61_CREDIT_SHIFT;
            root.v61_opp_credit = 4i64 << V61_CREDIT_SHIFT;
            root.v61_pace_valid = true;
            root.v61_pace_share = 24 * GBIT;
            root.v6_anchor_ns = base_now;
        }
        front_scan_probe::reset();
        let turn = build_colocated_nonexact_turn_batch(&mut binding, IFX, base_now + 200_000);
        let parked_scans = front_scan_probe::count();
        assert_eq!(
            turn.is_some(),
            expect_built,
            "root-parked exact queue with tokens={exact_tokens}: built={}",
            turn.is_some()
        );
        assert_eq!(
            parked_scans, 0,
            "root-parked exact queue (tokens={exact_tokens}) must run 0 head scans (got {parked_scans})"
        );
    }
}

/// #19143 item 1 (report-only): measure scan counts and wall time on a
/// 4,096-bucket flow-fair exact queue with `nonexact_turn` pending vs not pending.
#[test]
#[ignore = "MEASUREMENT: report-only 4096-bucket flow-fair drain-pass scan & latency measurement"]
fn meas_4096_bucket_turn_pending_cost_19143() {
    let base_now = 2_000_000_000u64 + 50_000;
    let epoch = base_now / 1_000_000;
    let mut binding = flow_fair_colocated_binding(4_096, 8, base_now);
    let active = binding.cos.cos_interfaces[&IFX].queues[EXACT_IDX]
        .flow_fair_state
        .as_ref()
        .expect("flow_fair")
        .flow_rr_buckets
        .len();
    assert_eq!(active, 4_096, "premise: 4096 active buckets");

    let iters = 500u64;
    // (1) nonexact_turn = false
    {
        let root = binding.cos.cos_interfaces.get_mut(&IFX).expect("root");
        root.nonexact_turn = false;
        root.v6_epoch = epoch;
        root.v6_min_turn_done = true;
        root.v61_byte_credit = 0;
        root.v61_opp_credit = 0;
        root.v61_pace_valid = true;
        root.v61_pace_share = 24 * GBIT;
        root.v6_anchor_ns = base_now;
    }
    front_scan_probe::reset();
    let t0 = std::time::Instant::now();
    for _ in 0..iters {
        let _ = build_colocated_nonexact_turn_batch(&mut binding, IFX, base_now + 200_000);
    }
    let dt_off = t0.elapsed().as_nanos() as f64 / iters as f64;
    let scans_off = front_scan_probe::count();

    // (2) nonexact_turn = true, credit-ineligible
    {
        let root = binding.cos.cos_interfaces.get_mut(&IFX).expect("root");
        root.nonexact_turn = true;
        root.v6_min_turn_done = true;
        root.v61_byte_credit = 0;
        root.v61_opp_credit = 0;
    }
    front_scan_probe::reset();
    let t1 = std::time::Instant::now();
    for _ in 0..iters {
        let _ = build_colocated_nonexact_turn_batch(&mut binding, IFX, base_now + 200_000);
    }
    let dt_inelig = t1.elapsed().as_nanos() as f64 / iters as f64;
    let scans_inelig = front_scan_probe::count();

    // (3) nonexact_turn = true, funded-eligible & behind pace (root.tokens = 0 so
    // it checks demand/pace without draining the 4,096-bucket fixture).
    {
        let root = binding.cos.cos_interfaces.get_mut(&IFX).expect("root");
        root.nonexact_turn = true;
        root.v6_min_turn_done = true;
        root.v61_byte_credit = (4 * FRAME as i64) << V61_CREDIT_SHIFT;
        root.v61_opp_credit = 4i64 << V61_CREDIT_SHIFT;
        root.tokens = 0;
    }
    front_scan_probe::reset();
    let t2 = std::time::Instant::now();
    for _ in 0..iters {
        let _ = build_colocated_nonexact_turn_batch(&mut binding, IFX, base_now + 200_000);
    }
    let dt_elig = t2.elapsed().as_nanos() as f64 / iters as f64;
    let scans_elig = front_scan_probe::count();

    println!(
        "MEAS19143 active={active} iters={iters} | \
         turn_off: scans/iter={:.2} ({dt_off:.1} ns) | \
         turn_pending_ineligible: scans/iter={:.2} ({dt_inelig:.1} ns) | \
         turn_pending_funded_behind: scans/iter={:.2} ({dt_elig:.1} ns)",
        scans_off as f64 / iters as f64,
        scans_inelig as f64 / iters as f64,
        scans_elig as f64 / iters as f64,
    );
}

/// Build a 4-queue colocated binding (1 exact + 3 non-exact queues at priority 5)
/// so we can inspect DRR `surplus_deficit` across both served and skipped queues.
fn multi_nonexact_colocated_binding(per_batch: bool, now: u64) -> BindingWorker {
    let mut q_exact = queue_config(EXACT_QUEUE_IDS[0], 24 * GBIT, true);
    q_exact.buffer_bytes = 1_000_000;
    let mut q_ne0 = queue_config(11, SHAPING_BYTES, false);
    q_ne0.surplus_weight = 1; // quantum = 1500 B
    let mut q_ne1 = queue_config(12, SHAPING_BYTES, false);
    q_ne1.surplus_weight = 16; // quantum = 24000 B
    let mut q_ne2 = queue_config(13, SHAPING_BYTES, false);
    q_ne2.surplus_weight = 4;

    let mut root = build_cos_interface_runtime(
        &CoSInterfaceConfig {
            queue_id_bitmap: [0; 4],
            shaping_rate_bytes: SHAPING_BYTES,
            burst_bytes: SHAPING_BYTES / 100,
            default_queue: 11,
            dscp_classifier: String::new(),
            ieee8021_classifier: String::new(),
            inet_precedence_classifier: String::new(),
            dscp_queue_by_dscp: [u8::MAX; 64],
            ieee8021_queue_by_pcp: [u8::MAX; 8],
            inet_precedence_queue_by_prec: [u8::MAX; 8],
            queue_by_forwarding_class: FastMap::default(),
            queues: vec![q_exact, q_ne0, q_ne1, q_ne2],
            oversubscription_policy: CoSOversubscriptionPolicy::Proportional,
            oversubscription_guarantee_fraction: 0.0,
            priority_low_min_share_bytes: 0,
        },
        0,
    );
    let root_lease = per_batch.then(|| Arc::new(SharedCoSRootLease::new(SHAPING_BYTES, 1_000_000, 1)));
    root.shared_root_lease = root_lease.clone();
    root.tokens = if per_batch { 0 } else { 1_000_000 };
    root.nonexact_turn = true;
    root.queues[0].hot.tokens = 1_000_000;
    root.queues[0].hot.runnable = true;
    for _ in 0..8 {
        root.queues[0].hot.items.push_back(test_cos_item(FRAME));
    }
    root.queues[0].hot.queued_bytes = 8 * FRAME as u64;

    // Non-exact queue 1 (idx 1): weight 1 (quantum = 1,500 B), holds a packet
    // larger than `tx_frame_capacity()` so a minimum turn (`turn_bytes =
    // tx_frame_capacity()`) cannot serve it and skips to idx 2 — while an ordinary
    // DRR visit with 0 deficit would bank +1,500 B onto idx 1 before skipping.
    let oversize_len = crate::afxdp::tx_frame_capacity() + 64;
    root.queues[1].hot.runnable = true;
    for _ in 0..4 {
        root.queues[1].hot.items.push_back(test_cos_item(oversize_len));
    }
    root.queues[1].hot.queued_bytes = (4 * oversize_len) as u64;

    // Non-exact queue 2 (idx 2): weight 16, holds 1,500 B Local packets.
    root.queues[2].hot.runnable = true;
    for _ in 0..8 {
        root.queues[2].hot.items.push_back(test_cos_item(FRAME));
    }
    root.queues[2].hot.queued_bytes = 8 * FRAME as u64;

    // Non-exact queue 3 (idx 3): weight 4, holds 1,500 B Prepared packets.
    root.queues[3].hot.runnable = true;
    for frame in 8..16u64 {
        root.queues[3]
            .hot
            .items
            .push_back(CoSPendingTxItem::Prepared(PreparedTxRequest {
                offset: frame << 12,
                len: FRAME as u32,
                recycle: PreparedTxRecycle::FreeTxFrame,
                expected_ports: None,
                expected_addr_family: libc::AF_INET as u8,
                expected_protocol: PROTO_TCP,
                flow_key: None,
                egress_ifindex: IFX,
                cos_queue_id: Some(13),
                dscp_rewrite: None,
                mirror_clone: false,
                overlap_admissions: None,
                enqueue_ns: now,
            }));
    }
    root.queues[3].hot.queued_bytes = 8 * FRAME as u64;

    root.nonempty_queues = 4;
    root.runnable_queues = 4;

    let fast = test_cos_fast_interfaces(
        IFX,
        IFX,
        11,
        vec![
            (EXACT_QUEUE_IDS[0], test_queue_fast_path(true, 0, None, None)),
            (11, test_queue_fast_path(true, 0, None, None)),
            (12, test_queue_fast_path(true, 0, None, None)),
            (13, test_queue_fast_path(true, 0, None, None)),
        ],
        None,
        root_lease,
    );
    let fast_path = fast.get(&IFX).expect("fast path").clone();
    BindingWorker::new_for_cos_drain_test(0, 0, IFX, root, fast_path)
}

/// #19143 item 3: a colocated turn neither banks nor charges DRR
/// `surplus_deficit` on ANY queue (served or skipped, Local or Prepared,
/// per-batch root lease or private root, succeeded or failed turn attempt),
/// without the 2 KiB `saved_deficits` stack array.
#[test]
fn colocated_turn_leaves_drr_deficits_unchanged_19143() {
    let now = 2_000_000_000u64 + 50_000;
    let epoch = now / 1_000_000;
    let initial_deficits = [111u64, 0, 7_777, 12_345];

    for per_batch in [false, true] {
        let mut binding = multi_nonexact_colocated_binding(per_batch, now);
        {
            let root = binding.cos.cos_interfaces.get_mut(&IFX).expect("root");
            for (idx, &def) in initial_deficits.iter().enumerate() {
                root.queues[idx].hot.surplus_deficit = def;
            }
            root.v6_epoch = epoch;
            root.v6_min_turn_done = false;
            root.v61_byte_credit = 0;
            root.v61_opp_credit = 0;
        }
        // 1) Minimum turn (skips idx 1 whose head is > turn_bytes=frame,
        //    serves idx 2 Local 1,500 B). Neither idx 1 nor idx 2 may mutate deficit.
        let batch = build_colocated_nonexact_turn_batch(&mut binding, IFX, now)
            .expect("premise: minimum turn built");
        assert!(
            matches!(batch, CoSBatch::Local { queue_idx: 2, .. }),
            "premise: minimum turn skipped oversize idx 1 and picked 1,500 B Local idx 2"
        );
        let after_build: Vec<u64> = binding.cos.cos_interfaces[&IFX]
            .queues
            .iter()
            .map(|q| q.hot.surplus_deficit)
            .collect();
        assert_eq!(
            after_build.as_slice(),
            &initial_deficits,
            "per_batch={per_batch}: building a minimum turn mutated DRR deficits"
        );

        let mut recycles = Vec::new();
        assert!(
            submit_cos_batch(&mut binding, IFX, batch, now, &mut recycles),
            "premise: minimum turn submitted"
        );
        let after_settle: Vec<u64> = binding.cos.cos_interfaces[&IFX]
            .queues
            .iter()
            .map(|q| q.hot.surplus_deficit)
            .collect();
        assert_eq!(
            after_settle.as_slice(),
            &initial_deficits,
            "per_batch={per_batch}: settling a Local minimum turn mutated DRR deficits"
        );

        // 2) Funded turn serving Prepared idx 3 (2 frames = 3,000 B of credit,
        //    behind pace; idx 1's oversize head > 3,000 B is skipped if visited).
        {
            let root = binding.cos.cos_interfaces.get_mut(&IFX).expect("root");
            root.nonexact_turn = true;
            root.v6_min_turn_done = true;
            root.v61_byte_credit = (2 * FRAME as i64) << V61_CREDIT_SHIFT;
            root.v61_opp_credit = 2i64 << V61_CREDIT_SHIFT;
            root.v61_pace_valid = true;
            root.v61_pace_share = 24 * GBIT;
            root.v6_anchor_ns = now;
        }
        let batch = build_colocated_nonexact_turn_batch(&mut binding, IFX, now + 200_000)
            .expect("premise: funded turn built");
        assert!(
            matches!(batch, CoSBatch::Prepared { queue_idx: 3, .. }),
            "premise: funded turn picked Prepared idx 3"
        );
        assert!(
            submit_cos_batch(&mut binding, IFX, batch, now + 200_000, &mut recycles),
            "premise: funded Prepared turn submitted"
        );
        let after_prepared: Vec<u64> = binding.cos.cos_interfaces[&IFX]
            .queues
            .iter()
            .map(|q| q.hot.surplus_deficit)
            .collect();
        assert_eq!(
            after_prepared.as_slice(),
            &initial_deficits,
            "per_batch={per_batch}: funded Prepared turn mutated DRR deficits"
        );

        // 3) Zero-deficit and sub-head served queue (`surplus_weight = 1` ->
        //    DRR quantum = 1,500 B < turn_bytes = 3,000 B): verifies BOTH that
        //    a 2-frame funded turn builds 2 packets (`max(surplus_deficit, turn_bytes)`)
        //    AND that DRR `surplus_deficit` stays bit-for-bit unchanged (0 and 500)
        //    across build and settle — killing reverts of `selectors.rs` on both
        //    `per_batch = false` and `per_batch = true`.
        for low_deficit in [0u64, 500u64] {
            let mut low_binding = multi_nonexact_colocated_binding(per_batch, now);
            {
                let root = low_binding.cos.cos_interfaces.get_mut(&IFX).expect("root");
                root.queues[2].config.surplus_weight = 1; // DRR quantum = 1,500 B < 3,000 B
                root.queues[0].hot.surplus_deficit = 111;
                root.queues[1].hot.surplus_deficit = 0;
                root.queues[2].hot.surplus_deficit = low_deficit;
                root.queues[3].hot.surplus_deficit = 12_345;
                root.rr_index_by_priority[5] = 2;
                root.nonexact_turn = true;
                root.v6_epoch = epoch;
                root.v6_min_turn_done = true;
                root.v61_byte_credit = (2 * FRAME as i64) << V61_CREDIT_SHIFT;
                root.v61_opp_credit = 2i64 << V61_CREDIT_SHIFT;
                root.v61_pace_valid = true;
                root.v61_pace_share = 24 * GBIT;
                root.v6_anchor_ns = now;
            }
            let expected = [111u64, 0, low_deficit, 12_345];
            let batch = build_colocated_nonexact_turn_batch(&mut low_binding, IFX, now + 200_000)
                .expect("premise: 2-frame funded turn built on low-deficit queue");
            let built_packets = match &batch {
                CoSBatch::Local { queue_idx: 2, items, .. } => items.len(),
                _ => panic!("premise: expected Local batch on idx 2"),
            };
            assert_eq!(
                built_packets, 2,
                "per_batch={per_batch}, deficit={low_deficit}: 2-frame turn must use \
                 max(deficit, turn_bytes)=3000 B (2 packets), not DRR quantum=1500 B"
            );
            let after_build: Vec<u64> = low_binding.cos.cos_interfaces[&IFX]
                .queues
                .iter()
                .map(|q| q.hot.surplus_deficit)
                .collect();
            assert_eq!(
                after_build.as_slice(),
                &expected,
                "per_batch={per_batch}, deficit={low_deficit}: build mutated DRR deficits"
            );
            assert!(
                submit_cos_batch(&mut low_binding, IFX, batch, now + 200_000, &mut recycles),
                "premise: low-deficit funded turn settled"
            );
            let after_settle: Vec<u64> = low_binding.cos.cos_interfaces[&IFX]
                .queues
                .iter()
                .map(|q| q.hot.surplus_deficit)
                .collect();
            assert_eq!(
                after_settle.as_slice(),
                &expected,
                "per_batch={per_batch}, deficit={low_deficit}: settle mutated DRR deficits"
            );
        }

        // 4) Failed turn attempts leave both DRR deficits AND `rr_index_by_priority`
        //    bit-for-bit unchanged:
        //    (a) all non-exact heads oversize (`> turn_bytes`) on BOTH `per_batch` arms;
        //    (b) `root.tokens = 0` on private root (`!per_batch`).
        let fail_modes: &[bool] = if per_batch { &[true] } else { &[true, false] };
        for &all_oversize in fail_modes {
            let mut fail_binding = multi_nonexact_colocated_binding(per_batch, now);
            let oversize_len = crate::afxdp::tx_frame_capacity() + 64;
            {
                let root = fail_binding.cos.cos_interfaces.get_mut(&IFX).expect("root");
                for (idx, &def) in initial_deficits.iter().enumerate() {
                    root.queues[idx].hot.surplus_deficit = def;
                }
                root.rr_index_by_priority[5] = 1;
                root.nonexact_turn = true;
                root.v6_epoch = epoch;
                root.v6_min_turn_done = false;
                root.v61_byte_credit = 0;
                root.v61_opp_credit = 0;
                if all_oversize {
                    // Replace idx 2 & 3 heads with oversize items so every non-exact
                    // queue has head_len > turn_bytes (= tx_frame_capacity()).
                    for idx in [2usize, 3] {
                        root.queues[idx].hot.items.clear();
                        root.queues[idx].hot.items.push_back(test_cos_item(oversize_len));
                        root.queues[idx].hot.queued_bytes = oversize_len as u64;
                    }
                } else {
                    root.tokens = 0;
                }
            }
            let rr_before = fail_binding.cos.cos_interfaces[&IFX].rr_index_by_priority[5];
            let failed = build_colocated_nonexact_turn_batch(&mut fail_binding, IFX, now);
            assert!(
                failed.is_none(),
                "per_batch={per_batch}, all_oversize={all_oversize}: premise: turn attempt fails"
            );
            let root = &fail_binding.cos.cos_interfaces[&IFX];
            let after_fail: Vec<u64> = root.queues.iter().map(|q| q.hot.surplus_deficit).collect();
            assert_eq!(
                after_fail.as_slice(),
                &initial_deficits,
                "per_batch={per_batch}, all_oversize={all_oversize}: failed turn mutated DRR deficits"
            );
            assert_eq!(
                root.rr_index_by_priority[5], rr_before,
                "per_batch={per_batch}, all_oversize={all_oversize}: failed turn advanced rr_index_by_priority"
            );
        }

        // 5) Same-run positive controls: ordinary `SurplusPass::Ordinary` batches
        //    DO charge `surplus_deficit` on BOTH Local (idx 2) and Prepared (idx 3)
        //    settle paths (killing `if false` mutants in `apply_cos_send_result` and
        //    `apply_cos_prepared_result`).
        {
            let root = binding.cos.cos_interfaces.get_mut(&IFX).expect("root");
            // Empty exact queue so ordinary surplus is unmetered, and point RR at idx 2.
            root.queues[0].hot.items.clear();
            root.queues[0].hot.queued_bytes = 0;
            root.rr_index_by_priority[5] = 2;
            root.tokens = 1_000_000;
        }
        let ordinary_local = build_nonexact_cos_batch(&mut binding, IFX, now + 250_000)
            .expect("control premise: ordinary Local surplus batch built");
        assert!(
            matches!(ordinary_local, CoSBatch::Local { queue_idx: 2, phase: CoSServicePhase::Surplus, .. }),
            "control premise: Local Surplus batch on idx 2"
        );
        assert!(
            submit_cos_batch(&mut binding, IFX, ordinary_local, now + 250_000, &mut recycles),
            "control premise: ordinary Local surplus batch submitted"
        );
        assert!(
            binding.cos.cos_interfaces[&IFX].queues[2].hot.surplus_deficit < initial_deficits[2],
            "control: an ordinary Local surplus batch must charge DRR surplus_deficit"
        );

        {
            let root = binding.cos.cos_interfaces.get_mut(&IFX).expect("root");
            root.rr_index_by_priority[5] = 3;
            root.tokens = 1_000_000;
        }
        let ordinary_prepared = build_nonexact_cos_batch(&mut binding, IFX, now + 260_000)
            .expect("control premise: ordinary Prepared surplus batch built");
        assert!(
            matches!(
                ordinary_prepared,
                CoSBatch::Prepared { queue_idx: 3, phase: CoSServicePhase::Surplus, .. }
            ),
            "control premise: Prepared Surplus batch on idx 3"
        );
        assert!(
            submit_cos_batch(&mut binding, IFX, ordinary_prepared, now + 260_000, &mut recycles),
            "control premise: ordinary Prepared surplus batch submitted"
        );
        assert!(
            binding.cos.cos_interfaces[&IFX].queues[3].hot.surplus_deficit < initial_deficits[3],
            "control: an ordinary Prepared surplus batch must charge DRR surplus_deficit"
        );
    }
}
