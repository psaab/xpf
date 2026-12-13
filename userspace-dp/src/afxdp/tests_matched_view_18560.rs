//! #18560: matched-view grace. A packet the shim stamped with a forwarding
//! view this worker has left is parked and processed under THAT view's tables
//! and validation, never dropped and never processed under the newer tables.
//!
//! The poll-level cells drive the real descriptor loop
//! (`poll_binding_process_descriptor_in_view`) with the GRE-to-self fixture
//! from `tests_support` (outer packet stamped config 7 / FIB 9; the decapped
//! inner packet is delivered to the gr- channel), so "processed" is observable
//! as exactly one delivery.
#![allow(unused_imports)]

use super::test_fixtures::*;
use super::tests_support::*;
use super::*;
use std::sync::mpsc;

const STAMPED: ValidationState = ValidationState {
    snapshot_installed: true,
    config_generation: 7,
    fib_generation: 9,
    neighbor_generation: 0,
};
const NEWER: ValidationState = ValidationState {
    snapshot_installed: true,
    config_generation: 8,
    fib_generation: 9,
    neighbor_generation: 0,
};
const NOW_NS: u64 = 123_000_000_000;

fn views_with(
    prev: ValidationState,
    forwarding: &Arc<ForwardingState>,
    next: ValidationState,
) -> PrevViews {
    let mut views = PrevViews::default();
    views.retain(prev, forwarding, next, NOW_NS);
    views
}

#[test]
fn retain_keeps_only_forward_moves_18560() {
    let fwd = Arc::new(ForwardingState::default());
    assert_eq!(
        views_with(STAMPED, &fwd, NEWER).find(7, 9, NOW_NS),
        Some(0),
        "route/config publish"
    );
    let fib_bump = ValidationState {
        fib_generation: 10,
        ..STAMPED
    };
    assert_eq!(
        views_with(STAMPED, &fwd, fib_bump).find(7, 9, NOW_NS),
        Some(0),
        "FIB bump"
    );
    let neighbor_only = ValidationState {
        neighbor_generation: 4,
        ..STAMPED
    };
    assert!(
        views_with(STAMPED, &fwd, neighbor_only).is_empty(),
        "neighbor-only republish changes no stamp"
    );
    let first = ValidationState {
        snapshot_installed: false,
        ..STAMPED
    };
    assert!(
        views_with(first, &fwd, NEWER).is_empty(),
        "first install has no stamp to match"
    );
    // A reset to a lower generation keeps the strict fence and forgets
    // everything retained before it.
    let mut views = views_with(STAMPED, &fwd, NEWER);
    let reset = ValidationState {
        config_generation: 2,
        ..NEWER
    };
    views.retain(NEWER, &fwd, reset, NOW_NS);
    assert!(
        views.is_empty(),
        "a generation that went down must clear the retained views"
    );
}

#[test]
fn find_is_exact_pair_newest_first_and_expires_18560() {
    let fwd = Arc::new(ForwardingState::default());
    let mut views = PrevViews::default();
    let v1 = STAMPED;
    let v2 = ValidationState {
        fib_generation: 10,
        ..v1
    };
    let v3 = ValidationState {
        config_generation: 8,
        ..v2
    };
    let v4 = ValidationState {
        fib_generation: 11,
        ..v3
    };
    let v5 = ValidationState {
        config_generation: 9,
        ..v4
    };
    let v6 = ValidationState {
        fib_generation: 12,
        ..v5
    };
    views.retain(v1, &fwd, v2, NOW_NS);
    views.retain(v2, &fwd, v3, NOW_NS);
    assert_eq!(views.find(7, 10, NOW_NS), Some(0));
    assert_eq!(
        views.find(7, 9, NOW_NS),
        Some(1),
        "two slots: the view two publishes back is still held"
    );
    assert_eq!(
        views.find(8, 9, NOW_NS),
        None,
        "a mixed pair matches no published view"
    );
    views.retain(v3, &fwd, v4, NOW_NS);
    assert_eq!(
        views.find(7, 9, NOW_NS),
        None,
        "only MATCHED_VIEW_SLOTS views are kept"
    );
    assert_eq!(views.find(8, 10, NOW_NS), Some(0));
    views.retain(v4, &fwd, v5, NOW_NS);
    views.retain(v5, &fwd, v6, NOW_NS);
    assert_eq!(views.find(9, 11, NOW_NS), Some(0));
    let late = NOW_NS + MATCHED_VIEW_GRACE_NS;
    assert_eq!(
        views.find(9, 11, late - 1),
        Some(0),
        "the view lives for the whole grace"
    );
    assert_eq!(
        views.find(9, 11, late),
        None,
        "a view past its deadline matches nothing"
    );
    views.expire(late);
    assert!(views.is_empty());
    assert_eq!(
        MATCHED_VIEW_SLOTS, 2,
        "#18560 probe: one publish behind, plus the one before"
    );
    assert_eq!(
        MATCHED_VIEW_GRACE_NS, 200_000_000,
        "#18560 probe: about 12x the slowest adoption (15.7 ms)"
    );
}

fn meta_stamped(config: u64, fib: u32) -> UserspaceDpMeta {
    UserspaceDpMeta {
        config_generation: config,
        fib_generation: fib,
        ..UserspaceDpMeta::default()
    }
}

#[test]
fn parks_only_mismatches_of_another_retained_view_18560() {
    let fwd = Arc::new(ForwardingState::default());
    let views = views_with(STAMPED, &fwd, NEWER);
    let normal = PassView {
        prev_views: Some(&views),
        held_pass: false,
        view: None,
    };
    let cfg = PacketDisposition::ConfigGenerationMismatch;
    assert!(
        normal.parks(&meta_stamped(7, 9), cfg, NOW_NS),
        "stamped with the left view"
    );
    assert!(
        !normal.parks(&meta_stamped(9, 9), cfg, NOW_NS),
        "#6592: a stamp ahead of the worker is never parked"
    );
    assert!(
        !normal.parks(&meta_stamped(6, 9), cfg, NOW_NS),
        "older than every retained view"
    );
    assert!(
        !normal.parks(
            &meta_stamped(7, 9),
            PacketDisposition::UnsupportedPacket,
            NOW_NS
        ),
        "only generation mismatches park"
    );
    let own = PassView {
        prev_views: Some(&views),
        held_pass: true,
        view: Some(0),
    };
    assert!(
        !own.parks(&meta_stamped(7, 9), cfg, NOW_NS),
        "a held pass does not re-park its own view"
    );
    assert!(!PassView::current().parks(&meta_stamped(7, 9), cfg, NOW_NS));
}

struct GreFixture {
    binding: BindingWorker,
    sessions: SessionTable,
    forwarding: Arc<ForwardingState>,
    rx: mpsc::Receiver<Vec<u8>>,
    deliveries: Arc<ArcSwap<BTreeMap<i32, LocalTunnelDelivery>>>,
    frame: Vec<u8>,
    meta: UserspaceDpMeta,
}

fn gre_fixture() -> GreFixture {
    let forwarding = Arc::new(build_forwarding_state(&gre_to_self_snapshot()));
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 11, 0);
    binding.interface = Arc::<str>::from("ge-0-0-0");
    let inner = build_gre_inner_icmp_packet_v4();
    let frame = build_gre_to_self_outer_frame_v4(80, &inner);
    let meta = gre_to_self_outer_meta(80, frame.len());
    assert_eq!(
        (meta.config_generation, meta.fib_generation),
        (STAMPED.config_generation, STAMPED.fib_generation),
        "premise: the fixture stamps 7/9"
    );
    let (tx, rx) = mpsc::sync_channel(8);
    let wake = Arc::new(TunnelWake::new().expect("eventfd"));
    let deliveries = Arc::new(ArcSwap::from_pointee(BTreeMap::from([(
        77,
        LocalTunnelDelivery { tx, wake },
    )])));
    GreFixture {
        binding,
        sessions: SessionTable::new(),
        forwarding,
        rx,
        deliveries,
        frame,
        meta,
    }
}

/// One descriptor pass. `push` puts the fixture frame on the RX ring first.
fn run_pass(
    fx: &mut GreFixture,
    forwarding: &ForwardingState,
    validation: ValidationState,
    pass: PassView<'_>,
    push: bool,
) -> BatchCounters {
    run_pass_ha(fx, forwarding, validation, pass, push, &txn_ha_state())
}

/// `run_pass` under an explicit live HA snapshot.
fn run_pass_ha(
    fx: &mut GreFixture,
    forwarding: &ForwardingState,
    validation: ValidationState,
    pass: PassView<'_>,
    push: bool,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
) -> BatchCounters {
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::default());
    run_pass_neigh(fx, forwarding, validation, pass, push, ha_state, &dynamic_neighbors)
}

/// #19034: `run_pass_ha` against a caller-owned dynamic neighbor map (for
/// example a coordinator's), so a cell can let a refresh act on it between
/// passes.
fn run_pass_neigh(
    fx: &mut GreFixture,
    forwarding: &ForwardingState,
    validation: ValidationState,
    pass: PassView<'_>,
    push: bool,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
) -> BatchCounters {
    let meta_len = std::mem::size_of::<UserspaceDpMeta>();
    let frame_offset = 128;
    if push {
        let meta_bytes = unsafe {
            std::slice::from_raw_parts((&fx.meta as *const UserspaceDpMeta).cast::<u8>(), meta_len)
        };
        unsafe {
            fx.binding
                .umem
                .area()
                .slice_mut_unchecked(frame_offset - meta_len, meta_len)
                .expect("meta slice")
                .copy_from_slice(meta_bytes);
            fx.binding
                .umem
                .area()
                .slice_mut_unchecked(frame_offset, fx.frame.len())
                .expect("frame slice")
                .copy_from_slice(&fx.frame);
        }
        fx.binding.xsk.rx.push_for_test(XdpDesc {
            addr: frame_offset as u64,
            len: fx.frame.len() as u32,
            options: 0,
        });
    }
    let ident = fx.binding.identity();
    let binding_lookup = WorkerBindingLookup::from_bindings(std::slice::from_ref(&fx.binding));
    let mirror_targets = MirrorTargetMap::default();
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let ike_exchanges = Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new());
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let last_resolution = Arc::new(Mutex::new(None));
    let peer_worker_commands = Vec::new();
    let rg_epochs = std::array::from_fn(|_| AtomicU32::new(0));
    let pptp = Arc::new(crate::session::pptp_control::PptpControlInbox::default());
    let worker_ctx = WorkerContext {
        pptp_control: &pptp,
        ident: &ident,
        binding_lookup: &binding_lookup,
        mirror_targets: &mirror_targets,
        forwarding,
        ha_state,
        forwarding_active_rgs: &*EMPTY_FWD_ACTIVE_RGS_16217,
        dynamic_neighbors,
        neighbor_resolver: None,
        shared_sessions: &shared_sessions,
        shared_nat_sessions: &shared_nat_sessions,
        shared_forward_wire_sessions: &shared_forward_wire_sessions,
        shared_owner_rg_indexes: &shared_owner_rg_indexes,
        ike_exchanges: &ike_exchanges,
        slow_path: None,
        event_stream: None,
        local_tunnel_deliveries: &fx.deliveries,
        recent_exceptions: &recent_exceptions,
        last_resolution: &last_resolution,
        peer_worker_commands: &peer_worker_commands,
        worker_commands_by_id: crate::afxdp::empty_worker_commands_by_id(),
        rg_epochs: &rg_epochs,
        cold_path_sample_mask: 0xff,
    };
    let mut screen = ScreenState::new();
    let mut batch = BatchCounters::default();
    let mut dbg = DebugPollCounters::default();
    let mut telemetry = TelemetryContext {
        dbg: &mut dbg,
        counters: &mut batch,
    };
    let area = UmemAreaHandle::from_umem(&fx.binding.umem);
    super::poll_descriptor::poll_binding_process_descriptor_in_view(
        &mut fx.binding,
        0,
        &mut [],
        &mut [],
        &area,
        u32::from(push),
        None,
        &mut fx.sessions,
        &mut screen,
        validation,
        NOW_NS,
        NOW_NS / 1_000_000_000,
        0,
        0,
        -1,
        -1,
        &worker_ctx,
        &mut telemetry,
        pass,
        None,
        None,
    );
    batch
}

/// A UDP flow from the LAN host to the WAN gateway (which has a static
/// neighbor in `nat_snapshot`), so its second packet seeds the flow cache.
fn udp_flow_fixture() -> GreFixture {
    let mut fx = transit_syn_fixture();
    let source = Ipv4Addr::new(10, 0, 61, 102);
    let destination = Ipv4Addr::new(172, 16, 80, 1);
    let mut frame = build_udp_frame_v4_full(TEST_LAN_MAC, source, destination, 64);
    frame[34..36].copy_from_slice(&40001u16.to_be_bytes());
    frame[36..38].copy_from_slice(&5000u16.to_be_bytes());
    let mut meta = txn_meta_v4(24, 0, frame.len() as u16);
    meta.protocol = PROTO_UDP;
    meta.payload_offset = 42;
    meta.flow_src_addr[..4].copy_from_slice(&source.octets());
    meta.flow_dst_addr[..4].copy_from_slice(&destination.octets());
    meta.flow_src_port = 40001;
    meta.flow_dst_port = 5000;
    fx.frame = frame;
    fx.meta = meta;
    fx
}

/// The defect cell. A flow's flow-cache entry was seeded under 7/9; the
/// worker then moves to 8/9 while the shim still stamps 7/9. The ordinary
/// pass must park the flow's next packet (not drop it as a config generation
/// mismatch, not recycle it), and the held pass must serve it from the flow
/// cache under the 7/9 view. RED on revert of the park.
#[test]
fn packet_stamped_with_left_view_is_processed_under_it_18560() {
    let mut fx = udp_flow_fixture();
    let fwd = Arc::clone(&fx.forwarding);
    let batch = run_pass(&mut fx, &fwd, STAMPED, PassView::current(), true);
    assert!(
        batch.session_creates >= 1,
        "premise: the first packet establishes the flow under 7/9"
    );
    run_pass(&mut fx, &fwd, STAMPED, PassView::current(), true);
    assert!(
        txn_flow_cache_entries(&fx.binding) > 0,
        "premise: the flow's next packet seeds the flow cache under 7/9"
    );
    let views = views_with(STAMPED, &fwd, NEWER);

    let normal = PassView {
        prev_views: Some(&views),
        held_pass: false,
        view: None,
    };
    run_pass(&mut fx, &fwd, NEWER, normal, true);
    assert_eq!(
        fx.binding
            .live
            .config_gen_mismatches
            .load(Ordering::Relaxed),
        0,
        "the left-view packet was dropped as a generation mismatch"
    );
    assert_eq!(
        fx.binding.view_held.len(),
        1,
        "the left-view packet must be parked for a held pass"
    );

    let hits_before = fx.binding.flow.flow_cache.hits;
    let view = views.find(7, 9, NOW_NS);
    let held = PassView {
        prev_views: Some(&views),
        held_pass: true,
        view,
    };
    let prev = views.get(view.expect("retained")).expect("retained view");
    let batch = run_pass(&mut fx, &prev.forwarding, prev.validation, held, false);
    assert!(
        fx.binding.view_held.is_empty(),
        "the held pass must consume what it ran"
    );
    assert_eq!(
        fx.binding.flow.flow_cache.hits,
        hits_before + 1,
        "the parked packet must be served from the 7/9 flow cache"
    );
    assert_eq!(batch.session_misses, 0);
    assert_eq!(
        fx.binding
            .live
            .config_gen_mismatches
            .load(Ordering::Relaxed),
        0
    );
    assert_eq!(
        fx.binding.live.generation_held_hits.load(Ordering::Relaxed),
        1,
        "the saved packet is witnessed as a held hit"
    );
    assert_eq!(
        fx.binding
            .live
            .generation_held_misses
            .load(Ordering::Relaxed),
        0
    );
    assert_eq!(
        fx.binding
            .live
            .generation_mismatch_behind
            .load(Ordering::Relaxed),
        0,
        "nothing was dropped"
    );
}

/// A held packet that misses the flow cache is dropped by the no-slow-path
/// guard. Its metadata is valid against its retained view, so this is not a
/// config/FIB generation mismatch and must not increment those witnesses.
#[test]
fn held_pass_serves_only_flow_cache_hits_18560() {
    let mut fx = transit_syn_fixture();
    let fwd = Arc::clone(&fx.forwarding);
    run_pass(&mut fx, &fwd, STAMPED, PassView::current(), true);
    let source = Ipv4Addr::new(10, 0, 61, 102);
    let destination = Ipv4Addr::new(172, 16, 80, 200);
    fx.frame = build_txn_tcp_syn_frame_v4(
        source,
        destination,
        35790,
        5211,
        crate::tcp_flags::TCP_ACK,
        TEST_LAN_MAC,
    );
    fx.meta.tcp_flags = crate::tcp_flags::TCP_ACK;
    // No 7/9 flow-cache entry exists for this packet: the session exists,
    // but the cache was never seeded.
    let views = views_with(STAMPED, &fwd, NEWER);
    run_pass(
        &mut fx,
        &fwd,
        NEWER,
        PassView {
            prev_views: Some(&views),
            held_pass: false,
            view: None,
        },
        true,
    );
    assert_eq!(fx.binding.view_held.len(), 1, "premise: parked");
    let sessions_before = fx.sessions.len();
    let prev = views.get(0).expect("retained view");
    let batch = run_pass(
        &mut fx,
        &prev.forwarding,
        prev.validation,
        PassView {
            prev_views: Some(&views),
            held_pass: true,
            view: Some(0),
        },
        false,
    );
    assert_eq!(
        batch.session_hits + batch.session_misses,
        0,
        "a held packet must not reach the session slow path"
    );
    assert_eq!(
        fx.sessions.len(),
        sessions_before,
        "the held pass must not touch the session table"
    );
    assert_eq!(
        fx.binding
            .live
            .config_gen_mismatches
            .load(Ordering::Relaxed),
        0,
        "a held-view cache miss is not a config metadata mismatch"
    );
    assert_eq!(
        fx.binding
            .live
            .fib_gen_mismatches
            .load(Ordering::Relaxed),
        0,
        "a held-view cache miss is not a FIB metadata mismatch"
    );
    assert_eq!(
        fx.binding
            .live
            .generation_held_misses
            .load(Ordering::Relaxed),
        1,
        "the no-slow-path guard records a held miss"
    );
    assert_eq!(
        fx.binding
            .live
            .generation_mismatch_ahead
            .load(Ordering::Relaxed),
        0,
        "a held-view miss is not an AHEAD metadata mismatch"
    );
    assert_eq!(
        fx.binding
            .live
            .generation_mismatch_behind
            .load(Ordering::Relaxed),
        0,
        "a held-view miss is not a BEHIND metadata mismatch"
    );
    assert_eq!(
        fx.binding.live.generation_held_hits.load(Ordering::Relaxed),
        0
    );
}

/// #6592 orientation and the expiry path: a stamp AHEAD of the worker, or a
/// left view whose deadline passed, is still dropped (counted, recycled,
/// nothing delivered).
#[test]
fn stamp_ahead_or_expired_view_is_dropped_18560() {
    let mut fx = gre_fixture();
    let fwd = Arc::clone(&fx.forwarding);
    let older = ValidationState {
        config_generation: 6,
        ..STAMPED
    };
    let views = views_with(older, &fwd, STAMPED);
    let normal = PassView {
        prev_views: Some(&views),
        held_pass: false,
        view: None,
    };
    // The worker is at 6/9 -> the 7/9 stamp is ahead.
    run_pass(&mut fx, &fwd, older, normal, true);
    assert!(
        fx.binding.view_held.is_empty(),
        "#6592: a stamp ahead of the worker must not be parked"
    );
    assert_eq!(
        fx.binding
            .live
            .config_gen_mismatches
            .load(Ordering::Relaxed),
        1
    );
    assert_eq!(
        fx.binding
            .live
            .generation_mismatch_ahead
            .load(Ordering::Relaxed),
        1,
        "counted as AHEAD"
    );
    assert_eq!(
        fx.binding
            .live
            .generation_mismatch_behind
            .load(Ordering::Relaxed),
        0
    );
    assert!(fx.rx.try_recv().is_err());

    // A parked packet whose view expired before its held pass is judged
    // against the current view and dropped.
    let mut fx = gre_fixture();
    let views = views_with(STAMPED, &fwd, NEWER);
    run_pass(
        &mut fx,
        &fwd,
        NEWER,
        PassView {
            prev_views: Some(&views),
            held_pass: false,
            view: None,
        },
        true,
    );
    assert_eq!(fx.binding.view_held.len(), 1);
    let mut expired = views.clone();
    expired.expire(NOW_NS + MATCHED_VIEW_GRACE_NS);
    assert!(expired.is_empty(), "premise: the view expired");
    let (view, held_fwd, held_validation) =
        super::worker::held_pass_view(&fx.binding.view_held, &expired, NOW_NS, &fwd, NEWER);
    assert_eq!(view, None, "an expired view selects nothing");
    run_pass(
        &mut fx,
        held_fwd,
        held_validation,
        PassView {
            prev_views: Some(&expired),
            held_pass: true,
            view,
        },
        false,
    );
    assert!(fx.binding.view_held.is_empty());
    assert_eq!(
        fx.binding
            .live
            .config_gen_mismatches
            .load(Ordering::Relaxed),
        1,
        "an expired view's packet is dropped as before"
    );
    assert_eq!(
        fx.binding
            .live
            .generation_mismatch_behind
            .load(Ordering::Relaxed),
        1,
        "counted as BEHIND"
    );
    assert_eq!(
        fx.binding.live.generation_held_hits.load(Ordering::Relaxed),
        0
    );
    assert_eq!(
        fx.binding.scratch.scratch_recycle.len(),
        1,
        "and its descriptor is recycled"
    );
    assert!(fx.rx.try_recv().is_err());
}

/// The batch view `poll_binding` builds its WorkerContext from: the retained
/// view of the first parked stamp (its own tables, not the current ones),
/// else the current pair. RED if a held pass runs under the current view.
#[test]
fn held_pass_runs_under_the_retained_tables_18560() {
    let left = Arc::new(ForwardingState::default());
    let current = ForwardingState::default();
    let views = views_with(STAMPED, &left, NEWER);
    let parked = [(XdpDesc::default(), meta_stamped(7, 9))];
    let (view, fwd, validation) =
        super::worker::held_pass_view(&parked, &views, NOW_NS, &current, NEWER);
    assert_eq!(view, Some(0));
    assert!(
        std::ptr::eq(fwd, left.as_ref()),
        "a held pass must use the left view's tables"
    );
    assert_eq!(validation, STAMPED, "and its validation");

    let (view, fwd, validation) =
        super::worker::held_pass_view(&[], &views, NOW_NS, &current, NEWER);
    assert_eq!((view, validation), (None, NEWER));
    assert!(
        std::ptr::eq(fwd, &current),
        "an ordinary batch uses the current tables"
    );

    let late = NOW_NS + MATCHED_VIEW_GRACE_NS;
    let (view, fwd, validation) =
        super::worker::held_pass_view(&parked, &views, late, &current, NEWER);
    assert_eq!(
        (view, validation),
        (None, NEWER),
        "an expired view falls back to the current pair"
    );
    assert!(std::ptr::eq(fwd, &current));
}

/// A held pass must not move the session table's revalidation stamps back to
/// the left view: the table is single-versioned, and an old stamp made every
/// session stale for the pass, so held packets re-derived routes/policy under
/// the old tables with the current HA state and fell to the session-miss path
/// on a demoting node (loss test-failover: +12.2k session misses). RED on
/// revert of the prologue guard.
#[test]
fn held_pass_keeps_session_stamps_current_18560() {
    let mut fx = gre_fixture();
    let fwd = Arc::clone(&fx.forwarding);
    let views = views_with(STAMPED, &fwd, NEWER);
    run_pass(
        &mut fx,
        &fwd,
        NEWER,
        PassView {
            prev_views: Some(&views),
            held_pass: false,
            view: None,
        },
        true,
    );
    assert_eq!(
        fx.sessions.filter_revalidation_gen(),
        NEWER.config_generation
    );
    let prev = views.get(0).expect("retained view");
    run_pass(
        &mut fx,
        &prev.forwarding,
        prev.validation,
        PassView {
            prev_views: Some(&views),
            held_pass: true,
            view: Some(0),
        },
        false,
    );
    assert_eq!(
        fx.sessions.filter_revalidation_gen(),
        NEWER.config_generation,
        "a held pass must leave the session table on the current view's stamps"
    );
    // Seat W (#18572 M1): `refresh_for_ha_transition`'s #10507 A2 reset runs
    // in `apply_worker_commands` BEFORE the next ordinary pass (RG2's
    // RefreshOwnerRGS lands inside the grace) and compares each row against
    // the table's live `policy_revalidation_gen`. A held pass that left it on
    // the old view would void that fence until the next ordinary pass.
    assert_eq!(
        fx.sessions.policy_revalidation_gen(),
        NEWER.config_generation,
        "the A2 fence's comparand must stay on the current view after a held pass"
    );
}

fn transit_syn_fixture() -> GreFixture {
    let forwarding = Arc::new(build_forwarding_state(&nat_snapshot_with_fabric()));
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let source = Ipv4Addr::new(10, 0, 61, 102);
    let destination = Ipv4Addr::new(172, 16, 80, 200);
    let frame =
        build_txn_tcp_syn_frame_v4(source, destination, 35790, 5211, TCP_FLAG_SYN, TEST_LAN_MAC);
    let mut meta = txn_meta_v4(24, TCP_FLAG_SYN, frame.len() as u16);
    meta.flow_src_addr[..4].copy_from_slice(&source.octets());
    meta.flow_dst_addr[..4].copy_from_slice(&destination.octets());
    meta.flow_src_port = 35790;
    meta.flow_dst_port = 5211;
    let (_tx, rx) = mpsc::sync_channel(1);
    GreFixture {
        binding,
        sessions: SessionTable::new(),
        forwarding,
        rx,
        deliveries: Arc::new(ArcSwap::from_pointee(BTreeMap::new())),
        frame,
        meta,
    }
}

/// A held pass creates no session: a new flow admitted under a left view's
/// tables would carry the current stamps and never be re-judged. It is dropped
/// by the held no-slow-path guard; the positive control shows the same SYN
/// installs a session under its own (current) view. RED on guard removal.
#[test]
fn held_pass_creates_no_session_18560() {
    let mut control = transit_syn_fixture();
    let fwd = Arc::clone(&control.forwarding);
    let batch = run_pass(&mut control, &fwd, STAMPED, PassView::current(), true);
    assert_eq!(
        batch.session_creates, 1,
        "premise: the SYN installs a session under its own view"
    );

    let mut fx = transit_syn_fixture();
    let fwd = Arc::clone(&fx.forwarding);
    let views = views_with(STAMPED, &fwd, NEWER);
    run_pass(
        &mut fx,
        &fwd,
        NEWER,
        PassView {
            prev_views: Some(&views),
            held_pass: false,
            view: None,
        },
        true,
    );
    assert_eq!(fx.binding.view_held.len(), 1, "premise: the SYN is parked");
    let prev = views.get(0).expect("retained view");
    let batch = run_pass(
        &mut fx,
        &prev.forwarding,
        prev.validation,
        PassView {
            prev_views: Some(&views),
            held_pass: true,
            view: Some(0),
        },
        false,
    );
    assert_eq!(
        batch.session_creates, 0,
        "a held pass must not install a session"
    );
    assert_eq!(fx.sessions.len(), 0);
    assert_eq!(
        fx.binding
            .live
            .config_gen_mismatches
            .load(Ordering::Relaxed),
        0,
        "a held-view cache miss is not a config metadata mismatch"
    );
    assert_eq!(
        fx.binding
            .live
            .generation_held_misses
            .load(Ordering::Relaxed),
        1,
        "witnessed as a held miss"
    );
    assert_eq!(fx.binding.scratch.scratch_recycle.len(), 1, "and recycled");
}

/// Seat W: the flow cache keeps one entry per key and a lookup with other
/// generations evicts it. In the batch that straddles a publish, the flow's
/// current-stamped packet re-seeds the entry under the current view before
/// the parked packet's held pass runs. That held lookup must compare only:
/// it misses (and drops) without evicting the CURRENT entry, so the flow's
/// next current packet is still a cache hit. RED if the held lookup evicts.
#[test]
fn held_lookup_never_evicts_the_current_entry_18560() {
    let mut fx = udp_flow_fixture();
    let fwd = Arc::clone(&fx.forwarding);
    run_pass(&mut fx, &fwd, STAMPED, PassView::current(), true);
    run_pass(&mut fx, &fwd, STAMPED, PassView::current(), true);
    let views = views_with(STAMPED, &fwd, NEWER);
    let normal = PassView {
        prev_views: Some(&views),
        held_pass: false,
        view: None,
    };
    // A current-stamped packet of the same flow: evicts the 7/9 entry and
    // re-seeds the flow under 8/9 (two passes: resolve, then seed).
    let left_stamp = fx.meta;
    fx.meta.config_generation = NEWER.config_generation;
    run_pass(&mut fx, &fwd, NEWER, normal, true);
    run_pass(&mut fx, &fwd, NEWER, normal, true);
    let hits_before = fx.binding.flow.flow_cache.hits;
    run_pass(&mut fx, &fwd, NEWER, normal, true);
    assert_eq!(
        fx.binding.flow.flow_cache.hits,
        hits_before + 1,
        "premise: the flow hits its 8/9 entry"
    );
    // The parked 7/9 packet, then its held pass.
    fx.meta = left_stamp;
    run_pass(&mut fx, &fwd, NEWER, normal, true);
    assert_eq!(fx.binding.view_held.len(), 1, "premise: parked");
    let evictions_before = fx.binding.flow.flow_cache.evictions;
    let prev = views.get(0).expect("retained view");
    run_pass(
        &mut fx,
        &prev.forwarding,
        prev.validation,
        PassView {
            prev_views: Some(&views),
            held_pass: true,
            view: Some(0),
        },
        false,
    );
    assert_eq!(
        fx.binding
            .live
            .generation_held_misses
            .load(Ordering::Relaxed),
        1,
        "the held packet misses: its entry is gone"
    );
    assert_eq!(
        fx.binding.flow.flow_cache.evictions, evictions_before,
        "a held lookup must not evict the current entry"
    );
    assert!(
        !fx.binding.flow.flow_cache.held_compare_only,
        "the compare-only mode ends with the held pass"
    );
    // The flow's next current packet still hits.
    fx.meta.config_generation = NEWER.config_generation;
    let hits_before = fx.binding.flow.flow_cache.hits;
    let batch = run_pass(&mut fx, &fwd, NEWER, normal, true);
    assert_eq!(
        fx.binding.flow.flow_cache.hits,
        hits_before + 1,
        "the current entry survived the held lookup"
    );
    assert_eq!(
        batch.session_hits + batch.session_misses,
        0,
        "no slow-path trip for the current packet"
    );
}

/// BEHIND with no matching held view: the worker left 6/9 (not 7/9), so a
/// 7/9 stamp is older than the worker but matches no view it ever held. It is
/// dropped and counted BEHIND, never parked. RED if `find` matches anything
/// but the exact pair.
#[test]
fn behind_stamp_without_a_held_view_is_dropped_18560() {
    let mut fx = gre_fixture();
    let fwd = Arc::clone(&fx.forwarding);
    let older = ValidationState {
        config_generation: 6,
        ..STAMPED
    };
    let views = views_with(older, &fwd, NEWER);
    run_pass(
        &mut fx,
        &fwd,
        NEWER,
        PassView {
            prev_views: Some(&views),
            held_pass: false,
            view: None,
        },
        true,
    );
    assert!(
        fx.binding.view_held.is_empty(),
        "a stamp no held view carries must not be parked"
    );
    assert_eq!(
        fx.binding
            .live
            .config_gen_mismatches
            .load(Ordering::Relaxed),
        1
    );
    assert_eq!(
        fx.binding
            .live
            .generation_mismatch_behind
            .load(Ordering::Relaxed),
        1,
        "counted as BEHIND"
    );
    assert_eq!(
        fx.binding
            .live
            .generation_mismatch_ahead
            .load(Ordering::Relaxed),
        0
    );
    assert_eq!(fx.binding.scratch.scratch_recycle.len(), 1, "and recycled");
    assert!(fx.rx.try_recv().is_err(), "nothing delivered");
}

/// A held packet whose flow-cache entry was seeded under its own view, but
/// whose egress RG the CURRENT HA state has demoted, is dropped: the hit path
/// judges the entry against the live HA snapshot (`worker_ctx.ha_state`), not
/// the left view. So a held pass cannot forward for, or emit an HA session
/// delta about, a session the current state has demoted. The positive control
/// is `packet_stamped_with_left_view_is_processed_under_it_18560` (same flow,
/// live HA active: a held hit).
#[test]
fn held_hit_on_a_session_the_current_state_demoted_is_dropped_18560() {
    let mut fx = udp_flow_fixture();
    let fwd = Arc::clone(&fx.forwarding);
    run_pass(&mut fx, &fwd, STAMPED, PassView::current(), true);
    run_pass(&mut fx, &fwd, STAMPED, PassView::current(), true);
    assert!(
        txn_flow_cache_entries(&fx.binding) > 0,
        "premise: the flow cache was seeded under 7/9"
    );
    let views = views_with(STAMPED, &fwd, NEWER);
    run_pass(
        &mut fx,
        &fwd,
        NEWER,
        PassView {
            prev_views: Some(&views),
            held_pass: false,
            view: None,
        },
        true,
    );
    assert_eq!(fx.binding.view_held.len(), 1, "premise: parked");
    let _ = fx.sessions.drain_deltas(usize::MAX);
    let demoted: BTreeMap<i32, HAGroupRuntime> = txn_ha_state()
        .into_keys()
        .map(|rg| {
            (
                rg,
                HAGroupRuntime {
                    active: false,
                    watchdog_timestamp: 123,
                    lease: HAForwardingLease::Inactive,
                },
            )
        })
        .collect();
    let hits_before = fx.binding.flow.flow_cache.hits;
    let departed_before = fx.binding.flow.flow_cache.evictions_by_arm
        [crate::afxdp::flow_cache::FlowCacheEvictionArm::PostHitForwardCandidateEgressDeparted
            as usize];
    let prev = views.get(0).expect("retained view");
    let batch = run_pass_ha(
        &mut fx,
        &prev.forwarding,
        prev.validation,
        PassView {
            prev_views: Some(&views),
            held_pass: true,
            view: Some(0),
        },
        false,
        &demoted,
    );
    assert!(fx.binding.view_held.is_empty());
    // Seat W: a HIT-STAGE evicting arm (not a lookup fence) fired, i.e. the
    // entry reached the hit stage's decision revalidation, was superseded, and
    // fell through. In an ordinary pass that fall-through re-resolves on the
    // slow path; in a held pass it must end as a counted drop.
    assert_eq!(
        fx.binding.flow.flow_cache.evictions_by_arm
            [crate::afxdp::flow_cache::FlowCacheEvictionArm::PostHitForwardCandidateEgressDeparted
                as usize],
        departed_before + 1,
        "premise: the hit stage's egress-departed arm evicted the entry"
    );
    assert_eq!(
        fx.binding.flow.flow_cache.hits, hits_before,
        "a demoted session's entry must not serve the held packet"
    );
    assert_eq!(
        fx.binding.live.generation_held_hits.load(Ordering::Relaxed),
        0
    );
    assert_eq!(
        fx.binding
            .live
            .generation_held_misses
            .load(Ordering::Relaxed),
        1,
        "dropped as a held miss"
    );
    assert_eq!(
        batch.session_hits + batch.session_misses + batch.session_creates,
        0,
        "and never reaches the session slow path"
    );
    assert!(
        fx.sessions.drain_deltas(usize::MAX).is_empty(),
        "no HA session delta for a held packet the current state rejects"
    );
    assert_eq!(fx.binding.scratch.scratch_recycle.len(), 1, "and recycled");
}

/// poll_binding's batch shape (seat V): a held batch reads no RX (current
/// stamps would be judged against the left view and dropped) and takes no
/// injected packet, and it does not end the poll's batch loop.
#[test]
fn held_batch_shape_18560() {
    let held = BatchShape::for_binding(1, 64);
    assert_eq!(
        held,
        BatchShape {
            held_pass: true,
            available: 0,
            take_injected: false
        }
    );
    assert!(
        held.loop_continues(),
        "a held pass must not end the poll's batch loop"
    );
    let normal = BatchShape::for_binding(0, 64);
    assert_eq!(
        normal,
        BatchShape {
            held_pass: false,
            available: 64,
            take_injected: true
        }
    );
    assert!(normal.loop_continues());
    assert!(
        !BatchShape::for_binding(0, 0).loop_continues(),
        "an empty ring ends the loop"
    );
}

/// The worker loop's per-tick view step and its CoS-change clear.
#[test]
fn worker_loop_view_steps_18560() {
    let fwd = Arc::new(ForwardingState::default());
    let mut views = PrevViews::default();
    views.on_tick(STAMPED, &fwd, NEWER, NOW_NS);
    assert_eq!(
        views.find(7, 9, NOW_NS),
        Some(0),
        "an adoption must retain the view being left"
    );
    views.on_tick(NEWER, &fwd, NEWER, NOW_NS);
    assert!(
        !views.is_empty(),
        "a tick without adoption keeps live views"
    );
    views.on_tick(NEWER, &fwd, NEWER, NOW_NS + MATCHED_VIEW_GRACE_NS);
    assert!(
        views.is_empty(),
        "a tick past the deadline must release the view"
    );
    views.on_tick(STAMPED, &fwd, NEWER, NOW_NS);
    views.on_forwarding_swap(false);
    assert!(!views.is_empty());
    views.on_forwarding_swap(true);
    assert!(
        views.is_empty(),
        "a CoS change must clear the retained views"
    );
}

/// A neighbor-only publish changes ValidationState equality without changing
/// either generation. It must not postpone expiry of retained forwarding
/// views beyond their 200 ms deadline.
#[test]
fn retained_views_expire_during_neighbor_only_publish_18560() {
    let fwd = Arc::new(ForwardingState::default());
    let mut views = PrevViews::default();
    views.on_tick(STAMPED, &fwd, NEWER, NOW_NS);
    assert_eq!(views.find(7, 9, NOW_NS), Some(0), "premise: view retained");
    let neighbor_only = ValidationState {
        neighbor_generation: NEWER.neighbor_generation + 1,
        ..NEWER
    };
    views.on_tick(
        NEWER,
        &fwd,
        neighbor_only,
        NOW_NS + MATCHED_VIEW_GRACE_NS,
    );
    assert!(
        views.is_empty(),
        "a neighbor-only publish must not skip deadline expiry"
    );
}

/// Early release (seat AE): views go as soon as every binding has passed the
/// stamp switch, not only at the grace. RED if `release_if_drained` never
/// releases, or releases while a binding has not drained.
#[test]
fn retained_views_release_once_drained_18560() {
    let fwd = Arc::new(ForwardingState::default());
    let mut views = views_with(STAMPED, &fwd, NEWER);
    assert!(
        !views.release_if_drained(false),
        "an undrained worker keeps its views"
    );
    assert!(!views.is_empty());
    assert!(
        views.release_if_drained(true),
        "a drained worker releases them before the grace"
    );
    assert!(
        views.is_empty(),
        "and the left table copies are no longer pinned"
    );
    assert!(!views.release_if_drained(true), "nothing left to release");
}

/// The drain witness: an ordinary pass that validates a native current-stamped
/// packet marks the binding; a held pass (validating under a LEFT view) and
/// parked packets do not. RED if the held pass's packets count as current.
#[test]
fn only_current_stamped_native_packets_mark_the_binding_drained_18560() {
    let mut fx = udp_flow_fixture();
    let fwd = Arc::clone(&fx.forwarding);
    run_pass(&mut fx, &fwd, STAMPED, PassView::current(), true);
    run_pass(&mut fx, &fwd, STAMPED, PassView::current(), true);
    let views = views_with(STAMPED, &fwd, NEWER);
    fx.binding.seen_current_stamp = false; // the adoption reset
    let normal = PassView {
        prev_views: Some(&views),
        held_pass: false,
        view: None,
    };
    run_pass(&mut fx, &fwd, NEWER, normal, true);
    assert_eq!(
        fx.binding.view_held.len(),
        1,
        "premise: the 7/9 packet is parked"
    );
    assert!(
        !fx.binding.seen_current_stamp,
        "a parked (older) packet proves nothing"
    );
    let prev = views.get(0).expect("retained view");
    run_pass(
        &mut fx,
        &prev.forwarding,
        prev.validation,
        PassView {
            prev_views: Some(&views),
            held_pass: true,
            view: Some(0),
        },
        false,
    );
    assert_eq!(
        fx.binding.live.generation_held_hits.load(Ordering::Relaxed),
        1,
        "premise: a held hit"
    );
    assert!(
        !fx.binding.seen_current_stamp,
        "a held pass validates under the LEFT view: not the switch"
    );
    fx.meta.config_generation = NEWER.config_generation;
    run_pass(&mut fx, &fwd, NEWER, normal, true);
    assert!(
        fx.binding.seen_current_stamp,
        "a native packet with the current stamp passes the switch"
    );
}

/// The production loops must call the helpers the two cells above pin.
#[test]
fn held_pass_wiring_is_present_18560() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/afxdp/worker");
    let loop_body = std::fs::read_to_string(root.join("loop_body/mod.rs")).expect("read loop body");
    assert_eq!(
        loop_body.matches("prev_views.on_tick(").count(),
        1,
        "worker loop must step the retained views every tick"
    );
    assert_eq!(
        loop_body
            .matches("prev_views.on_forwarding_swap(cos_changed)")
            .count(),
        1,
        "worker loop must clear views on a CoS change"
    );
    for needle in [
        "prev_views.release_if_drained(",
        ".all(|binding| binding.seen_current_stamp && binding.view_held.is_empty())",
        "binding.seen_current_stamp = false;",
    ] {
        assert_eq!(
            loop_body.matches(needle).count(),
            1,
            "worker loop must use `{needle}` (early release)"
        );
    }
    let descriptor = std::fs::read_to_string(root.join("../poll_descriptor/mod.rs"))
        .expect("read descriptor pass");
    assert_eq!(
        descriptor
            .matches("binding.seen_current_stamp |= !is_injected & !pass.held_pass;")
            .count(),
        1,
        "the drain witness is set only by ordinary passes on native packets"
    );
    let lifecycle = std::fs::read_to_string(root.join("lifecycle.rs")).expect("read lifecycle");
    for needle in [
        "BatchShape::for_binding(binding.view_held.len(), available)",
        "let available = shape.available;",
        "if shape.take_injected { injected_packet.take() } else { None }",
        "if !shape.loop_continues() {",
    ] {
        assert_eq!(
            lifecycle.matches(needle).count(),
            1,
            "poll_binding must use `{needle}`"
        );
    }
}

/// #19034: the WAN gateway the UDP flow fixture sends to, and its static
/// neighbor entry in `nat_snapshot_with_fabric`.
fn gateway_19034(fx: &GreFixture) -> ((i32, IpAddr), NeighborEntry) {
    let gateway_ip = IpAddr::V4(Ipv4Addr::new(172, 16, 80, 1));
    fx.forwarding
        .neighbors
        .iter()
        .find(|(key, _)| key.1 == gateway_ip)
        .map(|(key, entry)| (*key, *entry))
        .expect("premise: the fixture carries a static neighbor for the WAN gateway")
}

/// #19034: seed the flow under 7/9 against `view` (two ordinary passes),
/// then park three 7/9 packets behind an 8/9 worker. `dynamic` is the
/// neighbor map the worker reads, normally a coordinator's.
fn seed_and_park_19034(
    fx: &mut GreFixture,
    view: &Arc<ForwardingState>,
    dynamic: &Arc<ShardedNeighborMap>,
) -> PrevViews {
    let ha = txn_ha_state();
    let batch = run_pass_neigh(fx, view, STAMPED, PassView::current(), true, &ha, dynamic);
    assert!(batch.session_creates >= 1, "premise: the flow is established under 7/9");
    run_pass_neigh(fx, view, STAMPED, PassView::current(), true, &ha, dynamic);
    assert!(
        txn_flow_cache_entries(&fx.binding) > 0,
        "premise: the flow's second packet seeds the flow cache under 7/9"
    );
    let views = views_with(STAMPED, view, NEWER);
    for _ in 0..3 {
        run_pass_neigh(
            fx,
            view,
            NEWER,
            PassView {
                prev_views: Some(&views),
                held_pass: false,
                view: None,
            },
            true,
            &ha,
            dynamic,
        );
    }
    assert_eq!(fx.binding.view_held.len(), 3, "premise: three 7/9 packets are parked");
    views
}

/// #19034: run the held pass for the retained 7/9 view. The forward
/// requests earlier passes left are cleared first, so the caller reads only
/// what the held pass sent.
fn run_held_19034(fx: &mut GreFixture, views: &PrevViews, dynamic: &Arc<ShardedNeighborMap>) {
    fx.binding.scratch.scratch_forwards.clear();
    let view = views.find(7, 9, NOW_NS);
    let prev = views.get(view.expect("retained 7/9")).expect("retained view");
    let held_forwarding = Arc::clone(&prev.forwarding);
    run_pass_neigh(
        fx,
        &held_forwarding,
        prev.validation,
        PassView {
            prev_views: Some(views),
            held_pass: true,
            view,
        },
        false,
        &txn_ha_state(),
        dynamic,
    );
}

/// #19034: what the held pass actually sent. A held "hit" counts every
/// packet the flow cache consumed, so the cells read the forward requests:
/// the total, and those addressed to `mac`.
fn held_forwards_19034(fx: &GreFixture, mac: [u8; 6]) -> (usize, usize) {
    let forwards = &fx.binding.scratch.scratch_forwards;
    (
        forwards.len(),
        forwards
            .iter()
            .filter(|request| request.decision.resolution.neighbor_mac == Some(mac))
            .count(),
    )
}

fn neighbor_evictions_19034(fx: &GreFixture) -> u64 {
    fx.binding
        .flow
        .flow_cache
        .evictions_for(crate::afxdp::flow_cache::FlowCacheEvictionArm::PostHitNeighborMac)
}

/// #19034: every held packet was dropped on the neighbor epoch and none was
/// sent anywhere, in particular not to `stale`.
fn assert_held_backlog_dropped_19034(fx: &GreFixture, stale: [u8; 6], what: &str) {
    assert_eq!(
        held_forwards_19034(fx, stale),
        (0, 0),
        "{what}: no held packet may be sent, least of all to the MAC the neighbor left"
    );
    assert_eq!(
        fx.binding.live.generation_held_misses.load(Ordering::Relaxed),
        3,
        "{what}: the whole backlog is dropped, as on master"
    );
    assert!(
        neighbor_evictions_19034(fx) >= 1,
        "{what}: the stale entry is evicted on the neighbor epoch"
    );
}

fn mac_text_19034(mac: [u8; 6]) -> String {
    mac.iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// #19034, end to end: a routes-only republish (a same-plan
/// `refresh_runtime_snapshot` naming the same neighbors) lands while a
/// flow's packets are queued with the view the worker is leaving. The
/// coordinator's own dynamic map is the one the worker reads. The gateway
/// resolves to the same MAC, so its manager row stays and its shard keeps
/// its epoch: the held pass must SEND all three queued packets to the
/// gateway's MAC from the 7/9 entry. At cd9adfaca4 the refresh removed the
/// row and advanced the shard. The first held packet evicted the entry as
/// `PostHitNeighborMac` and the other two found nothing (0 sent, 3 dropped).
#[test]
fn held_pass_survives_a_same_neighbor_snapshot_refresh_19034() {
    let mut fx = udp_flow_fixture();
    let fwd = Arc::clone(&fx.forwarding);
    let (gateway, entry) = gateway_19034(&fx);
    let mut snapshot = nat_snapshot_with_fabric();
    let mut coordinator = Coordinator::new();
    coordinator
        .refresh_runtime_snapshot(&snapshot)
        .expect("first apply");
    assert!(
        coordinator.apply_manager_neighbors(true, 1, &[(gateway.0, gateway.1, entry)]),
        "premise: Go's neighbor push makes the gateway a manager row"
    );
    let dynamic = Arc::clone(coordinator.dynamic_neighbors_ref());
    assert!(dynamic.get(&gateway).is_some(), "premise: the manager row is in the dynamic map");
    let views = seed_and_park_19034(&mut fx, &fwd, &dynamic);

    snapshot.generation += 1;
    coordinator
        .refresh_runtime_snapshot(&snapshot)
        .expect("routes-only republish with the same neighbors");
    assert_eq!(
        dynamic.get(&gateway).map(|row| row.mac),
        Some(entry.mac),
        "premise: the unchanged manager row stays"
    );

    run_held_19034(&mut fx, &views, &dynamic);
    assert_eq!(
        held_forwards_19034(&fx, entry.mac),
        (3, 3),
        "every queued packet must be sent to the gateway under its own view"
    );
    assert_eq!(
        fx.binding.live.generation_held_misses.load(Ordering::Relaxed),
        0,
        "nothing of the backlog may be dropped"
    );
    assert_eq!(
        neighbor_evictions_19034(&fx),
        0,
        "an unchanged neighbor must not evict the held view's entry"
    );
}

/// #19034, Codex scenario 1 (review of the withdrawn F1, ea1187b017), end to
/// end. The gateway genuinely moves A→B while a flow's packets are parked
/// with the view the worker is leaving, and a refresh naming B follows.
/// Every held packet must be DROPPED, none sent to MAC A. A held pass cannot
/// re-resolve, so the shard epoch is its only evidence.
///
/// The A→B change takes the path that moves no dynamic row:
/// - the monitor learns B while the dynamic map holds no row for the
///   gateway, which correctly bumps nothing, since lookups still read A from
///   the static table;
/// - Go's push names B, the fence accepts it (the dynamic map confirms it),
///   and the static table, so the resolution, moves A→B;
/// - the refresh then names B too.
///
/// On master the drop came only from the refresh bumping every manager key.
/// The first F2 shape bumped nothing here, so this cell sent all three
/// packets to MAC A. F2 now bumps at the push, where the resolution moved.
#[test]
fn held_pass_drops_after_a_genuine_mac_change_and_a_refresh_19034() {
    let mut fx = udp_flow_fixture();
    let fwd = Arc::clone(&fx.forwarding);
    let (gateway, entry) = gateway_19034(&fx);
    let mut mac_b = entry.mac;
    mac_b[5] ^= 0x01;
    let mut snapshot = nat_snapshot_with_fabric();
    let mut coordinator = Coordinator::new();
    coordinator
        .refresh_runtime_snapshot(&snapshot)
        .expect("first apply");
    let dynamic = Arc::clone(coordinator.dynamic_neighbors_ref());
    assert!(
        dynamic.get(&gateway).is_none(),
        "premise: the dynamic map holds no row for the gateway"
    );
    let views = seed_and_park_19034(&mut fx, &fwd, &dynamic);

    let epoch_before = dynamic.mac_change_epoch_for(&gateway);
    assert!(
        dynamic.insert_if_changed(gateway, NeighborEntry { mac: mac_b }),
        "premise: the monitor learns B"
    );
    assert_eq!(
        dynamic.mac_change_epoch_for(&gateway),
        epoch_before,
        "premise: a fresh dynamic row behind the static A does not bump"
    );
    assert!(
        coordinator.apply_manager_neighbors(true, 1, &[(gateway.0, gateway.1, NeighborEntry { mac: mac_b })]),
        "premise: Go's push naming B is accepted"
    );
    assert_eq!(
        coordinator.static_neighbor_mac_for_test(gateway.0, gateway.1),
        Some(mac_b),
        "premise: the dynamic-confirmed B replaced the static A"
    );
    let row = snapshot
        .neighbors
        .iter_mut()
        .find(|row| row.ifindex == gateway.0 && row.ip.parse::<IpAddr>().ok() == Some(gateway.1))
        .expect("premise: the snapshot names the gateway");
    row.mac = mac_text_19034(mac_b);
    snapshot.generation += 1;
    coordinator
        .refresh_runtime_snapshot(&snapshot)
        .expect("refresh naming B");
    assert_eq!(
        coordinator.static_neighbor_mac_for_test(gateway.0, gateway.1),
        Some(mac_b),
        "premise: the static table resolves B"
    );

    run_held_19034(&mut fx, &views, &dynamic);
    assert_held_backlog_dropped_19034(&fx, entry.mac, "genuine A→B, then a refresh");
}

/// #19034, Codex P1 (review of 1f6c9fa7f1), re-learn arm, end to end. The
/// held view has NO static row for the gateway, so it resolves it through
/// the dynamic map, where the monitor learned MAC A. The flow is cached on A.
/// Two refreshes then name the gateway with A (the first adds the static
/// row, the second is a same-MAC republish), and the monitor sees the
/// gateway move to B. The held view now resolves B, so its packets must not
/// go to A. At 1f6c9fa7f1 the second refresh removed the row without a
/// bump, B was a first insert, and all three packets went to A. Master's
/// refresh bumped, so it dropped them.
#[test]
fn held_pass_drops_when_the_monitor_relearns_after_a_same_neighbor_refresh_19034() {
    let mut fx = udp_flow_fixture();
    let (gateway, entry) = gateway_19034(&fx);
    let mut mac_b = entry.mac;
    mac_b[5] ^= 0x01;
    let no_static = Arc::new({
        let mut forwarding = (*fx.forwarding).clone();
        forwarding.neighbors.remove(&gateway);
        forwarding
    });
    let mut coordinator = Coordinator::new();
    let dynamic = Arc::clone(coordinator.dynamic_neighbors_ref());
    assert!(
        dynamic.insert_if_changed(gateway, entry),
        "premise: the monitor learned the gateway's MAC A"
    );
    let views = seed_and_park_19034(&mut fx, &no_static, &dynamic);

    let mut snapshot = nat_snapshot_with_fabric();
    coordinator
        .refresh_runtime_snapshot(&snapshot)
        .expect("refresh adding the static row");
    snapshot.generation += 1;
    coordinator
        .refresh_runtime_snapshot(&snapshot)
        .expect("same-MAC republish");
    assert!(
        dynamic.insert_if_changed(gateway, NeighborEntry { mac: mac_b }),
        "premise: the monitor learns B"
    );

    run_held_19034(&mut fx, &views, &dynamic);
    assert_held_backlog_dropped_19034(&fx, entry.mac, "re-learn after a same-MAC refresh");
}

/// #19034, Codex P1, DELNEIGH arm, end to end: the same no-static held view,
/// then the kernel withdraws the gateway after the same-MAC republish. The
/// held view now resolves nothing for it. At 1f6c9fa7f1 the DELNEIGH found
/// no row to remove (the refresh had removed it without a bump), and all
/// three packets went to A.
#[test]
fn held_pass_drops_on_delneigh_after_a_same_neighbor_refresh_19034() {
    let mut fx = udp_flow_fixture();
    let (gateway, entry) = gateway_19034(&fx);
    let no_static = Arc::new({
        let mut forwarding = (*fx.forwarding).clone();
        forwarding.neighbors.remove(&gateway);
        forwarding
    });
    let mut coordinator = Coordinator::new();
    let dynamic = Arc::clone(coordinator.dynamic_neighbors_ref());
    assert!(
        dynamic.insert_if_changed(gateway, entry),
        "premise: the monitor learned the gateway's MAC A"
    );
    let views = seed_and_park_19034(&mut fx, &no_static, &dynamic);

    let mut snapshot = nat_snapshot_with_fabric();
    coordinator
        .refresh_runtime_snapshot(&snapshot)
        .expect("refresh adding the static row");
    snapshot.generation += 1;
    coordinator
        .refresh_runtime_snapshot(&snapshot)
        .expect("same-MAC republish");
    let _ = dynamic.remove_if_present(&gateway);

    run_held_19034(&mut fx, &views, &dynamic);
    assert_held_backlog_dropped_19034(&fx, entry.mac, "DELNEIGH after a same-MAC refresh");
}

/// #19034, from R7's review of 1f6c9fa7f1 (Codex's F1 P1 #1(a)): a real
/// DELNEIGH while packets wait, with the retained view unchanged (it still
/// names the cached MAC). The monitor's removal bumps the shard. F2 leaves the
/// hit-stage check as master has it.
#[test]
fn held_pass_drops_after_a_delneigh_19034() {
    let mut fx = udp_flow_fixture();
    let fwd = Arc::clone(&fx.forwarding);
    let (gateway, entry) = gateway_19034(&fx);
    let snapshot = nat_snapshot_with_fabric();
    let mut coordinator = Coordinator::new();
    coordinator
        .refresh_runtime_snapshot(&snapshot)
        .expect("first apply");
    assert!(
        coordinator.apply_manager_neighbors(true, 1, &[(gateway.0, gateway.1, entry)]),
        "premise: the gateway is a manager row"
    );
    let dynamic = Arc::clone(coordinator.dynamic_neighbors_ref());
    let views = seed_and_park_19034(&mut fx, &fwd, &dynamic);

    assert!(
        dynamic.remove_if_present(&gateway),
        "premise: the DELNEIGH removes the live row"
    );

    run_held_19034(&mut fx, &views, &dynamic);
    assert_held_backlog_dropped_19034(&fx, entry.mac, "DELNEIGH");
}

/// #19034, from R7's review of 1f6c9fa7f1: the variant that relies on the
/// refresh comparison itself. The monitor saw A→B BEFORE the flow was
/// seeded, so its bump is already in the entry's stamp. The flow still
/// resolved A, static first. The refresh then installs B in the static
/// table, and only the refresh's bump (old static A vs new static B) can
/// invalidate the entry.
#[test]
fn held_pass_drops_when_a_refresh_installs_the_monitor_confirmed_mac_19034() {
    let mut fx = udp_flow_fixture();
    let fwd = Arc::clone(&fx.forwarding);
    let (gateway, entry) = gateway_19034(&fx);
    let mut mac_b = entry.mac;
    mac_b[5] ^= 0x5a;
    let mut snapshot = nat_snapshot_with_fabric();
    let mut coordinator = Coordinator::new();
    coordinator
        .refresh_runtime_snapshot(&snapshot)
        .expect("first apply");
    assert!(
        coordinator.apply_manager_neighbors(true, 1, &[(gateway.0, gateway.1, entry)]),
        "premise: the gateway is a manager row"
    );
    let dynamic = Arc::clone(coordinator.dynamic_neighbors_ref());
    assert!(
        dynamic.insert_if_changed(gateway, NeighborEntry { mac: mac_b }),
        "premise: the monitor's MAC change lands before the seed"
    );
    let views = seed_and_park_19034(&mut fx, &fwd, &dynamic);

    let row = snapshot
        .neighbors
        .iter_mut()
        .find(|row| row.ifindex == gateway.0 && row.ip.parse::<IpAddr>().ok() == Some(gateway.1))
        .expect("premise: the snapshot names the gateway");
    row.mac = mac_text_19034(mac_b);
    snapshot.generation += 1;
    coordinator
        .refresh_runtime_snapshot(&snapshot)
        .expect("refresh naming B");
    assert_eq!(
        coordinator.static_neighbor_mac_for_test(gateway.0, gateway.1),
        Some(mac_b),
        "premise: the dynamic-confirmed B replaced the static row"
    );

    run_held_19034(&mut fx, &views, &dynamic);
    assert_held_backlog_dropped_19034(&fx, entry.mac, "refresh installing the monitor-confirmed MAC");
}

/// #19034 (R4 review of b5a55949e3), end to end: a flow-cache seed whose
/// worker tick straddles Go's neighbor push. The push changes the gateway's
/// static MAC A→B, publishes, then bumps the shard. It moves neither part of
/// the generation pair the flow cache checks. A worker loads its view once
/// per tick, so the tick's next packet still resolves through the old view
/// (A) and seeds.
///
/// With a per-descriptor epoch snapshot, that seed carried the post-bump
/// epoch: once the worker adopted the new view, every hit served MAC A while
/// the dataplane resolved B, and nothing evicted the entry. The worker now
/// stamps from the snapshot it took BEFORE the tick's view load
/// (`BindingWorker::tick_neighbor_epochs`). The straddling entry carries the
/// pre-push epoch, and the next tick evicts it and sends to B.
#[test]
fn seed_straddling_a_neighbor_push_cannot_keep_the_old_mac_19034() {
    let mut fx = udp_flow_fixture();
    let v0 = Arc::clone(&fx.forwarding);
    let (gateway, entry) = gateway_19034(&fx);
    let mut mac_b = entry.mac;
    mac_b[5] ^= 0x01;
    let mut coordinator = Coordinator::new();
    coordinator
        .refresh_runtime_snapshot(&nat_snapshot_with_fabric())
        .expect("first apply");
    let dynamic = Arc::clone(coordinator.dynamic_neighbors_ref());
    let ha = txn_ha_state();
    let batch = run_pass_neigh(&mut fx, &v0, STAMPED, PassView::current(), true, &ha, &dynamic);
    assert!(batch.session_creates >= 1, "premise: the flow is established under 7/9");

    // The worker's next tick snapshots the epochs, then loads its view (V0).
    fx.binding.tick_neighbor_epochs = Some(dynamic.snapshot_shard_epochs());
    // Meanwhile the gateway moves to B. The monitor learns B behind the
    // static A (a fresh row, no bump), and Go's push installs B in the static
    // table, publishes, and bumps.
    assert!(
        dynamic.insert_if_changed(gateway, NeighborEntry { mac: mac_b }),
        "premise: the monitor learns B"
    );
    let epoch_before = dynamic.mac_change_epoch_for(&gateway);
    assert!(
        coordinator.apply_manager_neighbors(true, 1, &[(gateway.0, gateway.1, NeighborEntry { mac: mac_b })]),
        "premise: Go's push naming B is accepted"
    );
    assert_ne!(
        dynamic.mac_change_epoch_for(&gateway),
        epoch_before,
        "premise: the push bumped the gateway's shard"
    );
    assert_eq!(
        coordinator.static_neighbor_mac_for_test(gateway.0, gateway.1),
        Some(mac_b),
        "premise: the published static table resolves B"
    );
    // The view the push published: V0 with the gateway's static row on B.
    let v1 = Arc::new({
        let mut forwarding = (*v0).clone();
        forwarding.neighbors.insert(gateway, NeighborEntry { mac: mac_b });
        forwarding
    });

    // Later in the straddling tick: the flow's next packet resolves through
    // V0 (A) and seeds the flow cache.
    run_pass_neigh(&mut fx, &v0, STAMPED, PassView::current(), true, &ha, &dynamic);
    assert!(
        txn_flow_cache_entries(&fx.binding) > 0,
        "premise: the straddling packet seeds under the old view"
    );

    // Next tick: the worker adopts V1. The generation pair is unchanged.
    fx.binding.tick_neighbor_epochs = Some(dynamic.snapshot_shard_epochs());
    fx.binding.scratch.scratch_forwards.clear();
    run_pass_neigh(&mut fx, &v1, STAMPED, PassView::current(), true, &ha, &dynamic);
    assert_eq!(
        held_forwards_19034(&fx, entry.mac).1,
        0,
        "no packet may be sent to the MAC the gateway left"
    );
    assert_eq!(
        held_forwards_19034(&fx, mac_b),
        (1, 1),
        "the packet is sent to the gateway's current MAC"
    );
    assert!(
        neighbor_evictions_19034(&fx) >= 1,
        "the straddled entry is evicted on the neighbor epoch"
    );
}

/// #19034 (R4 review of b5a55949e3): the worker side of the straddle fix,
/// pinned in source. The worker loop must take the tick's epoch snapshot and
/// load the view through `snapshot_epochs_then_refresh_view`, which snapshots
/// BEFORE the load, and the descriptor pass must stamp from that snapshot.
/// The bump must be Release and the snapshot Acquire.
/// - The order is also killed behaviourally by
///   `tick_epoch_snapshot_predates_a_straddling_publish_19034` (loop-body
///   tests), through the helper's `after_snapshot` seam.
/// - The Release/Acquire pair is not observable on x86: under TSO every load
///   already acquires and `lock xadd` is a full fence. So this text pin is
///   its only cell.
#[test]
fn tick_epoch_snapshot_precedes_the_view_load_19034() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/afxdp");
    let loop_body =
        std::fs::read_to_string(root.join("worker/loop_body/mod.rs")).expect("read loop body");
    assert_eq!(
        loop_body.matches("snapshot_epochs_then_refresh_view(&dynamic_neighbors, &forwarding, &shared_runtime, || {}").count(),
        1,
        "the loop loads its view through the snapshot-first helper"
    );
    assert_eq!(
        loop_body.matches("refresh_runtime_view(").count(),
        0,
        "no tick view load bypasses the snapshot-first helper"
    );
    assert_eq!(
        loop_body
            .matches("binding.tick_neighbor_epochs = Some(tick_neighbor_epochs);")
            .count(),
        1,
        "every binding gets the tick's snapshot"
    );
    let reconcile =
        std::fs::read_to_string(root.join("worker/loop_body/reconcile.rs")).expect("read reconcile");
    let snapshot_at = reconcile
        .find("let epochs = dynamic_neighbors.snapshot_shard_epochs();")
        .expect("the helper takes the snapshot");
    let load_at = reconcile
        .find("let (new_forwarding, validation) = refresh_runtime_view(forwarding, shared_runtime, between);")
        .expect("the helper loads the view");
    assert!(snapshot_at < load_at, "the epoch snapshot must precede the view load");
    let descriptor = std::fs::read_to_string(root.join("poll_descriptor/mod.rs"))
        .expect("read descriptor pass");
    assert_eq!(
        descriptor.matches(".tick_neighbor_epochs\n").count(),
        1,
        "the seed stamps from the tick's snapshot"
    );
    let neighbors =
        std::fs::read_to_string(root.join("sharded_neighbor.rs")).expect("read neighbor map");
    assert_eq!(
        neighbors
            .matches("self.shard_mac_epochs[shard].fetch_add(1, Ordering::Release);")
            .count(),
        1,
        "the shard bump is Release"
    );
    assert_eq!(
        neighbors
            .matches("self.shard_mac_epochs[i].load(Ordering::Acquire)")
            .count(),
        1,
        "the epoch snapshot loads Acquire"
    );
}

/// Where the worker tick that seeds the flow takes its epoch snapshot,
/// relative to a snapshot refresh that changes the gateway (Codex review of
/// 57dbf877ff, F6-1).
#[derive(Clone, Copy, PartialEq, Eq)]
enum RotationTick19034 {
    /// Between the refresh's early neighbor rotation (changed shards bumped)
    /// and its view publication. The tick still loads the OLD view.
    BetweenRotationAndPublish,
    /// Before the refresh started.
    BeforeRefresh,
}

/// #19034, F6-1 scenario: an established flow; a same-plan snapshot moves the
/// gateway to a permanent MAC B (the fence accepts a permanent row
/// directly). A worker tick takes its epoch snapshot at `tick`, loads the
/// old view V0 (static A), and seeds the flow's next packet under it. Returns
/// the fixture, the coordinator's map, V0, V1 (V0 with the gateway on B) and
/// the two MACs.
fn refresh_straddle_19034(
    tick: RotationTick19034,
) -> (
    GreFixture,
    Arc<ShardedNeighborMap>,
    Arc<ForwardingState>,
    Arc<ForwardingState>,
    [u8; 6],
    [u8; 6],
) {
    let mut fx = udp_flow_fixture();
    let v0 = Arc::clone(&fx.forwarding);
    let (gateway, entry) = gateway_19034(&fx);
    let mut mac_b = entry.mac;
    mac_b[5] ^= 0x01;
    let mut snapshot = nat_snapshot_with_fabric();
    let mut coordinator = Coordinator::new();
    coordinator
        .refresh_runtime_snapshot(&snapshot)
        .expect("first apply");
    let dynamic = Arc::clone(coordinator.dynamic_neighbors_ref());
    let ha = txn_ha_state();
    let batch = run_pass_neigh(&mut fx, &v0, STAMPED, PassView::current(), true, &ha, &dynamic);
    assert!(batch.session_creates >= 1, "premise: the flow is established under 7/9");

    let row = snapshot
        .neighbors
        .iter_mut()
        .find(|row| row.ifindex == gateway.0 && row.ip.parse::<IpAddr>().ok() == Some(gateway.1))
        .expect("premise: the snapshot names the gateway");
    row.mac = mac_text_19034(mac_b);
    row.state = "permanent".to_string();
    snapshot.generation += 1;

    let epoch_before = dynamic.mac_change_epoch_for(&gateway);
    let captured: Arc<Mutex<Option<crate::afxdp::sharded_neighbor::ShardEpochSnapshot>>> =
        Arc::new(Mutex::new(None));
    match tick {
        RotationTick19034::BeforeRefresh => {
            *captured.lock().unwrap() = Some(dynamic.snapshot_shard_epochs());
        }
        RotationTick19034::BetweenRotationAndPublish => {
            let slot = Arc::clone(&captured);
            coordinator.after_neighbor_rotation_19034 = Some(Box::new(move |dynamic| {
                *slot.lock().unwrap() = Some(dynamic.snapshot_shard_epochs());
            }));
        }
    }
    coordinator
        .refresh_runtime_snapshot(&snapshot)
        .expect("refresh naming a permanent B");
    assert_eq!(
        coordinator.static_neighbor_mac_for_test(gateway.0, gateway.1),
        Some(mac_b),
        "premise: the published static table resolves B"
    );
    let tick_epochs = captured
        .lock()
        .unwrap()
        .take()
        .expect("premise: the worker tick took its snapshot");
    if tick == RotationTick19034::BetweenRotationAndPublish {
        assert_ne!(
            tick_epochs.epoch_for(&gateway),
            epoch_before,
            "premise: the tick's snapshot already shows the refresh's early bump"
        );
    }

    // That tick loaded V0 (nothing published yet) and seeds under it.
    fx.binding.tick_neighbor_epochs = Some(tick_epochs);
    run_pass_neigh(&mut fx, &v0, STAMPED, PassView::current(), true, &ha, &dynamic);
    assert!(
        txn_flow_cache_entries(&fx.binding) > 0,
        "premise: the flow seeds under the old view with MAC A"
    );
    let v1 = Arc::new({
        let mut forwarding = (*v0).clone();
        forwarding.neighbors.insert(gateway, NeighborEntry { mac: mac_b });
        forwarding
    });
    (fx, dynamic, v0, v1, entry.mac, mac_b)
}

/// #19034, Codex review of 57dbf877ff F6-1, end to end. The snapshot
/// refresh's early neighbor rotation bumps the changed gateway's shard
/// BEFORE the new view is published. A worker tick between the two
/// snapshots that epoch, loads the old view, and seeds MAC A with it. The G
/// entry then serves the flow's queued G packets in a #18560 held pass
/// under the retained old view. The refresh therefore bumps the changed keys
/// again after the publish, and the held pass must drop every packet and
/// send none to A. Without the post-publish bump the entry stays current
/// and all three go to A.
#[test]
fn held_pass_drops_a_seed_that_straddled_a_refresh_publish_19034() {
    let (mut fx, dynamic, v0, _v1, mac_a, _mac_b) =
        refresh_straddle_19034(RotationTick19034::BetweenRotationAndPublish);
    let views = views_with(STAMPED, &v0, NEWER);
    let ha = txn_ha_state();
    for _ in 0..3 {
        run_pass_neigh(
            &mut fx,
            &v0,
            NEWER,
            PassView {
                prev_views: Some(&views),
                held_pass: false,
                view: None,
            },
            true,
            &ha,
            &dynamic,
        );
    }
    assert_eq!(fx.binding.view_held.len(), 3, "premise: three 7/9 packets are parked");

    run_held_19034(&mut fx, &views, &dynamic);
    assert_held_backlog_dropped_19034(&fx, mac_a, "seed that straddled the refresh's publish");
}

/// F6-1 control 1 (Codex): an entry seeded from a snapshot taken BEFORE the
/// refresh's early bump is evicted as well; the held pass drops.
#[test]
fn held_pass_drops_a_seed_from_before_the_refresh_19034() {
    let (mut fx, dynamic, v0, _v1, mac_a, _mac_b) =
        refresh_straddle_19034(RotationTick19034::BeforeRefresh);
    let views = views_with(STAMPED, &v0, NEWER);
    let ha = txn_ha_state();
    for _ in 0..3 {
        run_pass_neigh(
            &mut fx,
            &v0,
            NEWER,
            PassView {
                prev_views: Some(&views),
                held_pass: false,
                view: None,
            },
            true,
            &ha,
            &dynamic,
        );
    }
    assert_eq!(fx.binding.view_held.len(), 3, "premise: three 7/9 packets are parked");

    run_held_19034(&mut fx, &views, &dynamic);
    assert_held_backlog_dropped_19034(&fx, mac_a, "seed from before the refresh");
}

/// F6-1 control 2 (Codex): an ordinary G+1 packet never hits the G entry the
/// straddling tick seeded (the flow-cache stamp carries the generation pair),
/// so it re-resolves under the new view and is sent to B, with or without the
/// post-publish bump.
#[test]
fn next_generation_packet_misses_a_straddled_seed_19034() {
    let (mut fx, dynamic, _v0, v1, mac_a, mac_b) =
        refresh_straddle_19034(RotationTick19034::BetweenRotationAndPublish);
    let ha = txn_ha_state();
    // A G+1 packet: the shim stamps it with the new generation pair.
    fx.meta.config_generation = NEWER.config_generation;
    fx.meta.fib_generation = NEWER.fib_generation;
    fx.binding.tick_neighbor_epochs = Some(dynamic.snapshot_shard_epochs());
    fx.binding.scratch.scratch_forwards.clear();
    run_pass_neigh(&mut fx, &v1, NEWER, PassView::current(), true, &ha, &dynamic);
    assert_eq!(
        held_forwards_19034(&fx, mac_a).1,
        0,
        "a G+1 packet must not be served the G entry's MAC A"
    );
    assert_eq!(
        held_forwards_19034(&fx, mac_b),
        (1, 1),
        "a G+1 packet is sent to the gateway's current MAC"
    );
}

/// #19078 held-pass variant: a native-GRE transit flow whose outer route is
/// 2-member dynamic-only IPv6 link-local ECMP (`fe80::1@reth0.80` and
/// `fe80::1@reth0.81`) with NO static outer neighbor rows and only the
/// non-static-pick member live in `dynamic_neighbors`. Seed under view 7/9
/// through the real descriptor path, park three 7/9 packets behind view 8/9,
/// then replace or delete the live outer member's neighbor. The held pass
/// must evict on `PostHitNeighborMac` and drop all three packets instead of
/// forwarding them to the stale outer MAC.
#[test]
fn held_pass_drops_tunnel_over_dynamic_only_outer_ecmp_on_live_member_change_19078() {
    let nh: IpAddr = "fe80::1".parse().expect("link-local next hop");
    let old_mac = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
    let new_mac = [0x00, 0x11, 0x22, 0x33, 0x44, 0x66];
    let b_ifindex = (13..300)
        .find(|i| {
            *i != 362
                && ShardedNeighborMap::shard_index(&(*i, nh))
                    != ShardedNeighborMap::shard_index(&(12, nh))
        })
        .expect("distinct shard ifindex");

    for withdraw in [false, true] {
        let mut snapshot = native_gre_pbr_snapshot(false);
        snapshot.default_policy = "deny".to_string();
        snapshot.policies = vec![crate::PolicyRuleSnapshot {
            name: "lan-sfmix".to_string(),
            from_zone: "lan".to_string(),
            to_zone: "sfmix".to_string(),
            source_addresses: vec!["any".to_string()],
            destination_addresses: vec!["any".to_string()],
            applications: vec!["any".to_string()],
            application_terms: Vec::new(),
            action: "permit".to_string(),
            ..Default::default()
        }];
        let mut b_iface = snapshot.interfaces[0].clone();
        b_iface.name = "reth0.81".to_string();
        b_iface.linux_name = "ge-0-0-2.81".to_string();
        b_iface.ifindex = b_ifindex;
        b_iface.vlan_id = 81;
        b_iface.addresses[0].address = "2001:559:8585:81::8/64".to_string();
        snapshot.interfaces.push(b_iface);
        let route = snapshot
            .routes
            .iter_mut()
            .find(|route| route.table == "inet6.0")
            .expect("outer inet6.0 route");
        route.next_hops = vec!["fe80::1@reth0.80".to_string(), "fe80::1@reth0.81".to_string()];
        let forwarding = Arc::new(build_forwarding_state(&snapshot));

        let static_pick = crate::afxdp::forwarding::resolve_tunnel_outer(&forwarding, None, 1, 0)
            .expect("premise: outer route resolves static-only")
            .resolution
            .egress_ifindex;
        let live_member = if static_pick == 12 { b_ifindex } else { 12 };
        let live_key = (live_member, nh);
        let dynamic = Arc::new(ShardedNeighborMap::new());
        assert!(
            dynamic.insert_if_changed(live_key, NeighborEntry { mac: old_mac }),
            "premise: only the non-static-pick outer member has a dynamic neighbor"
        );

        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 5, 0);
        binding.interface = Arc::<str>::from("reth1.0");
        let source = Ipv4Addr::new(10, 0, 61, 100);
        let destination = Ipv4Addr::new(10, 255, 192, 41);
        let mut frame = build_udp_frame_v4_full(TEST_RETH1_PARENT_MAC, source, destination, 64);
        frame[34..36].copy_from_slice(&40001u16.to_be_bytes());
        frame[36..38].copy_from_slice(&5000u16.to_be_bytes());
        let mut meta = txn_meta_v4(5, 0, frame.len() as u16);
        meta.protocol = PROTO_UDP;
        meta.payload_offset = 42;
        meta.config_generation = STAMPED.config_generation;
        meta.fib_generation = STAMPED.fib_generation;
        meta.flow_src_addr[..4].copy_from_slice(&source.octets());
        meta.flow_dst_addr[..4].copy_from_slice(&destination.octets());
        meta.flow_src_port = 40001;
        meta.flow_dst_port = 5000;
        let (_tx, rx) = mpsc::sync_channel(8);
        let mut fx = GreFixture {
            binding,
            sessions: SessionTable::new(),
            forwarding: Arc::clone(&forwarding),
            rx,
            deliveries: Arc::new(ArcSwap::from_pointee(BTreeMap::new())),
            frame,
            meta,
        };

        let views = seed_and_park_19034(&mut fx, &forwarding, &dynamic);
        let cached_entry = fx
            .binding
            .flow
            .flow_cache
            .entries
            .iter()
            .flatten()
            .next()
            .expect("premise: flow cache holds the tunnel entry");
        assert_eq!(
            cached_entry.decision.resolution.outer_egress_ifindex, live_member,
            "#19078: seeded tunnel entry must record the live outer ECMP member"
        );
        assert_eq!(
            cached_entry.neighbor_shard,
            ShardedNeighborMap::shard_index(&live_key) as u16,
            "#19078: seeded tunnel entry must stamp the live outer ECMP member's shard"
        );

        if withdraw {
            assert!(
                dynamic.remove_if_present(&live_key),
                "premise: DELNEIGH withdraws the live outer member"
            );
        } else {
            assert!(
                dynamic.insert_if_changed(live_key, NeighborEntry { mac: new_mac }),
                "premise: MAC replacement updates the live outer member"
            );
        }

        run_held_19034(&mut fx, &views, &dynamic);
        assert_held_backlog_dropped_19034(
            &fx,
            old_mac,
            if withdraw {
                "#19078 DELNEIGH on live dynamic-only outer ECMP member"
            } else {
                "#19078 MAC replacement on live dynamic-only outer ECMP member"
            },
        );
    }
}

/// #19059: push `stamps.len()` distinct UMEM frames of `fx`'s UDP packet onto
/// the RX ring, each carrying its own `(config_generation, fib_generation)`
/// stamp in its own UMEM frame slot so a single batch can straddle a publish.
fn push_stamped_batch_19059(fx: &mut GreFixture, start_slot: usize, stamps: &[(u64, u32)]) {
    let meta_len = std::mem::size_of::<UserspaceDpMeta>();
    for (i, &(cfg, fib)) in stamps.iter().enumerate() {
        let frame_offset = (start_slot + i) * (UMEM_FRAME_SIZE as usize) + 128;
        let mut meta = fx.meta;
        meta.config_generation = cfg;
        meta.fib_generation = fib;
        let meta_bytes = unsafe {
            std::slice::from_raw_parts((&meta as *const UserspaceDpMeta).cast::<u8>(), meta_len)
        };
        unsafe {
            fx.binding
                .umem
                .area()
                .slice_mut_unchecked(frame_offset - meta_len, meta_len)
                .expect("meta slice")
                .copy_from_slice(meta_bytes);
            fx.binding
                .umem
                .area()
                .slice_mut_unchecked(frame_offset, fx.frame.len())
                .expect("frame slice")
                .copy_from_slice(&fx.frame);
        }
        fx.binding.xsk.rx.push_for_test(XdpDesc {
            addr: frame_offset as u64,
            len: fx.frame.len() as u32,
            options: 0,
        });
    }
}

/// #19059: run one descriptor pass with explicit `available`, optional sibling
/// binding, optional `EagerFibAdoption`, and live HA snapshot.
#[expect(clippy::too_many_arguments, reason = "test helper matching poll_binding_process_descriptor_in_view")]
fn run_batch_19059(
    fx: &mut GreFixture,
    right_siblings: &mut [BindingWorker],
    forwarding: &ForwardingState,
    validation: ValidationState,
    available: u32,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    pass: PassView<'_>,
    eager_fib: Option<EagerFibAdoption<'_>>,
) -> BatchCounters {
    let ident = fx.binding.identity();
    let binding_lookup = WorkerBindingLookup::from_bindings(std::slice::from_ref(&fx.binding));
    let mirror_targets = MirrorTargetMap::default();
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let ike_exchanges = Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new());
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let last_resolution = Arc::new(Mutex::new(None));
    let peer_worker_commands = Vec::new();
    let rg_epochs = std::array::from_fn(|_| AtomicU32::new(0));
    let pptp = Arc::new(crate::session::pptp_control::PptpControlInbox::default());
    let worker_ctx = WorkerContext {
        pptp_control: &pptp,
        ident: &ident,
        binding_lookup: &binding_lookup,
        mirror_targets: &mirror_targets,
        forwarding,
        ha_state,
        forwarding_active_rgs: &*EMPTY_FWD_ACTIVE_RGS_16217,
        dynamic_neighbors,
        neighbor_resolver: None,
        shared_sessions: &shared_sessions,
        shared_nat_sessions: &shared_nat_sessions,
        shared_forward_wire_sessions: &shared_forward_wire_sessions,
        shared_owner_rg_indexes: &shared_owner_rg_indexes,
        ike_exchanges: &ike_exchanges,
        slow_path: None,
        event_stream: None,
        local_tunnel_deliveries: &fx.deliveries,
        recent_exceptions: &recent_exceptions,
        last_resolution: &last_resolution,
        peer_worker_commands: &peer_worker_commands,
        worker_commands_by_id: crate::afxdp::empty_worker_commands_by_id(),
        rg_epochs: &rg_epochs,
        cold_path_sample_mask: 0xff,
    };
    let mut screen = ScreenState::new();
    let mut batch = BatchCounters::default();
    let mut dbg = DebugPollCounters::default();
    let mut telemetry = TelemetryContext {
        dbg: &mut dbg,
        counters: &mut batch,
    };
    let area = UmemAreaHandle::from_umem(&fx.binding.umem);
    super::poll_descriptor::poll_binding_process_descriptor_in_view(
        &mut fx.binding,
        0,
        &mut [],
        right_siblings,
        &area,
        available,
        None,
        &mut fx.sessions,
        &mut screen,
        validation,
        NOW_NS,
        NOW_NS / 1_000_000_000,
        0,
        0,
        -1,
        -1,
        &worker_ctx,
        &mut telemetry,
        pass,
        eager_fib,
        None,
    );
    batch
}

/// #19059 (item 2 — AHEAD at FIB-only bumps): when the coordinator publishes a
/// validation-only FIB advance reusing the exact same `Arc<ForwardingState>`,
/// a worker still on `(7, 9)` eagerly adopts `(7, 10)` mid-batch on the first
/// `(7, 10)` packet, preserves `(7, 9)` in `prev_views`, resets sibling
/// `seen_current_stamp`, and forwards every packet with zero AHEAD drops.
#[test]
fn ahead_fib_only_bump_eagerly_adopts_mid_batch_without_drops_19059() {
    let mut fx = udp_flow_fixture();
    let fwd = Arc::clone(&fx.forwarding);
    let ha = txn_ha_state();
    let dynamic = Arc::new(ShardedNeighborMap::default());

    // Seed session + flow cache at (7, 9).
    run_pass_neigh(&mut fx, &fwd, STAMPED, PassView::current(), true, &ha, &dynamic);
    run_pass_neigh(&mut fx, &fwd, STAMPED, PassView::current(), true, &ha, &dynamic);
    assert!(
        fx.binding.flow.flow_cache.entries.iter().flatten().next().is_some(),
        "premise: flow cache is seeded at (7, 9)"
    );

    // Coordinator publishes validation-only FIB bump (7, 9) -> (7, 10) reusing `fwd`.
    let fib_next = ValidationState {
        fib_generation: 10,
        ..STAMPED
    };
    let channel = RuntimeViewChannel::default();
    channel.publish_for_test(fib_next, Arc::clone(&fwd));
    let reader = channel.reader();

    // Sibling binding had already validated (7, 9); adoption must clear its flag.
    let mut sibling = BindingWorker::new_for_mirror_test(1, 0, 25, 0);
    sibling.seen_current_stamp = true;

    let mut worker_validation = STAMPED;
    let mut prev_views = PrevViews::default();
    push_stamped_batch_19059(&mut fx, 2, &[(7, 9), (7, 9), (7, 10), (7, 10), (7, 10)]);
    let batch = run_batch_19059(
        &mut fx,
        std::slice::from_mut(&mut sibling),
        &fwd,
        worker_validation,
        5,
        &ha,
        &dynamic,
        PassView::current(),
        Some(EagerFibAdoption {
            forwarding: &fwd,
            shared_runtime: &reader,
            validation: &mut worker_validation,
            prev_views: &mut prev_views,
        }),
    );

    assert_eq!(
        fx.binding.live.generation_mismatch_ahead.load(Ordering::Relaxed),
        0,
        "validation-only FIB bump must incur 0 AHEAD drops"
    );
    assert_eq!(
        fx.binding.live.generation_mismatch_behind.load(Ordering::Relaxed),
        0,
        "no BEHIND drops on straddling FIB-only batch"
    );
    assert_eq!(batch.validated_packets, 5, "all 5 packets must validate");
    assert_eq!(
        fx.binding.scratch.scratch_forwards.len(),
        5,
        "all 5 packets (2 old + 3 new FIB gen) must forward"
    );
    assert_eq!(
        worker_validation, fib_next,
        "worker validation must advance in place to (7, 10)"
    );
    assert_eq!(
        prev_views.find(7, 9, NOW_NS),
        Some(0),
        "left view (7, 9) must be retained in prev_views for other bindings"
    );
    assert!(
        !sibling.seen_current_stamp,
        "eager adoption must reset sibling bindings' seen_current_stamp"
    );
    assert!(
        fx.binding.seen_current_stamp,
        "ingress binding validated (7, 10) packets after adoption"
    );
    let cached = fx
        .binding
        .flow
        .flow_cache
        .entries
        .iter()
        .flatten()
        .next()
        .expect("flow cache re-seeded at (7, 10)");
    assert_eq!(
        (cached.stamp.config_generation, cached.stamp.fib_generation),
        (7, 10),
        "flow cache entry must be re-seeded at (7, 10)"
    );
    let stamp_old = crate::session::ForwardingGenerationStamp {
        config_generation: 7,
        fib_generation: 9,
        neighbor_generation: 0,
        valid: true,
    };
    let stamp_new = crate::session::ForwardingGenerationStamp {
        config_generation: 7,
        fib_generation: 10,
        neighbor_generation: 0,
        valid: true,
    };
    assert!(
        fx.sessions.forwarding_resolution_is_stale(stamp_old),
        "eager FIB adoption must advance SessionTable forwarding_revalidation_gen past (7, 9)"
    );
    assert!(
        !fx.sessions.forwarding_resolution_is_stale(stamp_new),
        "SessionTable forwarding_revalidation_gen must match adopted (7, 10)"
    );
    let live_forwarding_gen = fx
        .sessions
        .probe_with_origin(&cached.key)
        .expect("established session must exist after adopted pass")
        .0
        .forwarding_generation;
    assert_eq!(
        live_forwarding_gen, stamp_new,
        "re-resolved session row must be stamped with adopted (7, 10)"
    );
}

/// #19059 (item 2 fail-closed — #6592): when the published `(7, 10)` view
/// rotated the forwarding `Arc` (real route/policy/RG-ownership rebuild),
/// eager adoption MUST refuse and packets stamped `(7, 10)` must drop as AHEAD.
#[test]
fn ahead_fib_bump_on_rotated_forwarding_arc_fails_closed_19059() {
    let mut fx = udp_flow_fixture();
    let fwd_old = Arc::clone(&fx.forwarding);
    let fwd_new = Arc::new((*fwd_old).clone());
    let ha = txn_ha_state();
    let dynamic = Arc::new(ShardedNeighborMap::default());

    run_pass_neigh(&mut fx, &fwd_old, STAMPED, PassView::current(), true, &ha, &dynamic);
    run_pass_neigh(&mut fx, &fwd_old, STAMPED, PassView::current(), true, &ha, &dynamic);

    let fib_next = ValidationState {
        fib_generation: 10,
        ..STAMPED
    };
    let channel = RuntimeViewChannel::default();
    channel.publish_for_test(fib_next, Arc::clone(&fwd_new));
    let reader = channel.reader();

    let mut worker_validation = STAMPED;
    let mut prev_views = PrevViews::default();
    push_stamped_batch_19059(&mut fx, 2, &[(7, 10), (7, 10), (7, 10)]);
    let batch = run_batch_19059(
        &mut fx,
        &mut [],
        &fwd_old,
        worker_validation,
        3,
        &ha,
        &dynamic,
        PassView::current(),
        Some(EagerFibAdoption {
            forwarding: &fwd_old,
            shared_runtime: &reader,
            validation: &mut worker_validation,
            prev_views: &mut prev_views,
        }),
    );

    assert_eq!(
        fx.binding.live.generation_mismatch_ahead.load(Ordering::Relaxed),
        3,
        "rotated forwarding Arc must fail closed and drop all 3 packets as AHEAD"
    );
    assert_eq!(batch.validated_packets, 0);
    assert!(fx.binding.scratch.scratch_forwards.is_empty());
    assert_eq!(worker_validation, STAMPED, "worker validation must remain on (7, 9)");
    assert!(prev_views.is_empty(), "refused adoption must not touch prev_views");
}

/// #19059 (item 2 fail-closed): a config-generation advance (even reusing the
/// same Arc) and a spoofed ahead FIB stamp when the published view did not
/// advance must both fail closed as AHEAD drops.
#[test]
fn ahead_config_bump_and_spoofed_fib_stamp_fail_closed_19059() {
    let mut fx = udp_flow_fixture();
    let fwd = Arc::clone(&fx.forwarding);
    let ha = txn_ha_state();
    let dynamic = Arc::new(ShardedNeighborMap::default());

    let channel = RuntimeViewChannel::default();
    channel.publish_for_test(NEWER, Arc::clone(&fwd));
    let reader = channel.reader();

    let mut worker_validation = STAMPED;
    let mut prev_views = PrevViews::default();
    push_stamped_batch_19059(&mut fx, 2, &[(8, 9), (8, 9)]);
    run_batch_19059(
        &mut fx,
        &mut [],
        &fwd,
        worker_validation,
        2,
        &ha,
        &dynamic,
        PassView::current(),
        Some(EagerFibAdoption {
            forwarding: &fwd,
            shared_runtime: &reader,
            validation: &mut worker_validation,
            prev_views: &mut prev_views,
        }),
    );
    assert_eq!(
        fx.binding.live.generation_mismatch_ahead.load(Ordering::Relaxed),
        2,
        "config-generation bump must never eagerly adopt"
    );
    assert_eq!(worker_validation, STAMPED);
    assert!(prev_views.is_empty());

    // Now publish STAMPED (no advance) and send a spoofed ahead FIB stamp (7, 99).
    channel.publish_for_test(STAMPED, Arc::clone(&fwd));
    push_stamped_batch_19059(&mut fx, 6, &[(7, 99)]);
    run_batch_19059(
        &mut fx,
        &mut [],
        &fwd,
        worker_validation,
        1,
        &ha,
        &dynamic,
        PassView::current(),
        Some(EagerFibAdoption {
            forwarding: &fwd,
            shared_runtime: &reader,
            validation: &mut worker_validation,
            prev_views: &mut prev_views,
        }),
    );
    assert_eq!(
        fx.binding.live.generation_mismatch_ahead.load(Ordering::Relaxed),
        3,
        "spoofed ahead FIB stamp with no published advance must drop as AHEAD"
    );
    assert_eq!(worker_validation, STAMPED);

    // Subcase (c): live publishes a genuine validation-only (7, 10) advance
    // reusing `fwd`, while a packet arrives stamped even further ahead (7, 99).
    // The worker adopts (7, 10) AND re-classifies the packet against (7, 10),
    // which MUST still fail closed as an AHEAD drop (never force Valid).
    let fib_next = ValidationState {
        fib_generation: 10,
        ..STAMPED
    };
    channel.publish_for_test(fib_next, Arc::clone(&fwd));
    push_stamped_batch_19059(&mut fx, 8, &[(7, 99)]);
    let batch_spoofed = run_batch_19059(
        &mut fx,
        &mut [],
        &fwd,
        worker_validation,
        1,
        &ha,
        &dynamic,
        PassView::current(),
        Some(EagerFibAdoption {
            forwarding: &fwd,
            shared_runtime: &reader,
            validation: &mut worker_validation,
            prev_views: &mut prev_views,
        }),
    );
    assert_eq!(
        worker_validation, fib_next,
        "worker adopts the legitimately published validation-only (7, 10)"
    );
    assert_eq!(
        prev_views.find(7, 9, NOW_NS),
        Some(0),
        "left view (7, 9) retained upon adoption"
    );
    assert_eq!(
        batch_spoofed.validated_packets, 0,
        "packet stamped (7, 99) must NOT validate against adopted (7, 10)"
    );
    assert!(
        fx.binding.scratch.scratch_forwards.is_empty(),
        "packet stamped (7, 99) must not forward after adopting (7, 10)"
    );
    assert_eq!(
        fx.binding.live.generation_mismatch_ahead.load(Ordering::Relaxed),
        4,
        "re-classified (7, 99) packet must still drop as generation_mismatch_ahead"
    );
}

/// #19059 (item 2): after eager validation-only FIB adoption mid-batch, any
/// trailing/out-of-order `(7, 9)` packet in the same batch (e.g. RPS/generic
/// ring) sees `(7, 9)` in `prev_views` and parks instead of dropping BEHIND.
#[test]
fn ahead_fib_only_bump_retains_left_view_for_trailing_old_packets_19059() {
    let mut fx = udp_flow_fixture();
    let fwd = Arc::clone(&fx.forwarding);
    let ha = txn_ha_state();
    let dynamic = Arc::new(ShardedNeighborMap::default());

    let fib_next = ValidationState {
        fib_generation: 10,
        ..STAMPED
    };
    let channel = RuntimeViewChannel::default();
    channel.publish_for_test(fib_next, Arc::clone(&fwd));
    let reader = channel.reader();

    let mut worker_validation = STAMPED;
    let mut prev_views = PrevViews::default();
    // First packet triggers eager adoption to (7, 10); second is a trailing (7, 9).
    push_stamped_batch_19059(&mut fx, 2, &[(7, 10), (7, 9)]);
    run_batch_19059(
        &mut fx,
        &mut [],
        &fwd,
        worker_validation,
        2,
        &ha,
        &dynamic,
        PassView::current(),
        Some(EagerFibAdoption {
            forwarding: &fwd,
            shared_runtime: &reader,
            validation: &mut worker_validation,
            prev_views: &mut prev_views,
        }),
    );
    assert_eq!(worker_validation, fib_next);
    assert_eq!(
        fx.binding.live.generation_mismatch_ahead.load(Ordering::Relaxed),
        0
    );
    assert_eq!(
        fx.binding.live.generation_mismatch_behind.load(Ordering::Relaxed),
        0,
        "trailing (7, 9) packet must park against the newly retained view, not drop BEHIND"
    );
    assert_eq!(
        fx.binding.view_held.len(),
        1,
        "trailing (7, 9) packet must be parked for the held pass"
    );
}

/// #19059 (item 3 — NEWER in-batch reseed): a single RX batch straddling a
/// publish `[3x (7, 9), 3x (8, 9)]` parks the 3 older packets and stops BEFORE
/// the first `(8, 9)` packet (putting it back on the RX ring). The held pass
/// then serves all 3 older packets from the intact `(7, 9)` flow-cache entry
/// (0 NEWER held-misses, strict FIFO order), and the following ordinary pass
/// consumes and forwards the 3 `(8, 9)` packets with exact metadata counts.
#[test]
fn straddling_batch_serves_parked_old_packets_before_new_reseed_19059() {
    let mut fx = udp_flow_fixture();
    let fwd = Arc::clone(&fx.forwarding);
    let ha = txn_ha_state();
    let dynamic = Arc::new(ShardedNeighborMap::default());

    // Seed session + flow cache under (7, 9).
    run_pass_neigh(&mut fx, &fwd, STAMPED, PassView::current(), true, &ha, &dynamic);
    run_pass_neigh(&mut fx, &fwd, STAMPED, PassView::current(), true, &ha, &dynamic);

    // Worker adopts (8, 9), retaining (7, 9).
    let views = views_with(STAMPED, &fwd, NEWER);
    let normal = PassView {
        prev_views: Some(&views),
        held_pass: false,
        view: None,
    };

    // Single straddling batch: 3 old (7, 9) followed by 3 new (8, 9).
    push_stamped_batch_19059(
        &mut fx,
        2,
        &[(7, 9), (7, 9), (7, 9), (8, 9), (8, 9), (8, 9)],
    );

    // Pass 1 (ordinary): parks the 3 old packets, unreads the first (8, 9) and stops.
    let b1 = run_batch_19059(&mut fx, &mut [], &fwd, NEWER, 6, &ha, &dynamic, normal, None);
    assert_eq!(
        fx.binding.view_held.len(),
        3,
        "all 3 old packets must be parked"
    );
    assert_eq!(
        fx.binding.scratch.scratch_forwards.len(),
        0,
        "new (8, 9) packets must not run ahead of parked (7, 9) packets"
    );
    assert_eq!(
        fx.binding.xsk.rx.available(),
        3,
        "the 3 (8, 9) packets must remain unread on the RX ring"
    );
    assert_eq!(
        b1.metadata_packets, 3,
        "unread (8, 9) descriptor must not be counted before it is processed"
    );
    let cached = fx
        .binding
        .flow
        .flow_cache
        .entries
        .iter()
        .flatten()
        .next()
        .expect("flow cache entry must still be present");
    assert_eq!(
        (cached.stamp.config_generation, cached.stamp.fib_generation),
        (7, 9),
        "flow cache must NOT be re-seeded to (8, 9) before the held pass runs"
    );

    // Pass 2 (held): drains the 3 parked (7, 9) packets against the intact (7, 9) entry.
    let (held_idx, held_fwd, held_val) =
        super::worker::held_pass_view(&fx.binding.view_held, &views, NOW_NS, &fwd, NEWER);
    assert_eq!(held_idx, Some(0));
    let held_pass = PassView {
        prev_views: Some(&views),
        held_pass: true,
        view: held_idx,
    };
    run_batch_19059(&mut fx, &mut [], held_fwd, held_val, 0, &ha, &dynamic, held_pass, None);
    assert!(fx.binding.view_held.is_empty(), "held pass drained view_held");
    assert_eq!(
        fx.binding.live.generation_held_hits.load(Ordering::Relaxed),
        3,
        "all 3 parked packets must hit the intact (7, 9) entry"
    );
    assert_eq!(
        fx.binding.live.generation_held_misses.load(Ordering::Relaxed),
        0,
        "0 NEWER held-misses when straddling batch yields to the held pass"
    );
    assert_eq!(
        fx.binding.scratch.scratch_forwards.len(),
        3,
        "all 3 older packets forwarded in FIFO order before any newer packet"
    );

    // Pass 3 (ordinary): consumes the 3 remaining (8, 9) packets from the RX ring.
    let b3 = run_batch_19059(&mut fx, &mut [], &fwd, NEWER, 3, &ha, &dynamic, normal, None);
    assert_eq!(fx.binding.xsk.rx.available(), 0, "RX ring fully drained");
    assert_eq!(b3.metadata_packets, 3, "exact metadata count for the 3 (8, 9) packets");
    assert_eq!(b3.validated_packets, 3);
    assert_eq!(
        fx.binding.scratch.scratch_forwards.len(),
        3,
        "all 3 newer packets forwarded after the older ones"
    );
    let cached_after = fx
        .binding
        .flow
        .flow_cache
        .entries
        .iter()
        .flatten()
        .next()
        .expect("flow cache re-seeded at (8, 9)");
    assert_eq!(
        (
            cached_after.stamp.config_generation,
            cached_after.stamp.fib_generation
        ),
        (8, 9),
        "flow cache is now seeded at (8, 9)"
    );
}

/// #19059 (item 3 fail-closed): pausing a straddling batch for the held pass
/// still fails closed when (a) the new view denies the flow, or (b) live HA
/// demotes the flow's RG (both the held pass and the new-view pass refuse to
/// forward locally).
#[test]
fn straddling_batch_new_view_deny_or_demote_still_fails_closed_19059() {
    // Subcase (a): new view (8, 9) has no permit policy (default deny).
    {
        let mut fx = udp_flow_fixture();
        let fwd_old = Arc::clone(&fx.forwarding);
        let mut deny_snap = nat_snapshot_with_fabric();
        deny_snap.policies.clear();
        let fwd_deny = Arc::new(build_forwarding_state(&deny_snap));
        let ha = txn_ha_state();
        let dynamic = Arc::new(ShardedNeighborMap::default());

        run_pass_neigh(&mut fx, &fwd_old, STAMPED, PassView::current(), true, &ha, &dynamic);
        run_pass_neigh(&mut fx, &fwd_old, STAMPED, PassView::current(), true, &ha, &dynamic);

        let views = views_with(STAMPED, &fwd_old, NEWER);
        let normal = PassView {
            prev_views: Some(&views),
            held_pass: false,
            view: None,
        };
        push_stamped_batch_19059(&mut fx, 2, &[(7, 9), (7, 9), (8, 9), (8, 9)]);

        // Pass 1: parks the 2 old packets, leaves the 2 new packets unread.
        run_batch_19059(&mut fx, &mut [], &fwd_deny, NEWER, 4, &ha, &dynamic, normal, None);
        assert_eq!(fx.binding.view_held.len(), 2);
        assert_eq!(fx.binding.xsk.rx.available(), 2);

        // Pass 2 (held): serves the 2 (7, 9) packets under their own (7, 9) view.
        let (held_idx, held_fwd, held_val) =
            super::worker::held_pass_view(&fx.binding.view_held, &views, NOW_NS, &fwd_deny, NEWER);
        let held_pass = PassView {
            prev_views: Some(&views),
            held_pass: true,
            view: held_idx,
        };
        run_batch_19059(&mut fx, &mut [], held_fwd, held_val, 0, &ha, &dynamic, held_pass, None);
        assert_eq!(fx.binding.live.generation_held_hits.load(Ordering::Relaxed), 2);
        assert_eq!(fx.binding.scratch.scratch_forwards.len(), 2);

        // Pass 3 (ordinary under fwd_deny): the 2 (8, 9) packets must be denied!
        run_batch_19059(&mut fx, &mut [], &fwd_deny, NEWER, 2, &ha, &dynamic, normal, None);
        assert_eq!(fx.binding.xsk.rx.available(), 0);
        assert!(
            fx.binding.scratch.scratch_forwards.is_empty(),
            "new-view packets must fail closed under the denying (8, 9) policy"
        );
    }

    // Subcase (b): live HA demotes RG 1 during the straddling batch.
    {
        let mut fx = udp_flow_fixture();
        let fwd = Arc::clone(&fx.forwarding);
        let ha_active = txn_ha_state();
        let mut ha_demoted = ha_active.clone();
        for group in ha_demoted.values_mut() {
            group.active = false;
            group.lease = HAForwardingLease::Inactive;
        }
        let dynamic = Arc::new(ShardedNeighborMap::default());

        run_pass_neigh(&mut fx, &fwd, STAMPED, PassView::current(), true, &ha_active, &dynamic);
        run_pass_neigh(&mut fx, &fwd, STAMPED, PassView::current(), true, &ha_active, &dynamic);

        let views = views_with(STAMPED, &fwd, NEWER);
        let normal = PassView {
            prev_views: Some(&views),
            held_pass: false,
            view: None,
        };
        push_stamped_batch_19059(&mut fx, 2, &[(7, 9), (7, 9), (8, 9), (8, 9)]);

        // Pass 1: parks the 2 old packets, unreads the 2 new packets.
        run_batch_19059(&mut fx, &mut [], &fwd, NEWER, 4, &ha_demoted, &dynamic, normal, None);
        assert_eq!(fx.binding.view_held.len(), 2);
        assert_eq!(fx.binding.xsk.rx.available(), 2);

        // Pass 2 (held under demoted live HA): must fail closed (0 forwarded, 2 held misses).
        let (held_idx, held_fwd, held_val) =
            super::worker::held_pass_view(&fx.binding.view_held, &views, NOW_NS, &fwd, NEWER);
        let held_pass = PassView {
            prev_views: Some(&views),
            held_pass: true,
            view: held_idx,
        };
        run_batch_19059(&mut fx, &mut [], held_fwd, held_val, 0, &ha_demoted, &dynamic, held_pass, None);
        assert_eq!(fx.binding.live.generation_held_hits.load(Ordering::Relaxed), 0);
        assert_eq!(fx.binding.live.generation_held_misses.load(Ordering::Relaxed), 2);
        assert!(
            fx.binding.scratch.scratch_forwards.is_empty(),
            "held pass must fail closed when the RG is demoted"
        );

        // Pass 3 (ordinary under demoted live HA): must never forward locally;
        // every queued forward must be redirected to the peer via FabricRedirect.
        run_batch_19059(&mut fx, &mut [], &fwd, NEWER, 2, &ha_demoted, &dynamic, normal, None);
        assert_eq!(fx.binding.xsk.rx.available(), 0);
        assert!(
            fx.binding
                .scratch
                .scratch_forwards
                .iter()
                .all(|req| req.decision.resolution.disposition == ForwardingDisposition::FabricRedirect),
            "new-view pass under demoted HA must never forward locally (only FabricRedirect or drop)"
        );
    }
}

/// #19059 (items 2 + 3 combined): when a batch has parked older-view `(7, 8)`
/// packets followed by AHEAD FIB-only `(7, 10)` packets while the worker sits
/// on `(7, 9)`, the batch stops before `(7, 10)` WITHOUT eagerly adopting yet
/// (protecting `prev_views` and the `(7, 8)` flow-cache entry). The held pass
/// drains `(7, 8)`, and the following ordinary pass eagerly adopts `(7, 10)`
/// and forwards both with 0 AHEAD drops and 0 NEWER held-misses.
#[test]
fn straddling_batch_parked_old_then_ahead_fib_bump_drains_held_first_19059() {
    let mut fx = udp_flow_fixture();
    let fwd = Arc::clone(&fx.forwarding);
    let ha = txn_ha_state();
    let dynamic = Arc::new(ShardedNeighborMap::default());

    let v8 = ValidationState {
        fib_generation: 8,
        ..STAMPED
    };
    let v9 = STAMPED; // (7, 9)
    let v10 = ValidationState {
        fib_generation: 10,
        ..STAMPED
    };

    // Seed flow cache at (7, 8).
    fx.meta.fib_generation = 8;
    run_pass_neigh(&mut fx, &fwd, v8, PassView::current(), true, &ha, &dynamic);
    run_pass_neigh(&mut fx, &fwd, v8, PassView::current(), true, &ha, &dynamic);
    fx.meta.fib_generation = 9;

    // Worker has moved to (7, 9), retaining (7, 8); coordinator already bumped to (7, 10).
    let mut worker_validation = v9;
    let mut prev_views = views_with(v8, &fwd, v9);
    let channel = RuntimeViewChannel::default();
    channel.publish_for_test(v10, Arc::clone(&fwd));
    let reader = channel.reader();

    push_stamped_batch_19059(&mut fx, 2, &[(7, 8), (7, 8), (7, 10), (7, 10)]);

    // Pass 1: parks the 2x (7, 8) packets and unreads the 2x (7, 10) packets.
    run_batch_19059(
        &mut fx,
        &mut [],
        &fwd,
        worker_validation,
        4,
        &ha,
        &dynamic,
        PassView::current(),
        Some(EagerFibAdoption {
            forwarding: &fwd,
            shared_runtime: &reader,
            validation: &mut worker_validation,
            prev_views: &mut prev_views,
        }),
    );
    assert_eq!(worker_validation, v9, "must not eagerly adopt while old packets are parked");
    assert_eq!(fx.binding.view_held.len(), 2);
    assert_eq!(fx.binding.xsk.rx.available(), 2);

    // Pass 2 (held): serves both (7, 8) packets from the intact (7, 8) entry.
    let (held_idx, held_fwd, held_val) =
        super::worker::held_pass_view(&fx.binding.view_held, &prev_views, NOW_NS, &fwd, worker_validation);
    assert_eq!(held_idx, Some(0));
    let held_pass = PassView {
        prev_views: Some(&prev_views),
        held_pass: true,
        view: held_idx,
    };
    run_batch_19059(&mut fx, &mut [], held_fwd, held_val, 0, &ha, &dynamic, held_pass, None);
    assert_eq!(fx.binding.live.generation_held_hits.load(Ordering::Relaxed), 2);
    assert_eq!(fx.binding.live.generation_held_misses.load(Ordering::Relaxed), 0);
    assert_eq!(fx.binding.scratch.scratch_forwards.len(), 2);

    // Pass 3 (ordinary): reads the 2x (7, 10) packets, eagerly adopts (7, 10), forwards both.
    run_batch_19059(
        &mut fx,
        &mut [],
        &fwd,
        worker_validation,
        2,
        &ha,
        &dynamic,
        PassView::current(),
        Some(EagerFibAdoption {
            forwarding: &fwd,
            shared_runtime: &reader,
            validation: &mut worker_validation,
            prev_views: &mut prev_views,
        }),
    );
    assert_eq!(worker_validation, v10, "eagerly adopted (7, 10) once view_held drained");
    assert_eq!(fx.binding.live.generation_mismatch_ahead.load(Ordering::Relaxed), 0);
    assert_eq!(fx.binding.live.generation_mismatch_behind.load(Ordering::Relaxed), 0);
    assert_eq!(fx.binding.scratch.scratch_forwards.len(), 2);
}

/// #19059: behavioral pin for the `#11075/#12074` route-change alarm across
/// mid-tick eager FIB adoption. `worker_loop` keeps `last_alarmed_fib_generation`
/// separate from `validation.fib_generation` so a mid-tick eager adoption
/// (`9 -> 10`) still fires `should_alarm_route_change` once on the next tick
/// (zero suppression and zero double-emission).
#[test]
fn route_change_alarm_fires_once_after_mid_tick_eager_fib_adoption_19059() {
    let mut last_alarmed_fib_generation: u32 = 9;
    let mut last_alarm_ns: u64 = 0;

    // Mid-tick eager adoption moved `validation.fib_generation` 9 -> 10,
    // leaving `last_alarmed_fib_generation` at 9. Comparing against
    // `validation.fib_generation` (10 -> 10) would have suppressed the alarm:
    assert!(
        !super::poll_descriptor::should_alarm_route_change(10, 10, 4, last_alarm_ns, NOW_NS),
        "premise: comparing already-adopted fib_generation suppresses the alarm"
    );
    // Comparing against `last_alarmed_fib_generation` (9 -> 10) fires once:
    assert!(
        super::poll_descriptor::should_alarm_route_change(
            last_alarmed_fib_generation,
            10,
            4,
            last_alarm_ns,
            NOW_NS,
        ),
        "next tick must still emit the #11075/#12074 alarm after mid-tick eager adoption"
    );
    last_alarm_ns = NOW_NS;
    last_alarmed_fib_generation = 10;

    // Subsequent tick at steady 10 -> 10 does not double-emit.
    assert!(
        !super::poll_descriptor::should_alarm_route_change(
            last_alarmed_fib_generation,
            10,
            4,
            last_alarm_ns,
            NOW_NS + 1_000_000_000,
        ),
        "steady generation must not double-emit"
    );
    // A second bump inside the rate-limit window is rate-limited; once the
    // cooldown elapses, a new advance fires again.
    assert!(
        !super::poll_descriptor::should_alarm_route_change(
            last_alarmed_fib_generation,
            11,
            4,
            last_alarm_ns,
            NOW_NS + 1_000_000_000,
        ),
        "cooldown rate-limit remains intact"
    );
    assert!(
        super::poll_descriptor::should_alarm_route_change(
            last_alarmed_fib_generation,
            11,
            4,
            last_alarm_ns,
            NOW_NS + 60_000_000_000,
        ),
        "subsequent FIB advance fires again after cooldown"
    );
}

/// #19059: behavioral pin for `BatchShape` across the straddling-batch
/// park-and-unread -> held-pass -> unread-tail multi-batch progression so
/// `poll_binding` drains both halves without prematurely ending the poll.
#[test]
fn batch_shape_drives_held_pass_then_unread_tail_without_sleeping_19059() {
    // Pass 1 (ordinary): 6 descriptors on RX ring, view_held empty.
    let s1 = BatchShape::for_binding(0, 6);
    assert!(!s1.held_pass);
    assert_eq!(s1.available, 6);
    assert!(s1.take_injected);
    assert!(s1.loop_continues(), "ordinary batch with RX work continues");

    // Pass 1 parked 3 older descriptors and unread 3 newer descriptors.
    // Pass 2 (held): view_held=3, ring still has 3 unread descriptors.
    let s2 = BatchShape::for_binding(3, 3);
    assert!(s2.held_pass, "non-empty view_held must run a held pass first");
    assert_eq!(s2.available, 0, "held pass must not read RX descriptors");
    assert!(!s2.take_injected, "held pass must not take injected packets");
    assert!(
        s2.loop_continues(),
        "held pass must continue the poll loop so the unread tail drains next"
    );

    // Pass 2 drained view_held; Pass 3 (ordinary) reads the 3 unread descriptors.
    let s3 = BatchShape::for_binding(0, 3);
    assert!(!s3.held_pass);
    assert_eq!(s3.available, 3);
    assert!(s3.take_injected);
    assert!(s3.loop_continues());

    // Pass 4 (idle): both empty -> poll loop terminates cleanly.
    let s4 = BatchShape::for_binding(0, 0);
    assert!(!s4.held_pass);
    assert_eq!(s4.available, 0);
    assert!(!s4.loop_continues());
}
