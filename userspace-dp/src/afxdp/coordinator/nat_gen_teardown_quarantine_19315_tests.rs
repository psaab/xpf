//! #19315: worker-generation teardown (`stop_inner(false)`) must NOT stamp the
//! `#16035` 60 s small-pool quarantine on surviving live sessions' translated
//! ports.
//!
//! Full reconcile (`build_reconcile_forwarding` before `tear_down`, #2484) and
//! `stop_preserving_forwarding_inner` reuse the exact same `Arc<PortAllocator>`
//! across `stop_inner(false)`. Pre-fix, `retire_worker_holders` passed real
//! `monotonic_now_ns()` into `PortAllocator::retire_worker` ->
//! `unlink_live_allocation_locked(..., now_ns)`, stamping every live session's
//! port into the 60 s small-pool quarantine (`range <= 256`). When bring-up
//! replayed preserved sessions ~0.5–1 s later (`replay_synced_sessions` ->
//! `UpsertSynced` or pre-drain `promote.rs` re-earn), `port_quarantined`
//! refused every reservation and the callers silently discarded `false` —
//! leaving live sessions forwarding with unoccupied bitmap bits until post-60 s
//! new allocations collided on the same translated ports.

use super::*;
use crate::afxdp::testfx::{test_forwarding_state_split_rgs, test_key, test_metadata, test_resolution};
use crate::nat::{
    NatDecision, NatHolder, NatScopeCtx, PAT_PORT_QUARANTINE_NS_FOR_TEST, PortAllocator,
    SourceNatLookup, match_source_nat_result_for_tuple, release_source_nat_allocation_for_worker,
};
use crate::afxdp::SessionFlow;
use crate::session::{SessionDecision, SessionKey, SessionOrigin, SessionTable};
use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

const SEC: u64 = 1_000_000_000;
const QUARANTINE_NS: u64 = PAT_PORT_QUARANTINE_NS_FOR_TEST;
const POOL_V4: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 31);
const NAT64_POOL_V4: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 77);
const NAT64_PREFIX_BYTES: [u8; 12] = [0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0];

fn fake_worker_handle_19315() -> WorkerHandle {
    WorkerHandle {
        stop: Arc::new(crate::afxdp::CachePaddedAtomicBool::new(false)),
        heartbeat: Arc::new(crate::afxdp::CachePaddedAtomicU64::new(0)),
        commands: Arc::new(crate::afxdp::WorkerCommandQueue::new()),
        session_export_ack: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        cos_status: Arc::new(crate::afxdp::WorkerCoSStatusSlot::new()),
        runtime_atomics: Arc::new(crate::afxdp::worker_runtime::WorkerRuntimeAtomics::new()),
        cold_path_atomics: Arc::new(crate::afxdp::cold_path_hist::WorkerColdPathAtomics::new()),
    }
}

fn ha_active_rgs_19315(now_ns: u64) -> BTreeMap<i32, HAGroupRuntime> {
    let now_secs = now_ns / SEC;
    let mut ha = BTreeMap::new();
    for rg in [1, 2] {
        ha.insert(
            rg,
            HAGroupRuntime {
                active: true,
                watchdog_timestamp: now_secs,
                lease: HAGroupRuntime::active_lease_until(now_secs, now_secs),
            },
        );
    }
    ha
}

fn forwarding_with_small_snat_pool(
    port_low: u16,
    port_high: u16,
    persistent_nat: bool,
    persistent_timeout_sec: i64,
) -> ForwardingState {
    let mut forwarding = test_forwarding_state_split_rgs();
    forwarding.connected_v4.push(ConnectedRouteV4 {
        prefix: PrefixV4::from_net(Ipv4Net::new(Ipv4Addr::new(172, 16, 80, 0), 24).unwrap()),
        host: Ipv4Addr::new(172, 16, 80, 0),
        ifindex: 12,
        tunnel_endpoint_id: 0,
        table: "inet.0".to_string(),
    });
    forwarding.neighbors.insert(
        (12, IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200))),
        NeighborEntry {
            mac: [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
        },
    );
    forwarding.zone_id_to_name.insert(1, "lan".to_string());
    forwarding.zone_id_to_name.insert(2, "wan".to_string());
    forwarding.source_nat_rules =
        crate::nat::parse_source_nat_rules(&[crate::SourceNATRuleSnapshot {
            name: "small-pat-19315".to_string(),
            from_zone: "lan".to_string(),
            to_zone: "wan".to_string(),
            source_addresses: vec!["0.0.0.0/0".to_string()],
            pool_name: "p19315".to_string(),
            pool_addresses: vec![format!("{POOL_V4}/32")],
            port_low,
            port_high,
            persistent_nat,
            persistent_nat_permit: if persistent_nat {
                "any-remote-host".to_string()
            } else {
                String::new()
            },
            persistent_nat_inactivity_timeout: persistent_timeout_sec,
            ..crate::SourceNATRuleSnapshot::default()
        }]);
    forwarding
}

fn forwarding_with_small_nat64_pool(port_low: u16, port_high: u16) -> ForwardingState {
    let mut forwarding = test_forwarding_state_split_rgs();
    forwarding.zone_id_to_name.insert(1, "lan".to_string());
    forwarding.zone_id_to_name.insert(2, "wan".to_string());
    let alloc = PortAllocator::new(1, port_low, port_high);
    forwarding
        .nat64
        .prefixes
        .push(crate::nat64::Nat64Prefix::for_test(
            NAT64_PREFIX_BYTES,
            vec![NAT64_POOL_V4],
            alloc,
        ));
    forwarding
}

fn make_forward_entry_19315(
    key: SessionKey,
    nat: NatDecision,
    origin: SessionOrigin,
    session_id: u64,
) -> SyncedSessionEntry {
    let mut metadata = test_metadata();
    metadata.owner_rg_id = 1;
    metadata.is_reverse = false;
    metadata.inactivity_timeout_ns = Some(60 * SEC);
    let protocol = key.protocol;
    SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
        key,
        decision: SessionDecision {
            resolution: test_resolution(),
            nat,
            install_table_domain: 0,
            install_table_check: 0,
        },
        metadata,
        source_nat_static: if nat.rewrite_src.is_some() && !nat.nat64 {
            Some(false)
        } else {
            None
        },
        leak_incarnation: 0,
        origin,
        protocol,
        tcp_flags: if protocol == PROTO_TCP {
            crate::tcp_flags::TCP_ACK
        } else {
            0
        },
        generation: 0,
        session_id,
        tcp_close_class: 0,
        tcp_handshake_state: if protocol == PROTO_TCP {
            crate::session::TcpHandshakeState::Established.to_wire()
        } else {
            0
        },
        rev_packets: 10,
        fwd_packets: 10,
        sibling_last_seen_ns: 0,
        last_served_ns: 0,
        pptp_call_ids: 0,
        persistent_lease_hold: None,
    }
}

fn mint_snat_flow(
    forwarding: &ForwardingState,
    key: &SessionKey,
    now_ns: u64,
    worker_id: u32,
) -> Result<NatDecision, crate::nat::SourceNatFailure> {
    let mut counter = None;
    match match_source_nat_result_for_tuple(
        &forwarding.iface_nat_allocators,
        &forwarding.source_nat_rules,
        &NatScopeCtx::default(),
        "lan",
        "wan",
        key.src_ip,
        key.dst_ip,
        Some(key.protocol),
        key.src_port,
        key.dst_port,
        None,
        None,
        now_ns,
        false,
        false,
        NatHolder::Worker(worker_id),
        &mut counter,
    ) {
        SourceNatLookup::Matched(nat) => Ok(nat),
        SourceNatLookup::Unavailable(reason) => Err(reason),
        SourceNatLookup::NoMatch => panic!("fixture must match SNAT rule"),
    }
}

/// #19315 acceptance (SNAT PAT pool, <= 256 ports):
/// 1. Mint Flow A (surviving) and Flow B (genuinely closed before teardown) as
///    Worker(0) on a 2-port small PAT pool (`41000..=41001`).
/// 2. Release Flow B at T0 (stamping #16035 60 s quarantine on B's port).
/// 3. Publish Flow A to `coord.sessions.synced`, register live Worker(0), run
///    `stop_inner(false)` while preserving the same `Arc<PortAllocator>`
///    (mirroring `build_reconcile_forwarding` / `stop_preserving_forwarding_inner`).
/// 4. Replay via `replay_synced_sessions` + `apply_worker_commands` within < 60 s.
/// 5. Assert:
///    - Flow A's port is occupied in the allocator (`debug_is_port_occupied == true`).
///    - Flow B's genuinely-closed port STILL observes the #16035 60 s quarantine
///      (a brand-new Flow C at T0+1 s is refused `AllocatorExhausted`).
///    - After 61 s, Flow C claims Flow B's port (never Flow A's!), and a fourth
///      flow fails `AllocatorExhausted` — Flow A's live port is never colliding.
#[test]
fn small_pat_pool_survives_stop_inner_and_replay_without_post_60s_collision_19315() {
    let forwarding = forwarding_with_small_snat_pool(41000, 41001, false, 0);
    let pool_alloc = forwarding.source_nat_rules[0].pool_allocator.clone();
    let t0 = crate::afxdp::neighbor::monotonic_nanos();

    let key_a = SessionKey {
        protocol: PROTO_UDP,
        src_port: 40_100,
        dst_port: 53,
        ..test_key()
    };
    let key_b = SessionKey {
        protocol: PROTO_UDP,
        src_port: 40_101,
        dst_port: 53,
        ..test_key()
    };

    let nat_a = mint_snat_flow(&forwarding, &key_a, t0, 0).expect("flow A mint");
    let nat_b = mint_snat_flow(&forwarding, &key_b, t0, 0).expect("flow B mint");
    let port_a = nat_a.rewrite_src_port.expect("flow A translated port");
    let port_b = nat_b.rewrite_src_port.expect("flow B translated port");
    assert_ne!(port_a, port_b, "fixture: distinct ports");

    // Genuinely close Flow B before worker-generation teardown: B's port MUST
    // retain its #16035 60 s quarantine across the restart.
    release_source_nat_allocation_for_worker(
        &forwarding.iface_nat_allocators,
        &forwarding.source_nat_rules,
        &key_b,
        nat_b,
        false,
        t0,
        0,
    );
    assert!(pool_alloc.debug_is_port_occupied(0, port_a));
    assert!(!pool_alloc.debug_is_port_occupied(0, port_b));

    let mut coord = Coordinator::new();
    coord.forwarding = forwarding.clone();
    coord
        .ha
        .rg_runtime
        .store(Arc::new(ha_active_rgs_19315(t0)));
    coord
        .workers
        .register(0, WorkerRuntimeRecord::for_test(fake_worker_handle_19315()), None);

    let entry_a = make_forward_entry_19315(
        key_a.clone(),
        nat_a,
        SessionOrigin::ForwardFlow,
        (1u64 << 48) | 100,
    );
    crate::afxdp::shared_ops::publish_shared_session(
        &coord.sessions.synced,
        &coord.sessions.nat,
        &coord.sessions.forward_wire,
        &coord.sessions.owner_rg_indexes,
        &entry_a,
    );

    // Worker-generation teardown (reused Arc<PortAllocator> retained in `forwarding`).
    // #18792 (P4): `stop_inner(false)` stamps `NatHolder::SharedAuthority` on
    // preserved forward rows BEFORE retiring outgoing worker bits, so Flow A's
    // port stays continuously occupied across worker respawn with zero
    // unreserved window.
    coord.stop_inner(false);
    assert!(
        pool_alloc.debug_is_port_occupied(0, port_a),
        "#18792 (P4): stop_inner(false) preserves Flow A's port via NatHolder::SharedAuthority"
    );

    // Bring-up: reinstall reused forwarding, replay preserved sessions, drain worker queue.
    coord.forwarding = forwarding.clone();
    let worker_queue = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    let command_queues =
        crate::afxdp::types::WorkerCommandQueues::new(BTreeMap::from([(0u32, worker_queue.clone())]));
    let entries = coord.snapshot_shared_session_entries();
    let replayed = coord.replay_synced_sessions(
        &entries,
        &command_queues,
        SteeringMap::unshared_for_test(-1),
    );
    assert_eq!(replayed, 1, "fixture: Flow A must be replayed");

    let mut table = SessionTable::new();
    let neighbors = Arc::new(ShardedNeighborMap::new());
    let ha = ha_active_rgs_19315(t0 + SEC);
    let refused_before =
        crate::afxdp::session_glue::worker_commands::current_thread_worker_synced_nat_reserve_refused_for_test();
    crate::afxdp::session_glue::apply_worker_commands(
        &worker_queue,
        &mut table,
        SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        &forwarding,
        &ha,
        &neighbors,
        0,
        &mut VecDeque::new(),
    );
    assert_eq!(
        crate::afxdp::session_glue::worker_commands::current_thread_worker_synced_nat_reserve_refused_for_test()
            - refused_before,
        0,
        "#19315: healthy replay must record zero worker synced NAT reservation refusals"
    );

    // Core #19315 assertion: Flow A's port MUST be re-occupied in the allocator.
    assert!(
        pool_alloc.debug_is_port_occupied(0, port_a),
        "#19315: bring-up replay must re-reserve Flow A's port {port_a} on the small PAT pool"
    );

    // #16035 preservation: Flow B's genuinely-closed port must STILL be
    // quarantined at T0 + 1 s, so a new Flow C cannot claim either port yet.
    let key_c = SessionKey {
        protocol: PROTO_UDP,
        src_port: 40_102,
        dst_port: 53,
        ..test_key()
    };
    assert!(
        mint_snat_flow(&forwarding, &key_c, t0 + SEC, 0).is_err(),
        "#16035: genuinely-closed Flow B's port {port_b} must remain quarantined at T+1s"
    );

    // Post-60 s (T0 + 61 s): Flow C gets Flow B's port (NOT Flow A's), and a
    // fourth flow cannot collide with Flow A's live port.
    let t_after = crate::afxdp::neighbor::monotonic_nanos() + QUARANTINE_NS + SEC;
    let nat_c = mint_snat_flow(&forwarding, &key_c, t_after, 0)
        .expect("after 60s quarantine, Flow B's port must be reusable");
    assert_eq!(
        nat_c.rewrite_src_port,
        Some(port_b),
        "#19315: post-60s new flow must take Flow B's freed port {port_b}, never live Flow A's port {port_a}"
    );
    let key_d = SessionKey {
        protocol: PROTO_UDP,
        src_port: 40_103,
        dst_port: 53,
        ..test_key()
    };
    assert!(
        mint_snat_flow(&forwarding, &key_d, t_after, 0).is_err(),
        "#19315: pool must be full (Flow A + Flow C) — Flow A's port {port_a} must never collide"
    );
}

/// #19315 acceptance (NAT64 small pool, <= 256 ports):
/// Covers BOTH:
/// (a) A plain-PAT NAT64 reservation (`reserve_flow(..., Worker(0))` as in #7092
///     and acceptance criteria) retired by `stop_inner(false)` -> replayed via
///     `replay_synced_sessions` + `apply_worker_commands` within < 60 s: must
///     re-reserve without hitting #16035 quarantine, and post-60 s new mints
///     must not collide on the live port.
/// (b) A standard BIB-leased NAT64 allocation (`allocate_source_for_worker`):
///     `stop_inner(false)` completes the BIB lease with real monotonic
///     `expires_at_ns > t0`, replay rejoins `live_flow_count() == 1`, and
///     post-60 s new mints cannot collide.
#[test]
fn small_nat64_pool_survives_stop_inner_and_replay_without_post_60s_collision_19315() {
    // Part (a): plain-PAT NAT64 pool record (no BIB lease) retired by
    // `stop_inner(false)` and replayed within < 60 s.
    let forwarding = forwarding_with_small_nat64_pool(2000, 2000);
    let nat64_alloc = forwarding.nat64.prefixes[0].port_allocator.clone();
    let t0 = crate::afxdp::neighbor::monotonic_nanos();

    let dst_v4 = Ipv4Addr::new(198, 51, 100, 10);
    let dst_v6 = Ipv6Addr::from([
        0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, 198, 51, 100, 10,
    ]);
    let key_a = SessionKey {
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_UDP,
        src_ip: IpAddr::V6("2001:db8:1::10".parse().unwrap()),
        dst_ip: IpAddr::V6(dst_v6),
        src_port: 41_100,
        dst_port: 53,
        routing_domain: 0,
        discriminator: crate::session::TunnelDiscriminator::None,
    };
    let port_a = 2000u16;
    let flow_a = crate::nat::SourceNatFlowKey {
        protocol: key_a.protocol,
        src_ip: key_a.src_ip,
        dst_ip: IpAddr::V4(dst_v4),
        src_port: key_a.src_port,
        dst_port: key_a.dst_port,
        routing_scope: key_a.routing_domain,
    };
    assert!(
        nat64_alloc.reserve_flow(
            flow_a,
            crate::nat::TranslatedTuple {
                ip: IpAddr::V4(NAT64_POOL_V4),
                port: port_a,
            },
            0,
            false,
            t0,
            NatHolder::Worker(0),
        ),
        "fixture: initial NAT64 plain-PAT reserve must succeed"
    );
    assert!(nat64_alloc.debug_is_port_occupied(0, port_a));

    let nat_a = NatDecision {
        rewrite_src: Some(IpAddr::V4(NAT64_POOL_V4)),
        rewrite_dst: Some(IpAddr::V4(dst_v4)),
        rewrite_src_port: Some(port_a),
        nat64: true,
        ..NatDecision::default()
    };

    let mut coord = Coordinator::new();
    coord.forwarding = forwarding.clone();
    coord
        .ha
        .rg_runtime
        .store(Arc::new(ha_active_rgs_19315(t0)));
    coord
        .workers
        .register(0, WorkerRuntimeRecord::for_test(fake_worker_handle_19315()), None);

    let entry_a = make_forward_entry_19315(
        key_a.clone(),
        nat_a,
        SessionOrigin::ForwardFlow,
        (1u64 << 48) | 200,
    );
    crate::afxdp::shared_ops::publish_shared_session(
        &coord.sessions.synced,
        &coord.sessions.nat,
        &coord.sessions.forward_wire,
        &coord.sessions.owner_rg_indexes,
        &entry_a,
    );

    coord.stop_inner(false);
    assert!(
        nat64_alloc.debug_is_port_occupied(0, port_a),
        "#18792 (P4): stop_inner(false) preserves plain-PAT NAT64 Flow A's port via NatHolder::SharedAuthority"
    );

    coord.forwarding = forwarding.clone();
    let worker_queue = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    let command_queues =
        crate::afxdp::types::WorkerCommandQueues::new(BTreeMap::from([(0u32, worker_queue.clone())]));
    let entries = coord.snapshot_shared_session_entries();
    let replayed = coord.replay_synced_sessions(
        &entries,
        &command_queues,
        SteeringMap::unshared_for_test(-1),
    );
    assert_eq!(replayed, 1);

    let mut table = SessionTable::new();
    let neighbors = Arc::new(ShardedNeighborMap::new());
    let ha = ha_active_rgs_19315(t0 + SEC);
    let refused_before =
        crate::afxdp::session_glue::worker_commands::current_thread_worker_synced_nat_reserve_refused_for_test();
    crate::afxdp::session_glue::apply_worker_commands(
        &worker_queue,
        &mut table,
        SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        &forwarding,
        &ha,
        &neighbors,
        0,
        &mut VecDeque::new(),
    );
    assert_eq!(
        crate::afxdp::session_glue::worker_commands::current_thread_worker_synced_nat_reserve_refused_for_test()
            - refused_before,
        0,
        "#19315: healthy replay must record zero worker synced NAT reservation refusals"
    );

    assert!(
        nat64_alloc.debug_is_port_occupied(0, port_a),
        "#19315: bring-up replay must re-reserve NAT64 Flow A's port {port_a}"
    );

    // Immediate +1 s AND post-60 s new NAT64 flow MUST NOT collide with Flow A's live port.
    let key_b = SessionKey {
        src_port: 41_101,
        ..key_a.clone()
    };
    let t_plus_1s = crate::afxdp::neighbor::monotonic_nanos() + SEC;
    assert!(
        forwarding
            .nat64
            .allocate_source_for_worker(0, &key_b, dst_v4, t_plus_1s, 0, &[], None)
            .is_err(),
        "#19315: immediate +1s NAT64 mint must fail exhausted rather than colliding on live port {port_a}"
    );
    let t_after = t_plus_1s + QUARANTINE_NS;
    assert!(
        forwarding
            .nat64
            .allocate_source_for_worker(0, &key_b, dst_v4, t_after, 0, &[], None)
            .is_err(),
        "#19315: post-60s NAT64 mint must fail exhausted rather than colliding on live port {port_a}"
    );

    // Part (b): standard RFC 6146 BIB-leased NAT64 allocation survives
    // `stop_inner(false)` + replay with real monotonic expiry and rejoins.
    let fwd_bib = forwarding_with_small_nat64_pool(2010, 2010);
    let bib_alloc = fwd_bib.nat64.prefixes[0].port_allocator.clone();
    let (snat_ip, port_bib) = fwd_bib
        .nat64
        .allocate_source_for_worker(0, &key_a, dst_v4, t0, 0, &[], None)
        .expect("NAT64 BIB mint");
    assert_eq!(snat_ip, NAT64_POOL_V4);
    assert_eq!(port_bib, 2010);
    assert_eq!(bib_alloc.live_flow_count(), 1);
    let mut coord_bib = Coordinator::new();
    coord_bib.forwarding = fwd_bib.clone();
    coord_bib
        .ha
        .rg_runtime
        .store(Arc::new(ha_active_rgs_19315(t0)));
    coord_bib
        .workers
        .register(0, WorkerRuntimeRecord::for_test(fake_worker_handle_19315()), None);
    let entry_bib = make_forward_entry_19315(
        key_a.clone(),
        NatDecision {
            rewrite_src: Some(IpAddr::V4(snat_ip)),
            rewrite_dst: Some(IpAddr::V4(dst_v4)),
            rewrite_src_port: Some(port_bib),
            nat64: true,
            ..NatDecision::default()
        },
        SessionOrigin::ForwardFlow,
        (1u64 << 48) | 201,
    );
    crate::afxdp::shared_ops::publish_shared_session(
        &coord_bib.sessions.synced,
        &coord_bib.sessions.nat,
        &coord_bib.sessions.forward_wire,
        &coord_bib.sessions.owner_rg_indexes,
        &entry_bib,
    );
    coord_bib.stop_inner(false);
    assert_eq!(
        bib_alloc.live_flow_count(),
        1,
        "#18792 (P4): stop_inner(false) preserves NAT64 BIB Flow A via NatHolder::SharedAuthority"
    );
    let bib_after_stop = bib_alloc
        .debug_persistent_lease_for_flow(&flow_a, crate::nat::PersistentNatPermit::AnyRemoteHost)
        .expect("NAT64 BIB lease survives generation teardown");
    assert_eq!(bib_after_stop.active_flows, 1);
    coord_bib.forwarding = fwd_bib.clone();
    let q_bib = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    let cqs_bib =
        crate::afxdp::types::WorkerCommandQueues::new(BTreeMap::from([(0u32, q_bib.clone())]));
    let entries_bib = coord_bib.snapshot_shared_session_entries();
    assert_eq!(
        coord_bib.replay_synced_sessions(&entries_bib, &cqs_bib, SteeringMap::unshared_for_test(-1)),
        1
    );
    let mut table_bib = SessionTable::new();
    crate::afxdp::session_glue::apply_worker_commands(
        &q_bib,
        &mut table_bib,
        SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        &fwd_bib,
        &ha,
        &neighbors,
        0,
        &mut VecDeque::new(),
    );
    assert_eq!(bib_alloc.live_flow_count(), 1);
    assert!(bib_alloc.debug_is_port_occupied(0, port_bib));
    assert!(
        fwd_bib
            .nat64
            .allocate_source_for_worker(0, &key_b, dst_v4, t_plus_1s, 0, &[], None)
            .is_err(),
        "immediate +1s NAT64 BIB mint must not collide on live port {port_bib}"
    );
    assert!(
        fwd_bib
            .nat64
            .allocate_source_for_worker(0, &key_b, dst_v4, t_after, 0, &[], None)
            .is_err(),
        "post-60s NAT64 BIB mint must not collide on live port {port_bib}"
    );
}

/// #19315 + #19030: pre-drain packet hit that materializes from `shared_sessions`
/// and re-earns local authority (`promote.rs::reserve_reearned_forward_nat_for_worker`)
/// on a small PAT pool (`<= 256` ports) after `stop_inner(false)` must reclaim
/// allocator ownership without hitting a spurious quarantine refusal.
#[test]
fn small_pat_pool_pre_drain_reearn_promote_preserves_allocator_ownership_19315() {
    let forwarding = forwarding_with_small_snat_pool(41010, 41010, false, 0);
    let pool_alloc = forwarding.source_nat_rules[0].pool_allocator.clone();
    let t0 = crate::afxdp::neighbor::monotonic_nanos();

    let key_a = SessionKey {
        protocol: PROTO_TCP,
        src_port: 42_100,
        dst_port: 5201,
        ..test_key()
    };
    let nat_a = mint_snat_flow(&forwarding, &key_a, t0, 0).expect("flow A mint");
    let port_a = nat_a.rewrite_src_port.expect("port");
    assert_eq!(port_a, 41010);

    let mut coord = Coordinator::new();
    coord.forwarding = forwarding.clone();
    coord
        .ha
        .rg_runtime
        .store(Arc::new(ha_active_rgs_19315(t0)));
    coord
        .workers
        .register(0, WorkerRuntimeRecord::for_test(fake_worker_handle_19315()), None);

    let entry_a = make_forward_entry_19315(
        key_a.clone(),
        nat_a,
        SessionOrigin::ForwardFlow,
        (1u64 << 48) | 300,
    );
    crate::afxdp::shared_ops::publish_shared_session(
        &coord.sessions.synced,
        &coord.sessions.nat,
        &coord.sessions.forward_wire,
        &coord.sessions.owner_rg_indexes,
        &entry_a,
    );

    coord.stop_inner(false);
    assert!(
        pool_alloc.debug_is_port_occupied(0, port_a),
        "#18792 (P4): stop_inner(false) preserves Flow A's port via NatHolder::SharedAuthority"
    );

    coord.forwarding = forwarding.clone();
    let worker_queue = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    let command_queues =
        crate::afxdp::types::WorkerCommandQueues::new(BTreeMap::from([(0u32, worker_queue.clone())]));
    let entries = coord.snapshot_shared_session_entries();
    assert_eq!(
        coord.replay_synced_sessions(&entries, &command_queues, SteeringMap::unshared_for_test(-1)),
        1
    );

    // Do NOT drain `worker_queue` yet — drive a pre-drain packet hit through
    // `resolve_flow_session_decision`, which materializes from shared and
    // re-earns local authority via `promote.rs`.
    let mut table = SessionTable::new();
    let neighbors = Arc::new(ShardedNeighborMap::new());
    let now_hit = crate::afxdp::neighbor::monotonic_nanos();
    let ha = ha_active_rgs_19315(now_hit);
    let peers = Vec::new();
    let shared = crate::afxdp::session_glue::SharedSessionRefs {
        sessions: &coord.sessions.synced,
        nat_sessions: &coord.sessions.nat,
        forward_wire_sessions: &coord.sessions.forward_wire,
        owner_rg_indexes: &coord.sessions.owner_rg_indexes,
        peer_worker_commands: &peers,
        worker_commands_by_id: &command_queues,
        conntrack: crate::afxdp::session_glue::ConntrackFds { v4: -1, v6: -1 },
        tick: crate::afxdp::session_glue::Tick::from_ns(now_hit),
    };
    let flow = SessionFlow {
        src_ip: key_a.src_ip,
        dst_ip: key_a.dst_ip,
        forward_key: key_a.clone(),
    };
    let refused_before =
        crate::afxdp::session_glue::worker_commands::current_thread_worker_synced_nat_reserve_refused_for_test();
    let resolved = crate::afxdp::session_glue::resolve_flow_session_decision(
        &mut table,
        SteeringMap::unshared_for_test(-1),
        shared,
        &forwarding,
        &ha,
        &neighbors,
        &flow,
        PROTO_TCP,
        crate::tcp_flags::TCP_ACK,
        6,
        0,
        false,
        false,
        0,
        0,
        crate::afxdp::session_glue::SessionHitVerdict::Owner,
    );
    assert!(resolved.is_some(), "pre-drain packet hit must resolve");
    assert_eq!(
        crate::afxdp::session_glue::worker_commands::current_thread_worker_synced_nat_reserve_refused_for_test()
            - refused_before,
        0,
        "#19315: healthy pre-drain promote re-earn must record zero worker synced NAT refusals"
    );
    assert_eq!(
        table.entry_with_origin(&key_a).map(|(_, _, o)| o),
        Some(SessionOrigin::SharedPromote),
        "fixture: pre-drain packet hit must re-earn SharedPromote"
    );

    assert!(
        pool_alloc.debug_is_port_occupied(0, port_a),
        "#19315: pre-drain promote re-earn must re-reserve port {port_a} in the allocator"
    );

    // Immediate +1 s AND post-60 s new mint must fail exhausted rather than colliding on port_a.
    let key_b = SessionKey {
        src_port: 42_101,
        ..key_a
    };
    assert!(
        mint_snat_flow(&forwarding, &key_b, now_hit + SEC, 0).is_err(),
        "#19315: immediate +1s new flow must not collide with pre-drain re-earned Flow A on port {port_a}"
    );
    let t_after = now_hit + QUARANTINE_NS + SEC;
    assert!(
        mint_snat_flow(&forwarding, &key_b, t_after, 0).is_err(),
        "#19315: post-60s new flow must not collide with pre-drain re-earned Flow A on port {port_a}"
    );
}

/// #19315 persistent-NAT regression: persistent-NAT pool (`<= 256` ports) across
/// `stop_inner(false)` + pre-drain re-earn must keep real monotonic lease expiry
/// (`expires_at_ns > now_ns`, NOT `0 + timeout_ns`) and rejoin cleanly.
#[test]
fn small_persistent_pool_survives_stop_inner_and_reearn_19315() {
    let forwarding = forwarding_with_small_snat_pool(41020, 41020, true, 60);
    let pool_alloc = forwarding.source_nat_rules[0].pool_allocator.clone();
    let t0 = crate::afxdp::neighbor::monotonic_nanos();

    let key_a = SessionKey {
        protocol: PROTO_UDP,
        src_port: 43_100,
        dst_port: 53,
        ..test_key()
    };
    let nat_a = mint_snat_flow(&forwarding, &key_a, t0, 0).expect("persistent flow A mint");
    let port_a = nat_a.rewrite_src_port.expect("port");
    assert_eq!(port_a, 41020);
    let flow_key = crate::nat::SourceNatFlowKey {
        protocol: key_a.protocol,
        src_ip: key_a.src_ip,
        dst_ip: key_a.dst_ip,
        src_port: key_a.src_port,
        dst_port: key_a.dst_port,
        routing_scope: key_a.routing_domain,
    };

    let mut coord = Coordinator::new();
    coord.forwarding = forwarding.clone();
    coord
        .ha
        .rg_runtime
        .store(Arc::new(ha_active_rgs_19315(t0)));
    coord
        .workers
        .register(0, WorkerRuntimeRecord::for_test(fake_worker_handle_19315()), None);

    let entry_a = make_forward_entry_19315(
        key_a.clone(),
        nat_a,
        SessionOrigin::ForwardFlow,
        (1u64 << 48) | 400,
    );
    crate::afxdp::shared_ops::publish_shared_session(
        &coord.sessions.synced,
        &coord.sessions.nat,
        &coord.sessions.forward_wire,
        &coord.sessions.owner_rg_indexes,
        &entry_a,
    );

    coord.stop_inner(false);
    let after_stop = pool_alloc
        .debug_persistent_lease_for_flow(&flow_key, crate::nat::PersistentNatPermit::AnyRemoteHost)
        .expect("persistent lease must survive generation teardown");
    assert_eq!(
        after_stop.active_flows, 1,
        "#18792 (P4): stop_inner(false) preserves persistent flow via NatHolder::SharedAuthority"
    );
    assert!(pool_alloc.debug_is_port_occupied(0, port_a));

    coord.forwarding = forwarding.clone();
    let worker_queue = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    let command_queues =
        crate::afxdp::types::WorkerCommandQueues::new(BTreeMap::from([(0u32, worker_queue.clone())]));
    let entries = coord.snapshot_shared_session_entries();
    assert_eq!(
        coord.replay_synced_sessions(&entries, &command_queues, SteeringMap::unshared_for_test(-1)),
        1
    );

    let mut table = SessionTable::new();
    let neighbors = Arc::new(ShardedNeighborMap::new());
    let now_hit = crate::afxdp::neighbor::monotonic_nanos();
    let ha = ha_active_rgs_19315(now_hit);
    let peers = Vec::new();
    let shared = crate::afxdp::session_glue::SharedSessionRefs {
        sessions: &coord.sessions.synced,
        nat_sessions: &coord.sessions.nat,
        forward_wire_sessions: &coord.sessions.forward_wire,
        owner_rg_indexes: &coord.sessions.owner_rg_indexes,
        peer_worker_commands: &peers,
        worker_commands_by_id: &command_queues,
        conntrack: crate::afxdp::session_glue::ConntrackFds { v4: -1, v6: -1 },
        tick: crate::afxdp::session_glue::Tick::from_ns(now_hit),
    };
    let flow = SessionFlow {
        src_ip: key_a.src_ip,
        dst_ip: key_a.dst_ip,
        forward_key: key_a.clone(),
    };
    let refused_before =
        crate::afxdp::session_glue::worker_commands::current_thread_worker_synced_nat_reserve_refused_for_test();
    assert!(
        crate::afxdp::session_glue::resolve_flow_session_decision(
            &mut table,
            SteeringMap::unshared_for_test(-1),
            shared,
            &forwarding,
            &ha,
            &neighbors,
            &flow,
            PROTO_UDP,
            0,
            6,
            0,
            false,
            false,
            0,
            0,
            crate::afxdp::session_glue::SessionHitVerdict::Owner,
        )
        .is_some()
    );
    assert_eq!(
        crate::afxdp::session_glue::worker_commands::current_thread_worker_synced_nat_reserve_refused_for_test()
            - refused_before,
        0,
        "#19315: persistent pre-drain re-earn must record zero worker synced NAT refusals"
    );

    assert_eq!(
        table.entry_with_origin(&key_a).map(|(_, _, o)| o),
        Some(SessionOrigin::SharedPromote),
        "fixture: pre-drain packet hit must re-earn SharedPromote for persistent flow"
    );

    let after_reearn = pool_alloc
        .debug_persistent_lease_for_flow(&flow_key, crate::nat::PersistentNatPermit::AnyRemoteHost)
        .expect("persistent lease must still exist after re-earn");
    assert_eq!(after_reearn.active_flows, 1);
    assert_eq!(after_reearn.incarnation, after_stop.incarnation);
    assert!(pool_alloc.debug_is_port_occupied(0, port_a));
}

/// #19315 control: panic-driven `retire_dead_worker_holders` (unlike
/// `stop_inner(false)` generation teardown) MUST still stamp the `#16035` 60 s
/// quarantine on a dead worker's freed small-pool port so surviving workers
/// cannot immediately hand it to a brand-new flow.
#[test]
fn dead_worker_retire_still_quarantines_small_pat_port_19315() {
    let forwarding = forwarding_with_small_snat_pool(41030, 41030, false, 0);
    let pool_alloc = forwarding.source_nat_rules[0].pool_allocator.clone();
    let t0 = crate::afxdp::neighbor::monotonic_nanos();

    let key_a = SessionKey {
        protocol: PROTO_UDP,
        src_port: 44_100,
        dst_port: 53,
        ..test_key()
    };
    let nat_a = mint_snat_flow(&forwarding, &key_a, t0, 0).expect("flow A mint");
    let port_a = nat_a.rewrite_src_port.expect("port");
    assert_eq!(port_a, 41030);

    let mut coord = Coordinator::new();
    coord.forwarding = forwarding.clone();
    let rec = WorkerRuntimeRecord::for_test(fake_worker_handle_19315());
    let atomics = rec.handle.runtime_atomics.clone();
    coord.workers.register(0, rec, None);
    atomics
        .dead
        .store(true, std::sync::atomic::Ordering::Relaxed);

    assert_eq!(coord.retire_dead_worker_holders(), 1);
    assert!(!pool_alloc.debug_is_port_occupied(0, port_a));

    // Surviving worker attempting a new flow inside the 60 s window must be
    // refused by #16035 quarantine.
    let key_b = SessionKey {
        src_port: 44_101,
        ..key_a
    };
    let now_inside = crate::afxdp::neighbor::monotonic_nanos() + SEC;
    assert!(
        mint_snat_flow(&forwarding, &key_b, now_inside, 1).is_err(),
        "#16035: dead-worker retirement must quarantine the freed small-pool port for 60 s"
    );
    let now_after = now_inside + QUARANTINE_NS;
    let nat_b = mint_snat_flow(&forwarding, &key_b, now_after, 1)
        .expect("after 60 s quarantine, dead-worker port must be reusable");
    assert_eq!(nat_b.rewrite_src_port, Some(port_a));
}

/// #19315 control: full shutdown `stop_inner(true)` (`clear_synced_state == true`)
/// MUST still retire holders with `RetirePortQuarantine::Quarantine`, holding
/// freed small-pool ports in the `#16035` 60 s quarantine (contrasting with
/// `stop_inner(false)` generation teardown).
#[test]
fn stop_inner_true_still_quarantines_small_pat_port_19315() {
    let forwarding = forwarding_with_small_snat_pool(41040, 41040, false, 0);
    let pool_alloc = forwarding.source_nat_rules[0].pool_allocator.clone();
    let t0 = crate::afxdp::neighbor::monotonic_nanos();

    let key_a = SessionKey {
        protocol: PROTO_UDP,
        src_port: 45_100,
        dst_port: 53,
        ..test_key()
    };
    let nat_a = mint_snat_flow(&forwarding, &key_a, t0, 0).expect("flow A mint");
    let port_a = nat_a.rewrite_src_port.expect("port");
    assert_eq!(port_a, 41040);

    let mut coord = Coordinator::new();
    coord.forwarding = forwarding.clone();
    coord
        .workers
        .register(0, WorkerRuntimeRecord::for_test(fake_worker_handle_19315()), None);

    coord.stop_inner(true);
    assert!(!pool_alloc.debug_is_port_occupied(0, port_a));

    let key_b = SessionKey {
        src_port: 45_101,
        ..key_a
    };
    let now_inside = crate::afxdp::neighbor::monotonic_nanos() + SEC;
    assert!(
        mint_snat_flow(&forwarding, &key_b, now_inside, 0).is_err(),
        "#16035: stop_inner(true) full shutdown must quarantine freed small-pool port for 60 s"
    );
    let now_after = now_inside + QUARANTINE_NS;
    let nat_b = mint_snat_flow(&forwarding, &key_b, now_after, 0)
        .expect("after 60 s quarantine, stop_inner(true) port must be reusable");
    assert_eq!(nat_b.rewrite_src_port, Some(port_a));
}

/// #19315 + #18713 positive-refusal + observability + standby-exemption pin:
/// 1. When an `UpsertSynced` arrives for a DIFFERENT flow naming a small-pool
///    port currently LIVE-OCCUPIED by Flow A, `handle_upsert_synced` must
///    refuse the allocator reservation AND increment
///    `WORKER_SYNCED_NAT_RESERVE_REFUSED` (observable via both thread-local and
///    `Coordinator::worker_synced_nat_reserve_refused_total`).
/// 2. Once Flow A releases into local 60 s `#16035` quarantine, a subsequent
///    `UpsertSynced` for Flow B inside the local 60 s window MUST SUCCEED
///    (`#18713`: standby synced import is exempt from local quarantine) with
///    zero additional refusals.
#[test]
fn quarantined_small_pool_upsert_refuses_and_counts_19315() {
    let forwarding = forwarding_with_small_snat_pool(41050, 41050, false, 0);
    let pool_alloc = forwarding.source_nat_rules[0].pool_allocator.clone();
    let t0 = crate::afxdp::neighbor::monotonic_nanos();

    // Flow A mints port 41050 and stays LIVE.
    let key_a = SessionKey {
        protocol: PROTO_UDP,
        src_port: 46_100,
        dst_port: 53,
        ..test_key()
    };
    let nat_a = mint_snat_flow(&forwarding, &key_a, t0, 0).expect("flow A mint");
    let port_a = nat_a.rewrite_src_port.expect("port");
    assert_eq!(port_a, 41050);
    assert!(pool_alloc.debug_is_port_occupied(0, port_a));

    // Part 1 (#19315): while Flow A is LIVE, a DIFFERENT flow B arriving via
    // `UpsertSynced` naming port 41050 MUST be refused and increment the counter.
    let key_b = SessionKey {
        src_port: 46_101,
        ..key_a
    };
    let entry_b = make_forward_entry_19315(
        key_b.clone(),
        nat_a,
        SessionOrigin::SyncImport,
        (1u64 << 48) | 500,
    );
    let coord = Coordinator::new();
    let worker_queue = Arc::new(crate::afxdp::WorkerCommandQueue::from_deque(VecDeque::from([
        crate::afxdp::WorkerCommand::UpsertSynced(entry_b.clone()),
    ])));
    let mut table = SessionTable::new();
    let neighbors = Arc::new(ShardedNeighborMap::new());
    let ha = ha_active_rgs_19315(t0 + SEC);

    let thread_before =
        crate::afxdp::session_glue::worker_commands::current_thread_worker_synced_nat_reserve_refused_for_test();
    let global_before = coord.worker_synced_nat_reserve_refused_total();

    crate::afxdp::session_glue::apply_worker_commands(
        &worker_queue,
        &mut table,
        SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        &forwarding,
        &ha,
        &neighbors,
        0,
        &mut VecDeque::new(),
    );

    assert!(
        pool_alloc.debug_is_port_occupied(0, port_a) && pool_alloc.live_flow_count() == 1,
        "#19315: live Flow A must remain the sole owner when conflicting UpsertSynced is refused"
    );
    assert_eq!(
        crate::afxdp::session_glue::worker_commands::current_thread_worker_synced_nat_reserve_refused_for_test()
            - thread_before,
        1,
        "#19315: refused worker synced NAT reservation must increment current-thread counter by 1"
    );
    assert!(
        coord.worker_synced_nat_reserve_refused_total() >= global_before + 1,
        "#19315: Coordinator::worker_synced_nat_reserve_refused_total must observe the refusal"
    );

    // Part 2 (#18713): once Flow A genuinely closes (entering local 60 s
    // quarantine), `UpsertSynced` for Flow B inside the local 60 s window MUST
    // succeed with zero additional refusals.
    release_source_nat_allocation_for_worker(
        &forwarding.iface_nat_allocators,
        &forwarding.source_nat_rules,
        &key_a,
        nat_a,
        false,
        t0,
        0,
    );
    assert!(!pool_alloc.debug_is_port_occupied(0, port_a));
    let thread_before_q =
        crate::afxdp::session_glue::worker_commands::current_thread_worker_synced_nat_reserve_refused_for_test();
    let worker_queue_q = Arc::new(crate::afxdp::WorkerCommandQueue::from_deque(VecDeque::from([
        crate::afxdp::WorkerCommand::UpsertSynced(entry_b),
    ])));
    crate::afxdp::session_glue::apply_worker_commands(
        &worker_queue_q,
        &mut table,
        SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        &forwarding,
        &ha,
        &neighbors,
        0,
        &mut VecDeque::new(),
    );
    assert!(
        pool_alloc.debug_is_port_occupied(0, port_a) && pool_alloc.live_flow_count() == 1,
        "#18713: UpsertSynced inside local quarantine must accept and claim port {port_a}"
    );
    assert_eq!(
        crate::afxdp::session_glue::worker_commands::current_thread_worker_synced_nat_reserve_refused_for_test()
            - thread_before_q,
        0,
        "#18713: quarantined-port UpsertSynced must record zero worker synced NAT refusals"
    );
}
