//! #18792 Phase 1: Eliminate eager 6x worker fan-out via lazy promotion,
//! `NatHolder::SharedAuthority`, 64-way `ShardedSharedSessions`, and
//! `SharedSessionSweeper`.
//!
//! Covers all 5 Phase 1 acceptance test groups:
//! - **T1 (O(1) Scaling Regression)**: 10,000 logical synced sessions imported
//!   across 6 workers -> every worker `SessionTable.len() == 0`, 0 `UpsertSynced`
//!   queued, `shared_sessions.len() == 20_000`; 100 flows materialized on packet
//!   hit -> only receiving workers materialize (`sum(worker.len()) <= 200`).
//! - **T2 (NAT `SharedAuthority` Matrix)**: SNAT & NAT64 reserve/materialize/
//!   worker-reap/delete/promote+expiry/dead-worker-retire/strict-mirror-rollback/
//!   `#19314` pool-edit carry (`reseed_retained_from`).
//! - **T3 (`SharedSessionSweeper` Matrix)**: standby HOLD -> `ReapStaleSynced`
//!   (0 Close deltas, frees NAT/BPF); takeover SELF-HEAL -> AGE (1 HA Close +
//!   1 `RT_FLOW SESSION_CLOSE`, frees NAT/BPF); materialized worker row skipped
//!   (0 premature reap, 0 double Close); `unowned_local_authority` respawned
//!   idle row ages cleanly.
//! - **T4 (Control-Plane & Edge-Path Parity)**: `list_sessions_by_policy` +
//!   `delete_policy_batch` on un-materialized shared rows; `export_owner_rg_sessions`
//!   deduped active-RG export with `bulk_resync = true` and `#16217` restamp;
//!   `ClearSessions` (`clear_mirror`) frees `SharedAuthority` + emits `RT_FLOW`
//!   CLEAR; split-RSS non-first reply fragment fails closed via
//!   `shared_l3_reverse_counts`; `#18550` late synced import publishes BPF
//!   steering; P4 worker respawn preserves NAT `SharedAuthority` + replays PPTP.
//! - **T5 (First-Packet Hitless Takeover & Lock-Order/Layout)**: peer-synced
//!   TCP/UDP/ICMP (incl. SNAT/NAT64/split-RG/fabric) with 0 worker copies ->
//!   activate RG -> Packet 1 (fwd or rev) hits `ShardedSharedSessions`,
//!   materializes, promotes, forwards with 0 drops; `#19145`/`#19147` zero BPF
//!   syscalls under any shared shard lock; `const` layout assertions on
//!   `PaddedShard` 128B alignment & `SyncedSessionEntry` size.

use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::afxdp::bpf_map::{
    ON_STEERING_WRITE_HOOK_19145, RECORDER_ONLY_MAP_FD, SteeringMap, clear_session_map_writes,
    session_map_writes,
};
use crate::afxdp::coordinator::{Coordinator, WorkerRuntimeRecord};
use crate::afxdp::shared_ops::publish_shared_session;
use crate::afxdp::testfx::{test_forwarding_state_split_rgs, test_key, test_metadata};
use crate::afxdp::types::{ForwardingState, WorkerCommandQueues};
use crate::afxdp::worker::SyncedSessionEntry;
use crate::afxdp::{
    ForwardingDisposition, PROTO_ICMP, PROTO_TCP, PROTO_UDP, SessionFlow, ShardedNeighborMap,
    SyncedImportOutcome, WorkerCommand,
};
use crate::event_stream::DataplaneEventRateLimitConfig;
use crate::nat::{NatDecision, NatHolder, SourceNatFlowKey, TranslatedTuple};
use crate::protocol::HAGroupStatus;
use crate::session::{
    SessionKey, SessionOrigin, SessionTable, TcpHandshakeState, reverse_session_key,
};

fn test_decision() -> crate::afxdp::SessionDecision {
    crate::afxdp::SessionDecision {
        resolution: crate::afxdp::ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 12,
            tx_ifindex: 12,
            tunnel_endpoint_id: 0,
            next_hop: Some(IpAddr::V4(Ipv4Addr::new(172, 16, 80, 1))),
            neighbor_mac: Some([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]),
            src_mac: Some([0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]),
            tx_vlan_id: 0,
            source_ifindex: 0,
            route_mtu: 1500,
            transport_route_mtu: 0,
            outer_egress_ifindex: 0,
        },
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    }
}

fn test_worker_handle(
    commands: Arc<crate::afxdp::WorkerCommandQueue>,
) -> crate::afxdp::WorkerHandle {
    crate::afxdp::WorkerHandle {
        stop: Arc::new(crate::afxdp::CachePaddedAtomicBool::new(false)),
        heartbeat: Arc::new(crate::afxdp::CachePaddedAtomicU64::new(0)),
        commands,
        session_export_ack: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        cos_status: Arc::new(crate::afxdp::WorkerCoSStatusSlot::new()),
        runtime_atomics: Arc::new(crate::afxdp::worker_runtime::WorkerRuntimeAtomics::new()),
        cold_path_atomics: Arc::new(crate::afxdp::cold_path_hist::WorkerColdPathAtomics::new()),
    }
}

const SEC: u64 = 1_000_000_000;

// ---------------------------------------------------------------------------
// Compile-time HPC layout pins (T5)
// ---------------------------------------------------------------------------

const _: () = assert!(
    std::mem::align_of::<crate::sharded::PaddedShard<std::sync::Mutex<crate::afxdp::types::FastMap<SessionKey, SyncedSessionEntry>>>>()
        == 128
);
const _: () = assert!(std::mem::size_of::<SyncedSessionEntry>() <= 512);

// ---------------------------------------------------------------------------
// Shared test fixtures
// ---------------------------------------------------------------------------

fn snat_and_nat64_forwarding() -> ForwardingState {
    let mut forwarding = test_forwarding_state_split_rgs();
    forwarding
        .routes_v4
        .entry("inet.0".to_string())
        .or_default()
        .push(crate::afxdp::RouteEntryV4 {
            prefix: crate::afxdp::PrefixV4::from_net(
                ipnet::Ipv4Net::new(Ipv4Addr::new(0, 0, 0, 0), 0).unwrap(),
            ),
            next_hops: vec![crate::afxdp::RouteNextHopV4 {
                next_hop: Some(Ipv4Addr::new(172, 16, 80, 1)),
                ifindex: 12,
                logical_interface_id: 12,
                tunnel_endpoint_id: 0,
                link_down: false,
                weight: 1,
            }],
            discard: false,
            reject: false,
            flags: 0,
            next_table: String::new(),
            preference: 5,
            mtu: 0,
            rule_priority: 0,
        });
    forwarding
        .routes_v6
        .entry("inet6.0".to_string())
        .or_default()
        .push(crate::afxdp::RouteEntryV6 {
            prefix: crate::afxdp::PrefixV6::from_net(
                ipnet::Ipv6Net::new(Ipv6Addr::UNSPECIFIED, 0).unwrap(),
            ),
            next_hops: vec![crate::afxdp::RouteNextHopV6 {
                next_hop: Some("2001:db8:80::1".parse().unwrap()),
                ifindex: 12,
                logical_interface_id: 12,
                tunnel_endpoint_id: 0,
                link_down: false,
                weight: 1,
            }],
            discard: false,
            reject: false,
            flags: 0,
            next_table: String::new(),
            preference: 5,
            mtu: 0,
            rule_priority: 0,
        });
    forwarding.neighbors.insert(
        (12, IpAddr::V4(Ipv4Addr::new(172, 16, 80, 1))),
        crate::afxdp::NeighborEntry {
            mac: [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
        },
    );
    forwarding.neighbors.insert(
        (12, IpAddr::V6("2001:db8:80::1".parse().unwrap())),
        crate::afxdp::NeighborEntry {
            mac: [0x00, 0x11, 0x22, 0x33, 0x44, 0x66],
        },
    );
    forwarding.neighbors.insert(
        (6, IpAddr::V4(Ipv4Addr::new(10, 0, 61, 100))),
        crate::afxdp::NeighborEntry {
            mac: [0x00, 0x22, 0x33, 0x44, 0x55, 0x66],
        },
    );
    forwarding.source_nat_rules = crate::nat::parse_source_nat_rules(&[
        crate::SourceNATRuleSnapshot {
            name: "snat-18792".to_string(),
            from_zone: "lan".to_string(),
            to_zone: "wan".to_string(),
            source_addresses: vec!["0.0.0.0/0".to_string()],
            pool_name: "pool-18792".to_string(),
            pool_addresses: vec!["203.0.113.10/32".to_string()],
            port_low: 20_000,
            port_high: 60_000,
            ..crate::SourceNATRuleSnapshot::default()
        },
    ]);
    forwarding.nat64 = crate::nat64::Nat64State::from_snapshots(&[
        crate::protocol::NAT64RuleSnapshot {
            name: "nat64-18792".to_string(),
            prefix: "64:ff9b::/96".to_string(),
            pool_addresses: vec!["203.0.113.20/32".to_string()],
            port_low: 20_000,
            port_high: 20_500,
            ..Default::default()
        },
    ]);
    forwarding
}

fn make_coordinator(
    worker_count: u32,
    forwarding: ForwardingState,
) -> (
    Coordinator,
    Vec<Arc<crate::afxdp::WorkerCommandQueue>>,
    std::sync::mpsc::Receiver<crate::event_stream::codec::EventFrame>,
) {
    let mut coordinator = Coordinator::new();
    coordinator.set_forwarding_for_test(forwarding);
    coordinator
        .bpf_maps
        .store(Arc::new(crate::afxdp::coordinator::BpfMaps {
            session_map_fd: Some(crate::afxdp::bpf_map::OwnedFd {
                fd: RECORDER_ONLY_MAP_FD,
            }),
            ..Default::default()
        }));
    let (event_handle, event_rx) = crate::event_stream::test_worker_handle_connected(
        1 << 16,
        DataplaneEventRateLimitConfig {
            events_per_second: 0,
            burst: 0,
            session_close_events_per_second: 0,
            session_close_burst: 0,
            session_create_events_per_second: 0,
            session_create_burst: 0,
        },
    );
    coordinator
        .event_stream_handle
        .store(Some(Arc::new(event_handle)));
    let mut queues = Vec::with_capacity(worker_count as usize);
    for id in 0..worker_count {
        let q = Arc::new(crate::afxdp::WorkerCommandQueue::new());
        coordinator.workers.register(
            id,
            WorkerRuntimeRecord::for_test(test_worker_handle(Arc::clone(&q))),
            None,
        );
        queues.push(q);
    }
    (coordinator, queues, event_rx)
}

fn set_rgs(coordinator: &Coordinator, rg1_active: bool, rg2_active: bool) {
    coordinator
        .update_ha_state(&[
            HAGroupStatus {
                rg_id: 1,
                active: rg1_active,
                ..HAGroupStatus::default()
            },
            HAGroupStatus {
                rg_id: 2,
                active: rg2_active,
                ..HAGroupStatus::default()
            },
        ])
        .expect("update_ha_state");
}

fn synced_tcp_entry(
    src_port: u16,
    dst_port: u16,
    owner_rg_id: i32,
    snat_port: Option<u16>,
    session_id: u64,
) -> SyncedSessionEntry {
    let mut key = test_key();
    key.protocol = PROTO_TCP;
    key.src_port = src_port;
    key.dst_port = dst_port;
    let mut decision = test_decision();
    if let Some(p) = snat_port {
        decision.nat.rewrite_src = Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)));
        decision.nat.rewrite_src_port = Some(p);
    }
    let mut metadata = test_metadata();
    metadata.owner_rg_id = owner_rg_id;
    metadata.log_session_close = true;
    SyncedSessionEntry {
        created_ns: 0,
        last_activity_ns: 0,
        first_held_ns: 0,
        expires_after_ns: 0,
        seen_rg_epoch: 0,
        materialized_workers: 0,
        sibling_last_seen_ns: 0,
        last_served_ns: 0,
        key,
        decision,
        metadata,
        leak_incarnation: 0,
        origin: SessionOrigin::SyncImport,
        protocol: PROTO_TCP,
        tcp_flags: 0x10,
        generation: 1,
        session_id,
        tcp_close_class: 0,
        tcp_handshake_state: TcpHandshakeState::Established.to_wire(),
        rev_packets: 1,
        fwd_packets: 1,
        pptp_call_ids: 0,
        persistent_lease_hold: None,
        source_nat_static: None,
    }
}

fn count_event_frames(
    rx: &std::sync::mpsc::Receiver<crate::event_stream::codec::EventFrame>,
) -> (usize, usize, Vec<u8>) {
    let mut ha_closes = 0usize;
    let mut rt_flow_closes = 0usize;
    let mut rt_flow_reasons = Vec::new();
    let hdr = crate::event_stream::codec::FRAME_HEADER_SIZE;
    while let Ok(frame) = rx.try_recv() {
        let b = frame.as_bytes();
        if b.len() < hdr + 1 {
            continue;
        }
        match b[4] {
            crate::event_stream::codec::MSG_SESSION_CLOSE => ha_closes += 1,
            crate::event_stream::codec::MSG_SESSION_CLOSE_RT_FLOW => {
                rt_flow_closes += 1;
                if b.len() > hdr + 134 {
                    rt_flow_reasons.push(b[hdr + 134]);
                }
            }
            _ => {}
        }
    }
    (ha_closes, rt_flow_closes, rt_flow_reasons)
}

fn make_worker_queues_map(
    queues: &[Arc<crate::afxdp::WorkerCommandQueue>],
) -> WorkerCommandQueues {
    WorkerCommandQueues::new(
        queues
            .iter()
            .enumerate()
            .map(|(i, q)| (i as u32, Arc::clone(q)))
            .collect(),
    )
}

fn resolve_packet_on_worker(
    coordinator: &Coordinator,
    queues: &[Arc<crate::afxdp::WorkerCommandQueue>],
    worker_id: u32,
    table: &mut SessionTable,
    key: &SessionKey,
    now_ns: u64,
    fabric_ingress: bool,
) -> Option<crate::afxdp::shared_ops::ResolvedFlowSessionDecision> {
    let peers: Vec<_> = queues
        .iter()
        .enumerate()
        .filter(|(i, _)| *i as u32 != worker_id)
        .map(|(_, q)| Arc::clone(q))
        .collect();
    let by_id = make_worker_queues_map(queues);
    let ha_state = coordinator.ha.rg_runtime.load_full();
    let shared = crate::afxdp::session_glue::SharedSessionRefs {
        sessions: &coordinator.sessions.synced,
        nat_sessions: &coordinator.sessions.nat,
        forward_wire_sessions: &coordinator.sessions.forward_wire,
        owner_rg_indexes: &coordinator.sessions.owner_rg_indexes,
        peer_worker_commands: &peers,
        worker_commands_by_id: &by_id,
        conntrack: crate::afxdp::session_glue::ConntrackFds { v4: -1, v6: -1 },
        tick: crate::afxdp::session_glue::Tick::from_ns(now_ns),
    };
    let flow = SessionFlow {
        src_ip: key.src_ip,
        dst_ip: key.dst_ip,
        forward_key: key.clone(),
    };
    let tcp_flags = if key.protocol == PROTO_TCP {
        crate::tcp_flags::TCP_ACK
    } else {
        0
    };
    crate::afxdp::session_glue::resolve_flow_session_decision(
        table,
        SteeringMap::unshared_for_test(-1),
        shared,
        &coordinator.forwarding,
        ha_state.as_ref(),
        coordinator.dynamic_neighbors_ref(),
        &flow,
        key.protocol,
        tcp_flags,
        6,
        0,
        fabric_ingress,
        false,
        0,
        worker_id,
        crate::afxdp::session_glue::SessionHitVerdict::Owner,
    )
}

// ---------------------------------------------------------------------------
// T1: O(1) Scaling Regression — 10,000 imports across 6 workers
// ---------------------------------------------------------------------------

#[test]
fn t1_o1_scaling_10k_imports_six_workers_lazy_materialize_18792() {
    const LOGICAL_SESSIONS: usize = 10_000;
    const WORKERS: usize = 6;
    let (coordinator, queues, _rx) = make_coordinator(WORKERS as u32, snat_and_nat64_forwarding());
    // RG1 inactive (standby forward owner), RG2 active -> each forward import
    // also synthesizes & publishes its reverse companion (20,000 total shared rows).
    set_rgs(&coordinator, false, true);
    for q in &queues {
        q.lock().expect("q").clear();
    }

    let mut fwd_keys = Vec::with_capacity(LOGICAL_SESSIONS);
    for i in 0..LOGICAL_SESSIONS {
        let src_port = 10_000 + (i % 50_000) as u16;
        let dst_port = 1_000 + (i / 50_000) as u16;
        let mut entry = synced_tcp_entry(
            src_port,
            dst_port,
            1,
            None,
            0x18792_0000 + (i as u64) + 1,
        );
        // Distinct source IP octets so every single key is distinct across 10k rows.
        entry.key.src_ip = IpAddr::V4(Ipv4Addr::new(
            10,
            ((i >> 8) & 0xff) as u8,
            (i & 0xff) as u8,
            10,
        ));
        fwd_keys.push(entry.key.clone());
        assert_eq!(
            coordinator.upsert_synced_session(entry),
            SyncedImportOutcome::Applied,
            "import {i} must apply"
        );
    }

    assert_eq!(
        coordinator.sessions.synced.len(),
        LOGICAL_SESSIONS * 2,
        "T1: ShardedSharedSessions must hold exactly 20,000 entries (10k fwd + 10k rev)"
    );
    assert_eq!(
        coordinator.shared_sessions_len(),
        LOGICAL_SESSIONS * 2,
        "T1: Coordinator::shared_sessions_len() must match exact O(1) atomic length"
    );

    let mut worker_tables: Vec<SessionTable> = (0..WORKERS)
        .map(|w| {
            let mut t = SessionTable::new();
            t.set_session_id_namespace(1, w as u32);
            t
        })
        .collect();
    for (w, q) in queues.iter().enumerate() {
        let cmds = q.lock().expect("q");
        assert!(
            cmds.iter()
                .all(|c| c.synced_upsert().is_none() && c.prewarm_keys().is_none()),
            "T1: worker {w} must receive ZERO eager UpsertSynced/PrewarmKeys on 10k imports"
        );
        assert_eq!(
            worker_tables[w].len(),
            0,
            "T1: worker {w} SessionTable must remain empty (0) after 10k standby imports"
        );
    }

    // Activate RG1 (failover takeover): still ZERO eager worker fan-out!
    set_rgs(&coordinator, true, true);
    coordinator.deferred_prewarm.wait_idle_for_test();
    for (w, q) in queues.iter().enumerate() {
        let cmds = q.lock().expect("q");
        assert!(
            cmds.iter()
                .all(|c| c.synced_upsert().is_none() && c.prewarm_keys().is_none()),
            "T1: failover activation must enqueue ZERO eager UpsertSynced/PrewarmKeys on worker {w}"
        );
    }

    // Send 1 packet for 100 flows: 50 on worker 0, 50 on worker 1.
    // Workers 2..6 receive 0 packets and MUST remain at len() == 0!
    let now_ns = crate::afxdp::neighbor::monotonic_nanos();
    for (idx, key) in fwd_keys.iter().take(100).enumerate() {
        let target_w = idx % 2;
        let resolved = resolve_packet_on_worker(
            &coordinator,
            &queues,
            target_w as u32,
            &mut worker_tables[target_w],
            key,
            now_ns,
            false,
        )
        .expect("T1: first packet on active RG must materialize from ShardedSharedSessions");
        assert_eq!(
            resolved.decision.resolution.disposition,
            ForwardingDisposition::ForwardCandidate
        );
        // Verify materialized_workers bitmap records the exact receiving worker bit.
        let mask = coordinator
            .sessions
            .synced
            .with_entry(key, |e| e.map(|e| e.materialized_workers))
            .unwrap_or(0);
        assert_ne!(
            mask & (1u128 << target_w),
            0,
            "T1: materialized_workers must record worker {target_w} bit"
        );
    }

    let total_materialized: usize = worker_tables.iter().map(|t| t.len()).sum();
    assert!(
        total_materialized > 0 && total_materialized <= 200,
        "T1: sum of worker SessionTable lengths must be bounded to materialized flows (<= 200), got {total_materialized}"
    );
    for w in 2..WORKERS {
        assert_eq!(
            worker_tables[w].len(),
            0,
            "T1: untouched worker {w} must remain at 0 entries"
        );
    }
}

// ---------------------------------------------------------------------------
// T2: NAT `SharedAuthority` Matrix (SNAT & NAT64)
// ---------------------------------------------------------------------------

#[test]
fn t2_nat_shared_authority_matrix_snat_and_nat64_18792() {
    let forwarding = snat_and_nat64_forwarding();
    let snat_alloc = forwarding.source_nat_rules[0].pool_allocator.clone();
    let nat64_alloc = forwarding.nat64.prefixes[0].port_allocator.clone();
    let (coordinator, queues, _rx) = make_coordinator(4, forwarding);
    set_rgs(&coordinator, false, false);

    // --- Part A: SNAT full lifecycle ---
    let port_snat = 21_100u16;
    let entry_a = synced_tcp_entry(41_000, 443, 1, Some(port_snat), 0x18792_A1);
    let key_a = entry_a.key.clone();
    assert_eq!(
        coordinator.upsert_synced_session(entry_a.clone()),
        SyncedImportOutcome::Applied
    );
    assert!(
        snat_alloc.debug_is_port_occupied(0, port_snat),
        "T2 SNAT: import must reserve SharedAuthority (shared_held=true, holders=0)"
    );

    // Lazy materialize on Worker 2 -> adopts NatHolder::Worker(2) alongside SharedAuthority.
    set_rgs(&coordinator, true, true);
    let mut w2 = SessionTable::new();
    w2.set_session_id_namespace(1, 2);
    let now_ns = crate::afxdp::neighbor::monotonic_nanos();
    let res = resolve_packet_on_worker(&coordinator, &queues, 2, &mut w2, &key_a, now_ns, false)
        .expect("T2 SNAT: lazy materialize on W2");
    assert_eq!(res.decision.nat.rewrite_src_port, Some(port_snat));
    assert!(snat_alloc.debug_is_port_occupied(0, port_snat));

    // Worker 2 releases its holder bit -> port MUST stay occupied because shared_held == true!
    crate::nat::release_source_nat_allocation_for_worker(
        &coordinator.forwarding.iface_nat_allocators,
        &coordinator.forwarding.source_nat_rules,
        &key_a,
        entry_a.decision.nat,
        false,
        now_ns,
        2,
    );
    assert!(
        snat_alloc.debug_is_port_occupied(0, port_snat),
        "T2 SNAT: worker reap must preserve port while shared_held == true"
    );

    // Worker 3 adopts Worker(3), then coordinator deletes shared row:
    // SharedAuthority drops, Worker(3) keeps port occupied until Worker(3) releases!
    assert!(crate::nat::reserve_synced_source_nat_allocation_for_worker(
        &coordinator.forwarding.iface_nat_allocators,
        &coordinator.forwarding.source_nat_rules,
        &key_a,
        entry_a.decision.nat,
        false,
        crate::afxdp::session_glue::synced_source_nat_zone_pair(
            &coordinator.forwarding,
            &entry_a.metadata
        ),
        now_ns,
        3,
        crate::nat::SyncedSourceNatDomains::default(),
    ));
    set_rgs(&coordinator, false, false);
    assert_eq!(
        coordinator.delete_synced_session(key_a.clone(), false),
        crate::afxdp::SyncedDeleteOutcome::Applied
    );
    assert!(
        snat_alloc.debug_is_port_occupied(0, port_snat),
        "T2 SNAT: DeleteSynced drops SharedAuthority but preserves port while Worker(3) holds bit"
    );
    crate::nat::release_source_nat_allocation_for_worker(
        &coordinator.forwarding.iface_nat_allocators,
        &coordinator.forwarding.source_nat_rules,
        &key_a,
        entry_a.decision.nat,
        false,
        now_ns + SEC,
        3,
    );
    assert!(
        !snat_alloc.debug_is_port_occupied(0, port_snat),
        "T2 SNAT: releasing final Worker(3) bit after SharedAuthority drop frees port exactly once"
    );

    // --- Part B: Dead-worker retire preserves `shared_held` ---
    let port_retire = 21_101u16;
    let entry_b = synced_tcp_entry(41_001, 443, 1, Some(port_retire), 0x18792_A2);
    let key_b = entry_b.key.clone();
    assert_eq!(
        coordinator.upsert_synced_session(entry_b.clone()),
        SyncedImportOutcome::Applied
    );
    assert!(crate::nat::reserve_synced_source_nat_allocation_for_worker(
        &coordinator.forwarding.iface_nat_allocators,
        &coordinator.forwarding.source_nat_rules,
        &key_b,
        entry_b.decision.nat,
        false,
        crate::afxdp::session_glue::synced_source_nat_zone_pair(
            &coordinator.forwarding,
            &entry_b.metadata
        ),
        now_ns,
        1,
        crate::nat::SyncedSourceNatDomains::default(),
    ));
    snat_alloc.retire_worker_with_policy(
        1,
        now_ns + SEC,
        crate::nat::RetirePortQuarantine::Quarantine,
    );
    assert!(
        snat_alloc.debug_is_port_occupied(0, port_retire),
        "T2 SNAT: retire_worker_with_policy must clear Worker(1) only and preserve shared_held == true"
    );
    assert_eq!(
        coordinator.delete_synced_session(key_b, false),
        crate::afxdp::SyncedDeleteOutcome::Applied
    );
    assert!(
        !snat_alloc.debug_is_port_occupied(0, port_retire),
        "T2 SNAT: DeleteSynced frees port once holders == 0"
    );

    // --- Part C: Strict-mirror rollback & #19314 pool-edit carry preserve `shared_held` ---
    let port_carry = 21_102u16;
    let carry_entry = synced_tcp_entry(41_002, 443, 1, Some(port_carry), 0x18792_A3);
    let carry_key = carry_entry.key.clone();
    let carry_nat = carry_entry.decision.nat;
    let carry_zones =
        crate::afxdp::session_glue::synced_source_nat_zone_pair(&coordinator.forwarding, &carry_entry.metadata);
    let (ok, snap_before, hold_before) =
        crate::nat::reserve_synced_source_nat_allocation_shared_authority_with_holder_snapshot_and_hold(
            &coordinator.forwarding.iface_nat_allocators,
            &coordinator.forwarding.source_nat_rules,
            &carry_key,
            carry_nat,
            false,
            carry_zones,
            now_ns,
            crate::nat::SyncedSourceNatDomains::default(),
            None,
        );
    assert!(ok, "T2 carry: SharedAuthority reserve must succeed");
    assert!(
        snap_before.is_none(),
        "prior state had no live allocation before first reserve"
    );
    // Re-reserving with snapshot captures prior `shared_held = true`.
    let (ok2, snap_after, hold_after) =
        crate::nat::reserve_synced_source_nat_allocation_shared_authority_with_holder_snapshot_and_hold(
            &coordinator.forwarding.iface_nat_allocators,
            &coordinator.forwarding.source_nat_rules,
            &carry_key,
            carry_nat,
            false,
            carry_zones,
            now_ns,
            crate::nat::SyncedSourceNatDomains::default(),
            None,
        );
    assert!(ok2);
    assert!(
        snap_after.as_ref().is_some_and(|s| s.shared_held()),
        "T2 rollback: SourceNatReservationSnapshot must capture shared_held = true"
    );
    // Strict-mirror rollback replays `snap_after.shared_held()` after releasing
    // the candidate reservation, preserving `shared_held = true`!
    crate::nat::release_synced_source_nat_allocation_shared_authority_preserving_persistent_hold(
        &coordinator.forwarding.iface_nat_allocators,
        &coordinator.forwarding.source_nat_rules,
        &carry_key,
        carry_nat,
        false,
        now_ns,
    );
    assert!(!snat_alloc.debug_is_port_occupied(0, port_carry));
    if snap_after.is_some_and(|s| s.shared_held()) {
        assert!(
            crate::nat::reserve_synced_source_nat_allocation_shared_authority_preserving_persistent_hold(
                &coordinator.forwarding.iface_nat_allocators,
                &coordinator.forwarding.source_nat_rules,
                &carry_key,
                carry_nat,
                false,
                carry_zones,
                now_ns,
                crate::nat::SyncedSourceNatDomains::default(),
            )
        );
    }
    let _ = (hold_before, hold_after);
    assert!(
        snat_alloc.debug_is_port_occupied(0, port_carry),
        "T2 rollback: restoring snapshot with shared_held=true must keep port occupied"
    );

    // #19314 pool-edit carry (`reseed_retained_from`) MUST replay `shared_held = true`
    // onto the new allocator instance!
    let new_rules = crate::nat::parse_source_nat_rules(&[crate::SourceNATRuleSnapshot {
        name: "snat-18792".to_string(),
        from_zone: "lan".to_string(),
        to_zone: "wan".to_string(),
        source_addresses: vec!["0.0.0.0/0".to_string()],
        pool_name: "pool-18792".to_string(),
        pool_addresses: vec!["203.0.113.10/32".to_string()],
        port_low: 20_000,
        port_high: 60_000,
        ..crate::SourceNATRuleSnapshot::default()
    }]);
    let new_alloc = new_rules[0].pool_allocator.clone();
    let mut index_map = rustc_hash::FxHashMap::default();
    index_map.insert(0usize, 0usize);
    new_alloc.reseed_retained_from(&snat_alloc, &index_map, now_ns + SEC);
    assert!(
        new_alloc.debug_is_port_occupied(0, port_carry),
        "T2 #19314 carry: reseed_retained_from must preserve SharedAuthority (shared_held=true)"
    );
    // Release SharedAuthority on source rules -> propagates to carried new_alloc too!
    crate::nat::release_synced_source_nat_allocation_shared_authority_preserving_persistent_hold(
        &coordinator.forwarding.iface_nat_allocators,
        &coordinator.forwarding.source_nat_rules,
        &carry_key,
        carry_nat,
        false,
        now_ns + 2 * SEC,
    );
    assert!(
        !snat_alloc.debug_is_port_occupied(0, port_carry)
            && !new_alloc.debug_is_port_occupied(0, port_carry),
        "T2 #19314 carry: releasing SharedAuthority frees both source and carried allocators"
    );
    let _ = (
        SourceNatFlowKey {
            protocol: PROTO_TCP,
            src_ip: carry_key.src_ip,
            dst_ip: carry_key.dst_ip,
            src_port: carry_key.src_port,
            dst_port: carry_key.dst_port,
            routing_scope: 0,
        },
        TranslatedTuple {
            ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
            port: port_carry,
        },
        NatHolder::SharedAuthority,
    );

    // --- Part D: NAT64 `SharedAuthority` reserve / worker adopt / retire / delete ---
    let dst_v4 = Ipv4Addr::new(198, 51, 100, 20);
    let dst_v6 = Ipv6Addr::from([
        0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, 198, 51, 100, 20,
    ]);
    let key_64 = SessionKey {
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_UDP,
        src_ip: IpAddr::V6("2001:db8:1::64".parse().unwrap()),
        dst_ip: IpAddr::V6(dst_v6),
        src_port: 42_064,
        dst_port: 53,
        routing_domain: 0,
        discriminator: crate::session::TunnelDiscriminator::None,
    };
    let port_64 = 20_064u16;
    let nat_64 = NatDecision {
        rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 20))),
        rewrite_dst: Some(IpAddr::V4(dst_v4)),
        rewrite_src_port: Some(port_64),
        nat64: true,
        ..NatDecision::default()
    };
    let mut entry_64 = synced_tcp_entry(42_064, 53, 1, None, 0x18792_64);
    entry_64.key = key_64.clone();
    entry_64.protocol = PROTO_UDP;
    entry_64.decision.nat = nat_64;
    assert_eq!(
        coordinator.upsert_synced_session(entry_64),
        SyncedImportOutcome::Applied
    );
    assert!(
        nat64_alloc.debug_is_port_occupied(0, port_64),
        "T2 NAT64: import must reserve SharedAuthority"
    );
    assert!(crate::nat64::reserve_synced_nat64_allocation_for_worker(
        &coordinator.forwarding.nat64,
        &key_64,
        nat_64,
        false,
        now_ns,
        0,
    ));
    nat64_alloc.retire_worker_with_policy(
        0,
        now_ns + SEC,
        crate::nat::RetirePortQuarantine::Quarantine,
    );
    assert!(
        nat64_alloc.debug_is_port_occupied(0, port_64),
        "T2 NAT64: dead-worker retire preserves SharedAuthority"
    );
    assert_eq!(
        coordinator.delete_synced_session(key_64, false),
        crate::afxdp::SyncedDeleteOutcome::Applied
    );
    assert_eq!(
        nat64_alloc.live_flow_count(),
        0,
        "T2 NAT64: DeleteSynced must release SharedAuthority live flow when holders == 0"
    );
    // RFC 6146 NAT64 retains a 300s idle BIB lease on normal teardown; GC past
    // the 300s idle horizon frees the underlying pool port cleanly.
    let _ = nat64_alloc.debug_gc_expired_chunked(
        crate::afxdp::wg::counters::monotonic_now_ns() + 400 * SEC,
        64,
    );
    assert!(
        !nat64_alloc.debug_is_port_occupied(0, port_64),
        "T2 NAT64: after RFC 6146 BIB idle expiry, DeleteSynced port must be completely free"
    );
}

// ---------------------------------------------------------------------------
// T3: `SharedSessionSweeper` Matrix (HOLD / ReapStaleSynced / SELF-HEAL / AGE)
// ---------------------------------------------------------------------------

#[test]
fn t3_shared_session_sweeper_matrix_18792() {
    let forwarding = snat_and_nat64_forwarding();
    let snat_alloc = forwarding.source_nat_rules[0].pool_allocator.clone();
    let (coordinator, _queues, event_rx) = make_coordinator(2, forwarding);
    set_rgs(&coordinator, false, false);

    let t0 = crate::afxdp::neighbor::monotonic_nanos();
    let timeout_ns = 60 * SEC;

    // 1. Standby HOLD -> ReapStaleSynced (0 HA Close, 0 RT_FLOW Close, frees NAT/BPF).
    let port_standby = 22_001u16;
    let mut standby_entry = synced_tcp_entry(43_001, 53, 1, Some(port_standby), 0x18792_B1);
    standby_entry.key.protocol = PROTO_UDP;
    standby_entry.protocol = PROTO_UDP;
    standby_entry.created_ns = t0;
    standby_entry.last_activity_ns = t0;
    let standby_key = standby_entry.key.clone();
    assert_eq!(
        coordinator.upsert_synced_session(standby_entry),
        SyncedImportOutcome::Applied
    );
    // Anchor deterministic timestamps directly in shard for exact virtual-clock testing,
    // without overwriting the production-stamped `expires_after_ns` (#20293).
    coordinator.sessions.synced.with_entry_mut(&standby_key, |e| {
        if let Some(e) = e {
            assert_eq!(
                e.expires_after_ns, timeout_ns,
                "#20293: UDP synced import must stamp production 60s timeout"
            );
            e.created_ns = t0;
            e.last_activity_ns = t0;
            e.first_held_ns = 0;
        }
    });
    assert!(snat_alloc.debug_is_port_occupied(0, port_standby));

    // At t0 + 70s (> 60s timeout) on standby RG1: must HOLD (stamp first_held_ns), NOT reap!
    let rep_hold = coordinator.sweep_shared_sessions_once_at(t0 + 70 * SEC);
    assert_eq!(rep_hold.held, 1, "T3 standby: first idle crossing must HOLD");
    assert_eq!(rep_hold.reaped_stale_synced, 0);
    assert!(coordinator.synced_session_contains(&standby_key));
    assert!(snat_alloc.debug_is_port_occupied(0, port_standby));

    // At t0 + 70s + 3*60s + 1s (past STALE_SYNCED_CEILING): ReapStaleSynced!
    let rep_stale = coordinator.sweep_shared_sessions_once_at(t0 + 260 * SEC);
    assert_eq!(
        rep_stale.reaped_stale_synced, 1,
        "T3 standby: past STALE_SYNCED_CEILING must ReapStaleSynced"
    );
    assert!(!coordinator.synced_session_contains(&standby_key));
    assert!(
        !snat_alloc.debug_is_port_occupied(0, port_standby),
        "T3 standby: ReapStaleSynced must free SharedAuthority NAT port"
    );
    let (ha_c, rt_c, _) = count_event_frames(&event_rx);
    assert_eq!(
        (ha_c, rt_c),
        (0, 0),
        "T3 standby: ReapStaleSynced must emit ZERO HA Close and ZERO RT_FLOW Close"
    );

    // 2. Takeover SELF-HEAL -> AGE (1 HA Close + 1 RT_FLOW SESSION_CLOSE, frees NAT/BPF).
    let port_takeover = 22_002u16;
    let mut takeover_entry = synced_tcp_entry(43_002, 53, 1, Some(port_takeover), 0x18792_B2);
    takeover_entry.key.protocol = PROTO_UDP;
    takeover_entry.protocol = PROTO_UDP;
    let takeover_key = takeover_entry.key.clone();
    assert_eq!(
        coordinator.upsert_synced_session(takeover_entry),
        SyncedImportOutcome::Applied
    );
    // Activate RG1 -> bumps rg_epochs[1], so entry.seen_rg_epoch != current_rg_epoch!
    // Give RG1 a long watchdog window so virtual clock t0 + 100s..500s stays forwarding-active.
    coordinator
        .update_ha_state(&[
            HAGroupStatus {
                rg_id: 1,
                active: true,
                watchdog_timestamp: t0 / SEC + 10_000,
                ..HAGroupStatus::default()
            },
            HAGroupStatus {
                rg_id: 2,
                active: true,
                watchdog_timestamp: t0 / SEC + 10_000,
                ..HAGroupStatus::default()
            },
        ])
        .expect("activate rg1+rg2 with watchdog horizon");
    coordinator.sessions.synced.with_entry_mut(&takeover_key, |e| {
        if let Some(e) = e {
            assert_eq!(
                e.expires_after_ns, timeout_ns,
                "#20293: takeover UDP import must stamp production 60s timeout"
            );
            e.created_ns = t0;
            e.last_activity_ns = t0;
        }
    });
    // First sweep at t0 + 100s sees epoch mismatch -> SELF-HEAL (must NOT reap yet!).
    let rep_heal = coordinator.sweep_shared_sessions_once_at(t0 + 100 * SEC);
    assert_eq!(
        rep_heal.self_healed, 1,
        "T3 takeover: epoch mismatch on active RG must SELF-HEAL first"
    );
    assert_eq!(rep_heal.aged, 0);
    assert!(coordinator.synced_session_contains(&takeover_key));

    // Second sweep at t0 + 170s (> 60s past self-heal at 100s) -> AGE!
    let rep_age = coordinator.sweep_shared_sessions_once_at(t0 + 170 * SEC);
    assert_eq!(rep_age.aged, 1, "T3 takeover: idle post-self-heal must AGE");
    assert!(!coordinator.synced_session_contains(&takeover_key));
    assert!(
        !snat_alloc.debug_is_port_occupied(0, port_takeover),
        "T3 takeover: AGE must release SharedAuthority NAT port"
    );
    let (ha_c, rt_c, reasons) = count_event_frames(&event_rx);
    assert_eq!(ha_c, 1, "T3 takeover: AGE must emit exactly 1 HA Close");
    assert_eq!(
        rt_c, 1,
        "T3 takeover: AGE must emit exactly 1 RT_FLOW SESSION_CLOSE"
    );
    assert_eq!(
        reasons,
        vec![crate::event_stream::codec::RT_FLOW_CLOSE_REASON_TIMEOUT]
    );

    // 3. Materialized worker row (`materialized_workers != 0`) MUST be skipped!
    let port_mat = 22_003u16;
    let mut mat_entry = synced_tcp_entry(43_003, 53, 1, Some(port_mat), 0x18792_B3);
    mat_entry.key.protocol = PROTO_UDP;
    mat_entry.protocol = PROTO_UDP;
    let mat_key = mat_entry.key.clone();
    assert_eq!(
        coordinator.upsert_synced_session(mat_entry),
        SyncedImportOutcome::Applied
    );
    coordinator.sessions.synced.with_entry_mut(&mat_key, |e| {
        if let Some(e) = e {
            assert_eq!(
                e.expires_after_ns, timeout_ns,
                "#20293: materialized UDP import must stamp production 60s timeout"
            );
            e.created_ns = t0;
            e.last_activity_ns = t0;
            e.seen_rg_epoch = coordinator.rg_epochs[1].load(Ordering::Acquire);
            e.materialized_workers = 1u128 << 0;
        }
    });
    let rep_skip = coordinator.sweep_shared_sessions_once_at(t0 + 500 * SEC);
    assert_eq!(
        rep_skip.skipped_materialized, 1,
        "T3 materialized: sweeper must skip rows with materialized_workers != 0"
    );
    assert_eq!(rep_skip.aged, 0);
    assert!(coordinator.synced_session_contains(&mat_key));
    assert_eq!(count_event_frames(&event_rx), (0, 0, vec![]));

    // 4. Respawned `unowned_local_authority` idle row ages cleanly!
    let port_unowned = 22_004u16;
    let mut unowned_entry = synced_tcp_entry(43_004, 53, 1, Some(port_unowned), 0x18792_B4);
    unowned_entry.key.protocol = PROTO_UDP;
    unowned_entry.protocol = PROTO_UDP;
    unowned_entry.origin = SessionOrigin::SharedPromote;
    unowned_entry.created_ns = t0;
    unowned_entry.last_activity_ns = t0;
    // #20293: leave expires_after_ns = 0 so sweeper derives production UDP timeout.
    unowned_entry.expires_after_ns = 0;
    unowned_entry.seen_rg_epoch = coordinator.rg_epochs[1].load(Ordering::Acquire);
    let unowned_key = unowned_entry.key.clone();
    publish_shared_session(
        &coordinator.sessions.synced,
        &coordinator.sessions.nat,
        &coordinator.sessions.forward_wire,
        &coordinator.sessions.owner_rg_indexes,
        &unowned_entry,
    );
    assert!(crate::nat::reserve_synced_source_nat_allocation_shared_authority_preserving_persistent_hold(
        &coordinator.forwarding.iface_nat_allocators,
        &coordinator.forwarding.source_nat_rules,
        &unowned_key,
        unowned_entry.decision.nat,
        false,
        crate::afxdp::session_glue::synced_source_nat_zone_pair(
            &coordinator.forwarding,
            &unowned_entry.metadata
        ),
        t0,
        crate::nat::SyncedSourceNatDomains::default(),
    ));
    {
        let _shard = coordinator.sessions.synced.lock_shard_for(&unowned_key);
        coordinator
            .sessions
            .owner_rg_indexes
            .unowned_local_authority
            .mark_key_under_shared_lock(&unowned_key);
    }
    let rep_unowned = coordinator.sweep_shared_sessions_once_at(t0 + 500 * SEC);
    assert_eq!(
        rep_unowned.aged, 1,
        "T3 unowned_local_authority: idle respawned row must age cleanly"
    );
    assert!(!coordinator.synced_session_contains(&unowned_key));
    assert_eq!(
        coordinator
            .sessions
            .owner_rg_indexes
            .unowned_local_authority
            .len(),
        0
    );
    assert!(!snat_alloc.debug_is_port_occupied(0, port_unowned));
    let (ha_u, rt_u, _) = count_event_frames(&event_rx);
    assert_eq!((ha_u, rt_u), (1, 1));
}

// ---------------------------------------------------------------------------
// T4: Control-Plane & Edge-Path Parity
// ---------------------------------------------------------------------------

#[test]
fn t4_control_plane_and_edge_path_parity_18792() {
    let mut forwarding = snat_and_nat64_forwarding();
    let mut zone_ids = rustc_hash::FxHashMap::default();
    zone_ids.insert("lan".to_string(), 1u32);
    zone_ids.insert("wan".to_string(), 2u32);
    forwarding.zone_name_to_id = zone_ids.clone();
    forwarding.policy = crate::policy::parse_policy_state_with_counters(
        "deny",
        &[crate::PolicyRuleSnapshot {
            name: "p77".to_string(),
            policy_id: 77,
            from_zone: "lan".to_string(),
            to_zone: "wan".to_string(),
            source_addresses: vec!["any".to_string()],
            destination_addresses: vec!["any".to_string()],
            applications: vec!["any".to_string()],
            action: "permit".to_string(),
            log_session_close: true,
            ..Default::default()
        }],
        &zone_ids,
        &[],
        &crate::policy::PolicyCounterStore::default(),
    )
    .expect("policy state");
    let snat_alloc = forwarding.source_nat_rules[0].pool_allocator.clone();
    let (mut coordinator, queues, event_rx) = make_coordinator(2, forwarding);
    set_rgs(&coordinator, true, true);
    clear_session_map_writes();

    // 1. Late synced import on active RG publishes BPF steering (#18550) with 0 UpsertSynced.
    let port_pol = 23_001u16;
    let mut pol_entry = synced_tcp_entry(44_001, 443, 1, Some(port_pol), 0x18792_C1);
    pol_entry.metadata.policy_id = 77;
    pol_entry.metadata.policy_counter = Some(Arc::new(
        crate::policy::PolicyRuleCounter::with_rule_id("lan->wan/p77"),
    ));
    let pol_key = pol_entry.key.clone();
    let pol_rev_key = reverse_session_key(&pol_key, pol_entry.decision.nat);
    assert_eq!(
        coordinator.upsert_synced_session(pol_entry.clone()),
        SyncedImportOutcome::Applied
    );
    assert!(
        queues[0].lock().unwrap().iter().all(|c| c.synced_upsert().is_none()),
        "T4 #18550: late import must push 0 UpsertSynced"
    );
    let writes = session_map_writes();
    assert!(
        writes.iter().any(|w| w.key == pol_key && w.value.is_some()),
        "T4 #18550: late import must publish forward BPF steering directly"
    );
    assert!(
        writes.iter().any(|w| w.key == pol_rev_key && w.value.is_some()),
        "T4 #18550: late import must publish reverse BPF steering directly"
    );

    // 2. Split-RSS non-first reply fragment fails closed via `shared_l3_reverse_counts`!
    let empty_worker_table = SessionTable::new();
    let reply_l3_flow = SessionFlow {
        src_ip: pol_rev_key.src_ip,
        dst_ip: pol_rev_key.dst_ip,
        forward_key: pol_rev_key.clone(),
    };
    let mut frag_meta = crate::afxdp::UserspaceDpMeta::default();
    frag_meta.addr_family = libc::AF_INET as u8;
    frag_meta.protocol = PROTO_TCP;
    assert!(
        crate::afxdp::poll_descriptor::frag_assoc::session_gated_reverse_fragment_requires_nat_translation(
            &coordinator.forwarding,
            &empty_worker_table,
            &coordinator.sessions.owner_rg_indexes,
            &reply_l3_flow,
            frag_meta,
            crate::afxdp::neighbor::monotonic_nanos(),
        ),
        "T4 frag_assoc: split-RSS non-first reply fragment must fail closed via shared_l3_reverse_counts when worker table is empty"
    );

    // 3. `list_sessions_by_policy` + `delete_policy_batch` on un-materialized shared row.
    let domain = coordinator.session_domain().clone();
    let req = crate::protocol::SessionPolicyListRequest {
        policy_ids: vec![77],
        mode: "prepublish".to_string(),
        before_secs: None,
        families: Vec::new(),
        classes: vec!["forward".to_string()],
        continuation: String::new(),
    };
    let pump_stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let pump_stop_bg = Arc::clone(&pump_stop);
    let q0 = Arc::clone(&queues[0]);
    let q1 = Arc::clone(&queues[1]);
    let fwd_clone = coordinator.forwarding.clone();
    let (
        (list_rows, list_complete, list_errors, _continuation),
        (del_outcomes, del_complete, del_errors),
    ) = std::thread::scope(|s| {
        let pump = s.spawn(move || {
            let mut t0 = SessionTable::new();
            let mut t1 = SessionTable::new();
            let neigh = Arc::new(ShardedNeighborMap::new());
            let ha = BTreeMap::new();
            while !pump_stop_bg.load(Ordering::Acquire) {
                for (q, t, wid) in [(&q0, &mut t0, 0u32), (&q1, &mut t1, 1u32)] {
                    let _ = crate::afxdp::session_glue::apply_worker_commands(
                        q,
                        t,
                        SteeringMap::unshared_for_test(-1),
                        -1,
                        -1,
                        &fwd_clone,
                        &ha,
                        &neigh,
                        wid,
                        &mut VecDeque::new(),
                    );
                }
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
        });
        let listed = domain.list_sessions_by_policy(&req);
        let deleted = domain.delete_policy_batch_matches(&listed.0, false);
        pump_stop.store(true, Ordering::Release);
        let _ = pump.join();
        (listed, deleted)
    });
    assert!(list_complete, "T4 list_by_policy: must be complete");
    assert!(
        list_errors.is_empty(),
        "T4 list_by_policy: must not report shared-synced-map-uncovered: {:?}",
        list_errors
    );
    assert_eq!(list_rows.len(), 1);
    assert_eq!(list_rows[0].expected_rt_flow_session_id, 0x18792_C1);
    // In unit tests without kernel BPF conntrack fds (`v4_fd == -1`),
    // `delete_policy_batch_matches` completes worker remove, shared conditional
    // remove (releasing SharedAuthority + emitting RT_FLOW_CLOSE_REASON_POLICY_DELETE),
    // and probe, then stops at the kernel conntrack mirror check (`#10512`).
    assert!(
        del_errors == vec!["policy-batch-mirror-failed".to_string()]
            || (del_complete && del_errors.is_empty()),
        "T4 delete_policy_batch: unexpected errors (complete={del_complete}, errors={del_errors:?}, outcomes={del_outcomes:?})"
    );
    assert!(
        !snat_alloc.debug_is_port_occupied(0, port_pol),
        "T4 delete_policy_batch: must release SharedAuthority NAT port"
    );
    let (_, rt_pol, reasons_pol) = count_event_frames(&event_rx);
    assert_eq!(rt_pol, 1, "T4 delete_policy_batch: must emit RT_FLOW close");
    assert_eq!(
        reasons_pol,
        vec![crate::event_stream::codec::RT_FLOW_CLOSE_REASON_POLICY_DELETE]
    );
    assert!(
        !crate::afxdp::poll_descriptor::frag_assoc::session_gated_reverse_fragment_requires_nat_translation(
            &coordinator.forwarding,
            &empty_worker_table,
            &coordinator.sessions.owner_rg_indexes,
            &reply_l3_flow,
            frag_meta,
            crate::afxdp::neighbor::monotonic_nanos(),
        ),
        "T4 frag_assoc: shared_l3_reverse_counts must clear after shared row deletion"
    );

    // 4. `export_owner_rg_sessions` after failover exports un-materialized active-RG rows
    //    with `#16217` completion evidence restamping.
    let port_exp = 23_002u16;
    let mut exp_entry = synced_tcp_entry(44_002, 443, 1, Some(port_exp), 0x18792_C2);
    exp_entry.tcp_handshake_state = TcpHandshakeState::HandshakePending.to_wire();
    exp_entry.rev_packets = 5;
    let exp_key = exp_entry.key.clone();
    assert_eq!(
        coordinator.upsert_synced_session(exp_entry),
        SyncedImportOutcome::Applied
    );
    let wait = coordinator
        .kick_owner_rg_export_unpaged(&[1], 100)
        .expect("T4 export: kick must succeed");
    // Acknowledge worker export commands so `wait_and_collect` completes immediately.
    for rec in coordinator.workers.records().values() {
        let mut q = rec.handle.commands.lock().unwrap();
        while let Some(cmd) = q.pop_front() {
            if let WorkerCommand::ExportOwnerRGSessions { sequence, .. } = cmd {
                rec.handle
                    .session_export_ack
                    .store(sequence, Ordering::Release);
            }
        }
    }
    let (exported_deltas, _more) = wait.wait_and_collect().expect("T4 export: collect");
    let exp_delta = exported_deltas
        .iter()
        .find(|d| d.src_port == exp_key.src_port && d.dst_port == exp_key.dst_port)
        .expect("T4 export: un-materialized active-RG forward row must be exported");
    assert_eq!(
        exp_delta.rt_flow_session_id, 0x18792_C2,
        "T4 export: exported delta must carry the shared session_id"
    );
    assert_eq!(
        exp_delta.tcp_handshake_state,
        TcpHandshakeState::Established.to_wire(),
        "T4 export: #16217 completion evidence must restamp Established when rev_packets > 0"
    );

    // 5. `ClearSessions` (`clear_mirror`) frees `SharedAuthority` + emits RT_FLOW CLEAR (7).
    let _ = domain.clear_mirror().expect("T4 clear_mirror");
    assert!(
        coordinator.sessions.synced.is_empty(),
        "T4 ClearSessions: shared_sessions must be empty after clear_mirror"
    );
    assert!(
        !snat_alloc.debug_is_port_occupied(0, port_exp),
        "T4 ClearSessions: must release SharedAuthority NAT port"
    );
    let (_, rt_clr, reasons_clr) = count_event_frames(&event_rx);
    assert_eq!(rt_clr, 1, "T4 ClearSessions: must emit RT_FLOW close for un-materialized active-RG row");
    assert_eq!(
        reasons_clr,
        vec![crate::event_stream::codec::RT_FLOW_CLOSE_REASON_CLEAR]
    );

    // 6. P4 worker respawn preserves NAT `SharedAuthority` + replays PPTP `InstallPptpAssociation`.
    let port_p4 = 23_003u16;
    let nat_entry = synced_tcp_entry(44_003, 443, 1, Some(port_p4), 0x18792_C3);
    assert_eq!(
        coordinator.upsert_synced_session(nat_entry),
        SyncedImportOutcome::Applied
    );
    let pptp_src = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
    let pptp_dst = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
    let pptp_call = crate::session::pptp::PptpCall::new(pptp_src, 0x1234, pptp_dst, 0x5678);
    let mut pptp_entry = synced_tcp_entry(0, 0, 1, None, 0x18792_C4);
    pptp_entry.key.protocol = crate::ip_proto::PROTO_GRE;
    pptp_entry.key.src_ip = pptp_src;
    pptp_entry.key.dst_ip = pptp_dst;
    pptp_entry.key.discriminator = crate::session::TunnelDiscriminator::Pptp(pptp_call.handle());
    pptp_entry.protocol = crate::ip_proto::PROTO_GRE;
    pptp_entry.pptp_call_ids = pptp_call.to_wire_call_ids();
    assert_eq!(
        coordinator.upsert_synced_session(pptp_entry),
        SyncedImportOutcome::Applied
    );
    let saved_fwd = coordinator.forwarding.clone();
    coordinator.stop_inner(false);
    assert!(
        snat_alloc.debug_is_port_occupied(0, port_p4),
        "T4 P4: stop_inner(false) must preserve NAT SharedAuthority across respawn"
    );
    coordinator.forwarding = saved_fwd;
    let new_q = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    let cqs = WorkerCommandQueues::new(BTreeMap::from([(0u32, Arc::clone(&new_q))]));
    let snap = coordinator.snapshot_shared_session_entries();
    coordinator.replay_synced_sessions(&snap, &cqs, SteeringMap::unshared_for_test(-1));
    let pending = new_q.lock().unwrap();
    assert!(
        pending
            .iter()
            .any(|c| matches!(c, WorkerCommand::InstallPptpAssociation(c) if *c == pptp_call)),
        "T4 P4: respawn replay must enqueue InstallPptpAssociation"
    );
    assert!(
        pending.iter().all(|c| c.synced_upsert().is_none()),
        "T4 P4: respawn replay must enqueue 0 UpsertSynced"
    );
}

// ---------------------------------------------------------------------------
// T5: First-Packet Hitless Takeover (TCP/UDP/ICMP/SNAT/NAT64/split-RG/fabric)
//     + #19145/#19147 Zero BPF Syscall Under Shared Shard Lock
// ---------------------------------------------------------------------------

#[test]
fn t5_first_packet_hitless_takeover_and_zero_bpf_under_shard_lock_18792() {
    let forwarding = snat_and_nat64_forwarding();
    let (coordinator, queues, _rx) = make_coordinator(2, forwarding);
    set_rgs(&coordinator, false, false);

    // Install #19145/#19147 lock-order hook: EVERY steering write during import,
    // activation, and sweeper must observe ALL 64 shared shards unlocked!
    let shared_for_hook = Arc::clone(&coordinator.sessions.synced);
    let hook_writes = Arc::new(AtomicUsize::new(0));
    let hook_writes_cb = Arc::clone(&hook_writes);
    ON_STEERING_WRITE_HOOK_19145.with(|slot| {
        *slot.borrow_mut() = Some(Box::new(move |key| {
            assert!(
                shared_for_hook.all_shards_unlocked_for_test(),
                "T5 #19145/#19147: ShardedSharedSessions shard lock HELD during BPF steering write ({key:?})"
            );
            hook_writes_cb.fetch_add(1, Ordering::Relaxed);
        }));
    });

    // Seed TCP+SNAT, UDP, ICMP, and NAT64 peer-synced sessions on standby (0 worker copies).
    let tcp_snat = synced_tcp_entry(45_001, 443, 1, Some(24_001), 0x18792_D1);
    let tcp_key = tcp_snat.key.clone();
    let tcp_rev_key = reverse_session_key(&tcp_key, tcp_snat.decision.nat);

    let mut udp_split = synced_tcp_entry(45_002, 53, 1, None, 0x18792_D2);
    udp_split.key.protocol = PROTO_UDP;
    udp_split.protocol = PROTO_UDP;
    let udp_key = udp_split.key.clone();
    let udp_rev_key = reverse_session_key(&udp_key, udp_split.decision.nat);

    let mut icmp_entry = synced_tcp_entry(1234, 1234, 1, None, 0x18792_D3);
    icmp_entry.key.protocol = PROTO_ICMP;
    icmp_entry.protocol = PROTO_ICMP;
    let icmp_key = icmp_entry.key.clone();

    let dst_v4 = Ipv4Addr::new(198, 51, 100, 99);
    let dst_v6 = Ipv6Addr::from([
        0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, 198, 51, 100, 99,
    ]);
    let mut nat64_entry = synced_tcp_entry(45_064, 80, 1, None, 0x18792_D4);
    nat64_entry.key = SessionKey {
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_UDP,
        src_ip: IpAddr::V6("2001:db8:1::99".parse().unwrap()),
        dst_ip: IpAddr::V6(dst_v6),
        src_port: 45_064,
        dst_port: 80,
        routing_domain: 0,
        discriminator: crate::session::TunnelDiscriminator::None,
    };
    nat64_entry.protocol = PROTO_UDP;
    nat64_entry.decision.nat = NatDecision {
        rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 20))),
        rewrite_dst: Some(IpAddr::V4(dst_v4)),
        rewrite_src_port: Some(20_099),
        nat64: true,
        ..NatDecision::default()
    };
    let nat64_key = nat64_entry.key.clone();

    for e in [tcp_snat, udp_split, icmp_entry, nat64_entry] {
        assert_eq!(
            coordinator.upsert_synced_session(e),
            SyncedImportOutcome::Applied
        );
    }

    // Activate RG1 + RG2 (takeover) — hook verifies zero shard locks across every BPF write!
    set_rgs(&coordinator, true, true);
    ON_STEERING_WRITE_HOOK_19145.with(|slot| *slot.borrow_mut() = None);
    assert!(
        hook_writes.load(Ordering::Relaxed) >= 4,
        "T5: expected >= 4 verified lock-free BPF steering writes across import + activation"
    );

    // Fresh empty workers (0 pre-installed copies) take Packet 1 for every flow:
    let mut w0 = SessionTable::new();
    w0.set_session_id_namespace(1, 0);
    let mut w1 = SessionTable::new();
    w1.set_session_id_namespace(1, 1);
    let now_ns = crate::afxdp::neighbor::monotonic_nanos();

    // Forward hit on TCP+SNAT (W0):
    let r_tcp = resolve_packet_on_worker(&coordinator, &queues, 0, &mut w0, &tcp_key, now_ns, false)
        .expect("T5: Packet 1 TCP+SNAT fwd must hit and materialize");
    assert_eq!(
        r_tcp.decision.resolution.disposition,
        ForwardingDisposition::ForwardCandidate
    );
    assert_eq!(
        w0.entry_with_origin(&tcp_key).map(|(_, _, o)| o),
        Some(SessionOrigin::SharedPromote)
    );
    // Reverse hit on TCP+SNAT (W1, split-RSS):
    let r_tcp_rev =
        resolve_packet_on_worker(&coordinator, &queues, 1, &mut w1, &tcp_rev_key, now_ns, false)
            .expect("T5: Packet 1 TCP+SNAT rev on sibling W1 must materialize");
    assert_eq!(
        r_tcp_rev.decision.resolution.disposition,
        ForwardingDisposition::ForwardCandidate
    );
    // Reverse-first hit on UDP split-RG (W1, fabric_ingress=true):
    let r_udp_rev =
        resolve_packet_on_worker(&coordinator, &queues, 1, &mut w1, &udp_rev_key, now_ns, true)
            .expect("T5: Packet 1 UDP rev fabric hit must materialize and forward");
    assert_eq!(
        r_udp_rev.decision.resolution.disposition,
        ForwardingDisposition::ForwardCandidate
    );
    // Forward hit on ICMP (W0):
    let r_icmp =
        resolve_packet_on_worker(&coordinator, &queues, 0, &mut w0, &icmp_key, now_ns, false)
            .expect("T5: Packet 1 ICMP must materialize and forward");
    assert_eq!(
        r_icmp.decision.resolution.disposition,
        ForwardingDisposition::ForwardCandidate
    );
    // Forward hit on NAT64 (W0):
    let r_nat64 =
        resolve_packet_on_worker(&coordinator, &queues, 0, &mut w0, &nat64_key, now_ns, false)
            .expect("T5: Packet 1 NAT64 must materialize and forward");
    assert!(r_nat64.decision.nat.nat64);
    assert_eq!(r_nat64.decision.nat.rewrite_src_port, Some(20_099));
}

// ---------------------------------------------------------------------------
// T6: Hostile-Review Regression Suite (P1 targeted failback fan-out, sweeper
//     reverse-materialized protection + #16043 + #19065 + fabric_ingress,
//     export standby exclusion + #16584 shared_tail attribution, policy-delete
//     RT_FLOW gating, replica_fenced Worker(w) release, rollback vs release)
// ---------------------------------------------------------------------------

#[test]
fn t6_hostile_review_invariants_18792() {
    let forwarding = snat_and_nat64_forwarding();
    let snat_alloc = forwarding.source_nat_rules[0].pool_allocator.clone();
    let (coordinator, queues, event_rx) = make_coordinator(2, forwarding);
    let t0 = crate::afxdp::neighbor::monotonic_nanos();
    let timeout_ns = 60 * SEC;

    // Put both RGs on standby initially.
    coordinator
        .update_ha_state(&[
            HAGroupStatus {
                rg_id: 1,
                active: false,
                ..HAGroupStatus::default()
            },
            HAGroupStatus {
                rg_id: 2,
                active: false,
                ..HAGroupStatus::default()
            },
        ])
        .expect("standby rg1+rg2");

    // --- 1. P1 targeted fan-out for materialized failback replacement ---
    let port_old = 25_001u16;
    let port_new = 25_002u16;
    let orig = synced_tcp_entry(46_001, 443, 1, Some(port_old), 0x18792_E1);
    let key_fb = orig.key.clone();
    assert_eq!(
        coordinator.upsert_synced_session(orig),
        SyncedImportOutcome::Applied
    );
    // Pure standby import (`materialized_workers == 0`): ZERO UpsertSynced on both workers!
    assert!(queues[0].lock().unwrap().iter().all(|c| c.synced_upsert().is_none()));
    assert!(queues[1].lock().unwrap().iter().all(|c| c.synced_upsert().is_none()));
    // Verify #16043/#2120: standby SyncImport leaves `seen_rg_epoch == 0`.
    let snap_init = coordinator.sessions.synced.get_cloned(&key_fb).unwrap();
    assert_eq!(
        snap_init.seen_rg_epoch, 0,
        "T6 #2120: standby SyncImport must leave seen_rg_epoch == 0"
    );

    // --- 2. #16043 same-incarnation SyncImport preserves last_activity_ns & first_held_ns ---
    coordinator.sessions.synced.with_entry_mut(&key_fb, |e| {
        if let Some(e) = e {
            assert_eq!(
                e.expires_after_ns,
                1_800 * SEC,
                "#20293: established TCP synced import must stamp production 1800s timeout"
            );
            e.created_ns = t0;
            e.last_activity_ns = t0;
            e.first_held_ns = t0 + 70 * SEC;
        }
    });
    let reimport = synced_tcp_entry(46_001, 443, 1, Some(port_old), 0x18792_E1);
    assert_eq!(
        coordinator.upsert_synced_session(reimport),
        SyncedImportOutcome::Applied
    );
    let snap_reimport = coordinator.sessions.synced.get_cloned(&key_fb).unwrap();
    assert_eq!(
        snap_reimport.last_activity_ns, t0,
        "T6 #16043: same-incarnation SyncImport re-import must preserve last_activity_ns"
    );
    assert_eq!(
        snap_reimport.first_held_ns,
        t0 + 70 * SEC,
        "T6 #16043: same-incarnation SyncImport re-import must preserve first_held_ns"
    );
    assert_eq!(snap_reimport.seen_rg_epoch, 0);

    // SyncLiveness DOES refresh last_activity_ns and clears first_held_ns!
    let mut liveness = synced_tcp_entry(46_001, 443, 1, Some(port_old), 0x18792_E1);
    liveness.origin = SessionOrigin::SyncLiveness;
    assert_eq!(
        coordinator.upsert_synced_session(liveness),
        SyncedImportOutcome::Applied
    );
    let snap_live = coordinator.sessions.synced.get_cloned(&key_fb).unwrap();
    assert!(
        snap_live.last_activity_ns >= t0,
        "T6 #16880: SyncLiveness must refresh last_activity_ns"
    );
    assert_eq!(
        snap_live.first_held_ns, 0,
        "T6 #16880: SyncLiveness must clear first_held_ns"
    );

    // Now mark worker 0 (ONLY worker 0) as materialized, then import a failback replacement
    // carrying a new SNAT port & session_id: ONLY worker 0 gets targeted UpsertSynced!
    coordinator.sessions.synced.mark_materialized_worker(&key_fb, 0);
    let mut repl = synced_tcp_entry(46_001, 443, 1, Some(port_new), 0x18792_E2);
    repl.generation = 2;
    assert_eq!(
        coordinator.upsert_synced_session(repl),
        SyncedImportOutcome::Applied
    );
    assert!(
        queues[0]
            .lock()
            .unwrap()
            .iter()
            .any(|c| matches!(c, WorkerCommand::UpsertSynced(e) if e.key == key_fb && e.session_id == 0x18792_E2)),
        "T6 P1 failback: materialized worker 0 must receive targeted UpsertSynced replacement"
    );
    assert!(
        queues[1]
            .lock()
            .unwrap()
            .iter()
            .all(|c| c.synced_upsert().is_none()),
        "T6 P1 failback: un-materialized worker 1 must receive ZERO UpsertSynced"
    );
    // Clean up queues & key_fb.
    queues[0].lock().unwrap().clear();
    assert_eq!(
        coordinator.delete_synced_session(key_fb, false),
        crate::afxdp::SyncedDeleteOutcome::Applied
    );
    assert!(
        !snat_alloc.debug_is_port_occupied(0, port_old)
            && !snat_alloc.debug_is_port_occupied(0, port_new),
        "T6 P1 failback: both replaced and final SNAT ports must be free"
    );

    // --- 3. Sweeper: reverse-materialized protection + fabric_ingress skip HOLD ---
    let port_rev_mat = 25_003u16;
    let mut rev_mat_entry = synced_tcp_entry(46_003, 53, 1, Some(port_rev_mat), 0x18792_E3);
    rev_mat_entry.key.protocol = PROTO_UDP;
    rev_mat_entry.protocol = PROTO_UDP;
    let rev_mat_fwd = rev_mat_entry.key.clone();
    let rev_mat_rev = reverse_session_key(&rev_mat_fwd, rev_mat_entry.decision.nat);
    assert_eq!(
        coordinator.upsert_synced_session(rev_mat_entry),
        SyncedImportOutcome::Applied
    );
    coordinator.sessions.synced.with_entry_mut(&rev_mat_fwd, |e| {
        if let Some(e) = e {
            assert_eq!(
                e.expires_after_ns, timeout_ns,
                "#20293: reverse-materialized UDP import must stamp production 60s timeout"
            );
            e.created_ns = t0;
            e.last_activity_ns = t0;
            e.first_held_ns = t0 + 10 * SEC;
            e.materialized_workers = 0;
        }
    });
    // Mark ONLY the reverse companion materialized on worker 1!
    coordinator
        .sessions
        .synced
        .mark_materialized_worker(&rev_mat_rev, 1);
    let rep_rev_mat = coordinator.sweep_shared_sessions_once_at(t0 + 400 * SEC);
    assert_eq!(
        rep_rev_mat.skipped_materialized, 1,
        "T6 sweeper: pair with materialized reverse companion must be skipped"
    );
    assert!(
        coordinator.synced_session_contains(&rev_mat_fwd)
            && coordinator.synced_session_contains(&rev_mat_rev),
        "T6 sweeper: both forward and materialized reverse must survive"
    );
    assert_eq!(
        coordinator.delete_synced_session(rev_mat_fwd, false),
        crate::afxdp::SyncedDeleteOutcome::Applied
    );

    // Peer-synced fabric_ingress skips HOLD and reaps silently in 1 window.
    let port_fab = 25_004u16;
    let mut fab_entry = synced_tcp_entry(46_004, 53, 1, Some(port_fab), 0x18792_E4);
    fab_entry.key.protocol = PROTO_UDP;
    fab_entry.protocol = PROTO_UDP;
    fab_entry.metadata.fabric_ingress = true;
    let fab_key = fab_entry.key.clone();
    assert_eq!(
        coordinator.upsert_synced_session(fab_entry),
        SyncedImportOutcome::Applied
    );
    coordinator.sessions.synced.with_entry_mut(&fab_key, |e| {
        if let Some(e) = e {
            assert_eq!(
                e.expires_after_ns, timeout_ns,
                "#20293: fabric_ingress UDP import must stamp production 60s timeout"
            );
            e.created_ns = t0;
            e.last_activity_ns = t0;
        }
    });
    let rep_fab = coordinator.sweep_shared_sessions_once_at(t0 + 70 * SEC);
    assert_eq!(
        rep_fab.reaped_stale_synced, 1,
        "T6 sweeper: peer-synced fabric_ingress must skip HOLD and reap silently"
    );
    assert!(!coordinator.synced_session_contains(&fab_key));
    assert_eq!(count_event_frames(&event_rx), (0, 0, vec![]));

    // --- 4. Policy delete on STANDBY emits 0 RT_FLOW closes ---
    let port_pol_sb = 25_005u16;
    let mut pol_sb = synced_tcp_entry(46_005, 443, 1, Some(port_pol_sb), 0x18792_E5);
    pol_sb.metadata.policy_id = 88;
    let pol_sb_key = pol_sb.key.clone();
    let pol_sb_rev = reverse_session_key(&pol_sb_key, pol_sb.decision.nat);
    assert_eq!(
        coordinator.upsert_synced_session(pol_sb),
        SyncedImportOutcome::Applied
    );
    assert_eq!(
        coordinator.session_domain().remove_shared_policy_item_with_worker_applied(
            &pol_sb_key,
            0x18792_E5,
            0x18792_E5,
            Some(&pol_sb_rev),
            false,
            false,
        ),
        crate::afxdp::SyncedDeleteOutcome::Applied
    );
    assert!(
        !snat_alloc.debug_is_port_occupied(0, port_pol_sb),
        "T6 policy-delete standby: must release SharedAuthority NAT"
    );
    assert_eq!(
        count_event_frames(&event_rx),
        (0, 0, vec![]),
        "T6 policy-delete standby: must emit ZERO RT_FLOW closes while RG is inactive"
    );

    // --- 5. Activate RG1 ONLY (keep RG2 standby!) ---
    coordinator
        .update_ha_state(&[
            HAGroupStatus {
                rg_id: 1,
                active: true,
                watchdog_timestamp: t0 / SEC + 10_000,
                ..HAGroupStatus::default()
            },
            HAGroupStatus {
                rg_id: 2,
                active: false,
                ..HAGroupStatus::default()
            },
        ])
        .expect("activate rg1 only");

    // Policy delete with worker_applied == true emits 0 coordinator RT_FLOW closes (no double-emit!).
    let port_pol_wa = 25_006u16;
    let mut pol_wa = synced_tcp_entry(46_006, 443, 1, Some(port_pol_wa), 0x18792_E6);
    pol_wa.metadata.policy_id = 88;
    let pol_wa_key = pol_wa.key.clone();
    let pol_wa_rev = reverse_session_key(&pol_wa_key, pol_wa.decision.nat);
    assert_eq!(
        coordinator.upsert_synced_session(pol_wa),
        SyncedImportOutcome::Applied
    );
    assert_eq!(
        coordinator.session_domain().remove_shared_policy_item_with_worker_applied(
            &pol_wa_key,
            0x18792_E6,
            0x18792_E6,
            Some(&pol_wa_rev),
            false,
            true,
        ),
        crate::afxdp::SyncedDeleteOutcome::Applied
    );
    assert!(!snat_alloc.debug_is_port_occupied(0, port_pol_wa));
    assert_eq!(
        count_event_frames(&event_rx),
        (0, 0, vec![]),
        "T6 policy-delete worker_applied=true: must NOT double-emit RT_FLOW close"
    );

    // #19065: unowned_local_authority (`ForwardFlow`, `first_held_ns == 0`, `seen_rg_epoch == 0`)
    // on active RG1 MUST AGE in 1 timeout window (NOT SELF-HEAL to 2x!).
    let port_unowned_19065 = 25_007u16;
    let mut unowned_19065 =
        synced_tcp_entry(46_007, 53, 1, Some(port_unowned_19065), 0x18792_E7);
    unowned_19065.key.protocol = PROTO_UDP;
    unowned_19065.protocol = PROTO_UDP;
    unowned_19065.origin = SessionOrigin::ForwardFlow;
    unowned_19065.created_ns = t0;
    unowned_19065.last_activity_ns = t0;
    unowned_19065.first_held_ns = 0;
    // #20293: leave expires_after_ns = 0 so sweeper derives production UDP timeout.
    unowned_19065.expires_after_ns = 0;
    unowned_19065.seen_rg_epoch = 0; // Deliberately stale vs rg_epochs[1]!
    let unowned_19065_key = unowned_19065.key.clone();
    publish_shared_session(
        &coordinator.sessions.synced,
        &coordinator.sessions.nat,
        &coordinator.sessions.forward_wire,
        &coordinator.sessions.owner_rg_indexes,
        &unowned_19065,
    );
    {
        let _shard = coordinator.sessions.synced.lock_shard_for(&unowned_19065_key);
        coordinator
            .sessions
            .owner_rg_indexes
            .unowned_local_authority
            .mark_key_under_shared_lock(&unowned_19065_key);
    }
    let rep_19065 = coordinator.sweep_shared_sessions_once_at(t0 + 70 * SEC);
    assert_eq!(
        (rep_19065.self_healed, rep_19065.aged),
        (0, 1),
        "T6 #19065: unowned ForwardFlow row must AGE in 1 window without SELF-HEAL"
    );
    let _ = count_event_frames(&event_rx);

    // --- 6. export_owner_rg_sessions: standby RG2 excluded + shared_tail-only #16584 attribution ---
    let exp_rg1 = synced_tcp_entry(46_011, 443, 1, Some(25_011), 0x18792_E8);
    let exp_rg2 = synced_tcp_entry(46_012, 443, 2, Some(25_012), 0x18792_E9);
    let exp_rg1_key = exp_rg1.key.clone();
    let exp_rg2_key = exp_rg2.key.clone();
    assert_eq!(
        coordinator.upsert_synced_session(exp_rg1),
        SyncedImportOutcome::Applied
    );
    assert_eq!(
        coordinator.upsert_synced_session(exp_rg2),
        SyncedImportOutcome::Applied
    );
    let wait = coordinator
        .kick_owner_rg_export_unpaged(&[1, 2], 100)
        .expect("T6 export kick");
    for rec in coordinator.workers.records().values() {
        let mut q = rec.handle.commands.lock().unwrap();
        while let Some(cmd) = q.pop_front() {
            if let WorkerCommand::ExportOwnerRGSessions { sequence, .. } = cmd {
                rec.handle
                    .session_export_ack
                    .store(sequence, Ordering::Release);
            }
        }
    }
    let (exported, _more, contributed) = wait
        .wait_and_collect_attributed()
        .expect("T6 export collect_attributed");
    assert!(
        exported.iter().any(|d| d.src_port == exp_rg1_key.src_port),
        "T6 export: active RG1 un-materialized row must be exported"
    );
    assert!(
        !exported.iter().any(|d| d.src_port == exp_rg2_key.src_port),
        "T6 export: inactive/standby RG2 row must NOT be leaked via shared_tail"
    );
    assert!(
        !contributed.is_empty(),
        "T6 #16584: shared_tail-only export page must attribute to export_worker_ids so LossResync arms on write failure"
    );
    assert_eq!(
        coordinator.delete_synced_session(exp_rg1_key, false),
        crate::afxdp::SyncedDeleteOutcome::Applied
    );
    assert_eq!(
        coordinator.delete_synced_session(exp_rg2_key, false),
        crate::afxdp::SyncedDeleteOutcome::Applied
    );

    // --- 7. replica_fenced expiry releases NatHolder::Worker(0) ---
    let port_rf = 25_013u16;
    let rf_old = synced_tcp_entry(46_013, 443, 1, Some(port_rf), 0x18792_EA);
    let rf_key = rf_old.key.clone();
    let rf_nat = rf_old.decision.nat;
    assert_eq!(
        coordinator.upsert_synced_session(rf_old.clone()),
        SyncedImportOutcome::Applied
    );
    assert!(
        crate::nat::reserve_synced_source_nat_allocation_for_worker_preserving_persistent_hold(
            &coordinator.forwarding.iface_nat_allocators,
            &coordinator.forwarding.source_nat_rules,
            &rf_key,
            rf_nat,
            false,
            crate::afxdp::session_glue::synced_source_nat_zone_pair(
                &coordinator.forwarding,
                &rf_old.metadata,
            ),
            t0,
            0,
            crate::nat::SyncedSourceNatDomains::default(),
        )
    );
    // Publish a newer incarnation under the same key in shared_sessions so
    // worker 0's expired row (session_id 0x18792_EA) is replica_fenced!
    let mut rf_new = synced_tcp_entry(46_013, 443, 1, Some(port_rf), 0x18792_EB);
    rf_new.generation = 2;
    publish_shared_session(
        &coordinator.sessions.synced,
        &coordinator.sessions.nat,
        &coordinator.sessions.forward_wire,
        &coordinator.sessions.owner_rg_indexes,
        &rf_new,
    );
    let expired = crate::session::ExpiredSession {
        key: rf_key.clone(),
        decision: rf_old.decision,
        metadata: rf_old.metadata.clone(),
        origin: SessionOrigin::SyncImport,
        session_id: 0x18792_EA,
        close_class: 0,
        install_epoch: 0,
        overflow_close: None,
        persistent_lease_hold: None,
    };
    let mut empty_bindings = Vec::new();
    let _ = crate::afxdp::worker::reap_expired_sessions(
        &mut empty_bindings,
        &[expired],
        &coordinator.forwarding,
        SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        t0 + 100 * SEC,
        0,
        &coordinator.sessions.synced,
        &coordinator.sessions.owner_rg_indexes,
    );
    let rf_flow = SourceNatFlowKey {
        protocol: PROTO_TCP,
        src_ip: rf_key.src_ip,
        dst_ip: rf_key.dst_ip,
        src_port: rf_key.src_port,
        dst_port: rf_key.dst_port,
        routing_scope: 0,
    };
    assert_eq!(
        snat_alloc.holder_mask_for_flow(&rf_flow),
        Some(0),
        "T6 replica_fenced: Worker(0) holder bit must be cleared instead of leaking"
    );
    assert_eq!(
        snat_alloc.shared_held_for_flow(&rf_flow),
        Some(true),
        "T6 replica_fenced: SharedAuthority must remain held until shared row retires"
    );
    assert_eq!(
        coordinator.delete_synced_session(rf_key, false),
        crate::afxdp::SyncedDeleteOutcome::Applied
    );
    assert!(
        !snat_alloc.debug_is_port_occupied(0, port_rf),
        "T6 replica_fenced: once SharedAuthority drops, port must free cleanly (zero worker-bit leak)"
    );

    // --- 8. Rollback (not release) on SharedAuthority leaves port unquarantined ---
    let port_rb = 25_014u16;
    let rb_entry = synced_tcp_entry(46_014, 443, 1, Some(port_rb), 0x18792_EC);
    let rb_key = rb_entry.key.clone();
    let rb_nat = rb_entry.decision.nat;
    let zones = crate::afxdp::session_glue::synced_source_nat_zone_pair(
        &coordinator.forwarding,
        &rb_entry.metadata,
    );
    assert!(
        crate::nat::reserve_synced_source_nat_allocation_shared_authority_preserving_persistent_hold(
            &coordinator.forwarding.iface_nat_allocators,
            &coordinator.forwarding.source_nat_rules,
            &rb_key,
            rb_nat,
            false,
            zones,
            t0,
            crate::nat::SyncedSourceNatDomains::default(),
        )
    );
    assert!(
        crate::nat::rollback_synced_source_nat_allocation_shared_authority_preserving_persistent_hold(
            &coordinator.forwarding.iface_nat_allocators,
            &coordinator.forwarding.source_nat_rules,
            &rb_key,
            rb_nat,
            false,
            t0,
        )
    );
    assert!(
        !snat_alloc.debug_is_port_occupied(0, port_rb),
        "T6 rollback: rolled-back SharedAuthority port must be immediately free"
    );
    // An unrelated flow at the SAME `t0` can immediately claim the rolled-back port (no quarantine!).
    let mut rb_other = rb_key.clone();
    rb_other.src_port = 46_015;
    assert!(
        crate::nat::reserve_synced_source_nat_allocation_shared_authority_preserving_persistent_hold(
            &coordinator.forwarding.iface_nat_allocators,
            &coordinator.forwarding.source_nat_rules,
            &rb_other,
            rb_nat,
            false,
            zones,
            t0,
            crate::nat::SyncedSourceNatDomains::default(),
        ),
        "T6 rollback: rolled-back port must be immediately reusable at same now_ns (unquarantined)"
    );
    assert!(
        crate::nat::rollback_synced_source_nat_allocation_shared_authority_preserving_persistent_hold(
            &coordinator.forwarding.iface_nat_allocators,
            &coordinator.forwarding.source_nat_rules,
            &rb_other,
            rb_nat,
            false,
            t0,
        )
    );
}

// ---------------------------------------------------------------------------
// T7: #18792 Phase 2 — Primary P2 lazy fan-out elimination, reverse-only
// HandshakeRelay + HA Update forwarding, reverse-only ct_slice keep-alive,
// targeted DeleteLocalSibling, and ABA-safe materialized_workers clearing
// ---------------------------------------------------------------------------

#[test]
fn t7_phase2_primary_lazy_split_rss_and_aba_18792() {
    let forwarding = snat_and_nat64_forwarding();
    let (coordinator, queues, _event_rx) = make_coordinator(6, forwarding);
    set_rgs(&coordinator, true, true);
    for q in &queues {
        q.lock().expect("q").clear();
    }
    let t0 = 500 * SEC;

    // --- Part A: Zero P2 UpsertSynced on SharedPromote + reverse_synth,
    // and targeted DeleteLocalSibling on Close (0 sibling locks for single-worker) ---
    let snat_port_a = 26_100u16;
    let entry_a = synced_tcp_entry(47_100, 443, 1, Some(snat_port_a), 0x18792_7001);
    let key_a = entry_a.key.clone();
    assert_eq!(
        coordinator.upsert_synced_session(entry_a.clone()),
        SyncedImportOutcome::Applied
    );
    let mut w0 = SessionTable::new();
    w0.set_session_id_namespace(0, 0);
    let resolved_a = resolve_packet_on_worker(&coordinator, &queues, 0, &mut w0, &key_a, t0, false)
        .expect("T7 Part A: W0 lazy materialize + promote");
    assert_eq!(
        resolved_a.decision.resolution.disposition,
        ForwardingDisposition::ForwardCandidate
    );
    for (w, q) in queues.iter().enumerate() {
        let cmds = q.lock().expect("q");
        assert!(
            cmds.iter().all(|c| c.synced_upsert().is_none()),
            "T7 Part A: SharedPromote must enqueue ZERO eager UpsertSynced on worker {w}, got {cmds:?}"
        );
    }
    let rev_key_a = reverse_session_key(&key_a, entry_a.decision.nat);
    let peer_queues_of_0: Vec<_> = queues[1..].iter().cloned().collect();
    let by_id = make_worker_queues_map(&queues);
    let ha_state = coordinator.ha.rg_runtime.load_full();
    let fwd_match_a = crate::session::ForwardSessionMatch {
        key: key_a.clone(),
        decision: entry_a.decision,
        metadata: entry_a.metadata.clone(),
        forwarding_generation: crate::session::ForwardingGenerationStamp::default(),
        aux: crate::session::SessionLookupAux {
            session_id: entry_a.session_id,
            ..crate::session::SessionLookupAux::unknown()
        },
        synced_synthesis: false,
    };
    let (_, rev_installed) = crate::afxdp::shared_ops::install_reverse_session_from_forward_match(
        &mut w0,
        SteeringMap::unshared_for_test(-1),
        &coordinator.sessions.synced,
        &coordinator.sessions.nat,
        &coordinator.sessions.forward_wire,
        &coordinator.sessions.owner_rg_indexes,
        &peer_queues_of_0,
        &by_id,
        &coordinator.forwarding,
        ha_state.as_ref(),
        coordinator.dynamic_neighbors_ref(),
        &rev_key_a,
        fwd_match_a,
        t0 + SEC,
        (t0 + SEC) / SEC,
        0,
        PROTO_TCP,
        crate::tcp_flags::TCP_ACK,
    );
    assert!(rev_installed, "T7 Part A: reverse_synth must install on W0");
    for (w, q) in queues.iter().enumerate() {
        let cmds = q.lock().expect("q");
        assert!(
            cmds.iter().all(|c| c.synced_upsert().is_none()),
            "T7 Part A: reverse_synth must enqueue ZERO eager UpsertSynced on worker {w}"
        );
    }
    let rev_shared_a = coordinator
        .sessions
        .synced
        .get_cloned(&rev_key_a)
        .expect("T7 Part A: reverse_synth published to shared_sessions");
    assert_eq!(
        rev_shared_a.created_ns,
        t0 + SEC,
        "T7 Part A: reverse_synth must populate created_ns via synced_lifecycle_for"
    );
    assert_ne!(
        rev_shared_a.materialized_workers & (1u128 << 0),
        0,
        "T7 Part A: reverse_synth must populate worker 0 bit in materialized_workers"
    );

    // Targeted DeleteLocalSibling: single-worker flow on W0 closes with 0 sibling commands!
    let ident_w0 = crate::afxdp::BindingIdentity {
        slot: 0,
        queue_id: 0,
        worker_id: 0,
        interface: Arc::from("reth1.0"),
        ifindex: 6,
    };
    let runtime_channel = crate::afxdp::types::RuntimeViewChannel::default();
    let runtime_view = runtime_channel.reader();
    let recent_deltas = Arc::new(std::sync::Mutex::new(VecDeque::new()));
    let by_id_map: BTreeMap<u32, Arc<crate::afxdp::WorkerCommandQueue>> = queues
        .iter()
        .enumerate()
        .map(|(i, q)| (i as u32, Arc::clone(q)))
        .collect();
    let close_delta_a = crate::session::SessionDelta {
            app_id: 0,
        provenance: crate::session::ExportProvenance::Incremental,
        kind: crate::session::SessionDeltaKind::Close,
        key: key_a.clone(),
        decision: entry_a.decision,
        metadata: entry_a.metadata.clone(),
        policy_generation: 0,
        origin: SessionOrigin::SharedPromote,
        fabric_redirect_sync: false,
        created_ns: t0,
        last_seen_ns: t0 + SEC,
        counters: crate::session::SessionCounters::default(),
        observed_tos: 0,
        observed_tcp_flags: crate::tcp_flags::TCP_FIN,
        session_id: entry_a.session_id,
        bulk_resync: false,
        is_admission: false,
        tcp_close_class: crate::session::TcpCloseClass::Closing.to_wire(),
        tcp_handshake_state: TcpHandshakeState::Established.to_wire(),
        pptp_call_ids: 0,
        purge_retirement: false,
        source_nat_static: None,
    };
    let mut wedged = false;
    let mut bulk_wedged = false;
    let _ = crate::afxdp::session_delta::flush_session_deltas(
        &ident_w0,
        None,
        SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        &[close_delta_a],
        &coordinator.sessions.synced,
        &coordinator.sessions.nat,
        &coordinator.sessions.forward_wire,
        &coordinator.sessions.owner_rg_indexes,
        &recent_deltas,
        &peer_queues_of_0,
        &by_id_map,
        &None,
        &coordinator.forwarding,
        &runtime_view,
        &mut wedged,
        &mut bulk_wedged,
        None,
    );
    for (w, q) in queues.iter().enumerate() {
        assert!(
            q.lock().expect("q").is_empty(),
            "T7 Part A: single-worker Close must enqueue ZERO DeleteLocalSibling on worker {w}"
        );
    }
    assert!(
        coordinator.sessions.synced.get_cloned(&key_a).is_none(),
        "T7 Part A: single-worker Close must remove shared forward row"
    );

    // Seat 2 B1: end-to-end single-worker expiry (`reap_expired_sessions` clears W0's own bit
    // -> `combined == 0` BEFORE `flush_session_deltas`) MUST STILL enqueue ZERO DeleteLocalSibling!
    let mut exp_fwd = synced_tcp_entry(47_105, 443, 1, Some(26_105), 0x18792_7005);
    exp_fwd.origin = SessionOrigin::ForwardFlow;
    exp_fwd.materialized_workers = 1u128 << 0;
    let exp_key = exp_fwd.key.clone();
    let exp_rev_key = reverse_session_key(&exp_key, exp_fwd.decision.nat);
    let mut exp_rev = exp_fwd.clone();
    exp_rev.key = exp_rev_key.clone();
    exp_rev.metadata.is_reverse = true;
    exp_rev.decision.nat = exp_fwd.decision.nat.reverse(
        exp_key.src_ip,
        exp_key.dst_ip,
        exp_key.src_port,
        exp_key.dst_port,
    );
    exp_rev.materialized_workers = 1u128 << 0;
    publish_shared_session(
        &coordinator.sessions.synced,
        &coordinator.sessions.nat,
        &coordinator.sessions.forward_wire,
        &coordinator.sessions.owner_rg_indexes,
        &exp_fwd,
    );
    publish_shared_session(
        &coordinator.sessions.synced,
        &coordinator.sessions.nat,
        &coordinator.sessions.forward_wire,
        &coordinator.sessions.owner_rg_indexes,
        &exp_rev,
    );
    let mut empty_bindings_t7 = Vec::new();
    let _ = crate::afxdp::worker::reap_expired_sessions(
        &mut empty_bindings_t7,
        &[
            crate::session::ExpiredSession {
                key: exp_key.clone(),
                decision: exp_fwd.decision,
                metadata: exp_fwd.metadata.clone(),
                origin: SessionOrigin::ForwardFlow,
                session_id: exp_fwd.session_id,
                close_class: 0,
                install_epoch: 0,
                overflow_close: None,
                persistent_lease_hold: None,
            },
            crate::session::ExpiredSession {
                key: exp_rev_key.clone(),
                decision: exp_rev.decision,
                metadata: exp_rev.metadata.clone(),
                origin: SessionOrigin::ReverseFlow,
                session_id: exp_rev.session_id,
                close_class: 0,
                install_epoch: 0,
                overflow_close: None,
                persistent_lease_hold: None,
            },
        ],
        &coordinator.forwarding,
        SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        t0 + 200 * SEC,
        0,
        &coordinator.sessions.synced,
        &coordinator.sessions.owner_rg_indexes,
    );
    assert_eq!(
        coordinator
            .sessions
            .synced
            .with_entry(&exp_key, |e| e.map(|e| e.materialized_workers)),
        Some(0),
        "premise (Seat 2 B1): reap_expired_sessions cleared W0's bit before Close flush"
    );
    let exp_close_delta = crate::session::SessionDelta {
            app_id: 0,
        provenance: crate::session::ExportProvenance::Incremental,
        kind: crate::session::SessionDeltaKind::Close,
        key: exp_key.clone(),
        decision: exp_fwd.decision,
        metadata: exp_fwd.metadata.clone(),
        policy_generation: 0,
        origin: SessionOrigin::ForwardFlow,
        fabric_redirect_sync: false,
        created_ns: t0,
        last_seen_ns: t0 + SEC,
        counters: crate::session::SessionCounters::default(),
        observed_tos: 0,
        observed_tcp_flags: 0,
        session_id: exp_fwd.session_id,
        bulk_resync: false,
        is_admission: false,
        tcp_close_class: 0,
        tcp_handshake_state: TcpHandshakeState::Established.to_wire(),
        pptp_call_ids: 0,
        purge_retirement: false,
        source_nat_static: None,
    };
    let _ = crate::afxdp::session_delta::flush_session_deltas(
        &ident_w0,
        None,
        SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        &[exp_close_delta],
        &coordinator.sessions.synced,
        &coordinator.sessions.nat,
        &coordinator.sessions.forward_wire,
        &coordinator.sessions.owner_rg_indexes,
        &recent_deltas,
        &peer_queues_of_0,
        &by_id_map,
        &None,
        &coordinator.forwarding,
        &runtime_view,
        &mut wedged,
        &mut bulk_wedged,
        None,
    );
    assert!(coordinator.sessions.synced.get_cloned(&exp_key).is_none());
    for (w, q) in queues.iter().enumerate() {
        assert!(
            q.lock().expect("q").is_empty(),
            "T7 Part A (Seat 2 B1): single-worker reap->flush Close must enqueue ZERO DeleteLocalSibling on worker {w}"
        );
    }

    // Split-RSS flow materialized on W0 + W2: Close on W0 must target ONLY W2!
    let mut split_close_fwd = synced_tcp_entry(47_101, 443, 1, Some(26_101), 0x18792_7002);
    split_close_fwd.origin = SessionOrigin::ForwardFlow;
    split_close_fwd.materialized_workers = 1u128 << 0;
    let split_close_key = split_close_fwd.key.clone();
    let split_close_rev_key =
        reverse_session_key(&split_close_key, split_close_fwd.decision.nat);
    let mut split_close_rev = split_close_fwd.clone();
    split_close_rev.key = split_close_rev_key.clone();
    split_close_rev.metadata.is_reverse = true;
    split_close_rev.decision.nat = split_close_fwd.decision.nat.reverse(
        split_close_key.src_ip,
        split_close_key.dst_ip,
        split_close_key.src_port,
        split_close_key.dst_port,
    );
    split_close_rev.materialized_workers = (1u128 << 0) | (1u128 << 2);
    publish_shared_session(
        &coordinator.sessions.synced,
        &coordinator.sessions.nat,
        &coordinator.sessions.forward_wire,
        &coordinator.sessions.owner_rg_indexes,
        &split_close_fwd,
    );
    publish_shared_session(
        &coordinator.sessions.synced,
        &coordinator.sessions.nat,
        &coordinator.sessions.forward_wire,
        &coordinator.sessions.owner_rg_indexes,
        &split_close_rev,
    );
    let close_delta_split = crate::session::SessionDelta {
            app_id: 0,
        provenance: crate::session::ExportProvenance::Incremental,
        kind: crate::session::SessionDeltaKind::Close,
        key: split_close_key.clone(),
        decision: split_close_fwd.decision,
        metadata: split_close_fwd.metadata.clone(),
        policy_generation: 0,
        origin: SessionOrigin::ForwardFlow,
        fabric_redirect_sync: false,
        created_ns: t0,
        last_seen_ns: t0 + SEC,
        counters: crate::session::SessionCounters::default(),
        observed_tos: 0,
        observed_tcp_flags: crate::tcp_flags::TCP_FIN,
        session_id: split_close_fwd.session_id,
        bulk_resync: false,
        is_admission: false,
        tcp_close_class: crate::session::TcpCloseClass::Closing.to_wire(),
        tcp_handshake_state: TcpHandshakeState::Established.to_wire(),
        pptp_call_ids: 0,
        purge_retirement: false,
        source_nat_static: None,
    };
    let _ = crate::afxdp::session_delta::flush_session_deltas(
        &ident_w0,
        None,
        SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        &[close_delta_split],
        &coordinator.sessions.synced,
        &coordinator.sessions.nat,
        &coordinator.sessions.forward_wire,
        &coordinator.sessions.owner_rg_indexes,
        &recent_deltas,
        &peer_queues_of_0,
        &by_id_map,
        &None,
        &coordinator.forwarding,
        &runtime_view,
        &mut wedged,
        &mut bulk_wedged,
        None,
    );
    for (w, q) in queues.iter().enumerate() {
        let cmds = q.lock().expect("q");
        if w == 2 {
            assert_eq!(
                cmds.len(),
                2,
                "T7 Part A: materialized sibling W2 must receive forward+reverse DeleteLocalSibling"
            );
            assert!(cmds.iter().all(|c| matches!(c, WorkerCommand::DeleteLocalSibling(_))));
        } else {
            assert!(
                cmds.is_empty(),
                "T7 Part A: un-materialized worker {w} must receive ZERO DeleteLocalSibling, got {cmds:?}"
            );
        }
    }
    queues[2].lock().expect("q").clear();

    // --- Part B: Split-RSS TCP handshake & close across W0 (forward) + W1 (reverse-only) ---
    let _ct_guard = crate::afxdp::bpf_map::take_conntrack_publish_guard();
    crate::afxdp::bpf_map::clear_conntrack_rows_for_test();
    let mut table_w0 = SessionTable::new();
    table_w0.set_session_id_namespace(0, 0);
    let mut table_w1 = SessionTable::new();
    table_w1.set_session_id_namespace(0, 1);

    let mut tcp_fwd = test_key();
    tcp_fwd.protocol = PROTO_TCP;
    tcp_fwd.src_port = 47_200;
    tcp_fwd.dst_port = 443;
    let mut tcp_dec = test_decision();
    tcp_dec.nat.rewrite_src = Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)));
    tcp_dec.nat.rewrite_src_port = Some(26_200);
    let tcp_rev = reverse_session_key(&tcp_fwd, tcp_dec.nat);
    let mut tcp_rev_dec = tcp_dec;
    tcp_rev_dec.nat = tcp_dec.nat.reverse(
        tcp_fwd.src_ip,
        tcp_fwd.dst_ip,
        tcp_fwd.src_port,
        tcp_fwd.dst_port,
    );
    let mut tcp_fwd_meta = test_metadata();
    tcp_fwd_meta.owner_rg_id = 1;
    let mut tcp_rev_meta = tcp_fwd_meta.clone();
    tcp_rev_meta.is_reverse = true;
    std::mem::swap(&mut tcp_rev_meta.ingress_zone, &mut tcp_rev_meta.egress_zone);

    const CLIENT_ISN: u32 = 10_000;
    const SERVER_ISN: u32 = 50_000;
    assert!(table_w0.install_with_protocol_with_origin(
        tcp_fwd.clone(),
        tcp_dec,
        tcp_fwd_meta.clone(),
        SessionOrigin::ForwardFlow,
        t0,
        PROTO_TCP,
        crate::tcp_flags::TCP_SYN,
    ));
    let tcp_sid = table_w0.session_id_for(&tcp_fwd);
    assert_ne!(tcp_sid, 0);
    table_w0.seed_tcp_isn(&tcp_fwd, CLIENT_ISN, 0, crate::tcp_flags::TCP_SYN);
    assert!(
        table_w0.install_with_protocol_with_origin_and_source_nat_with_session_id(
            tcp_rev.clone(),
            tcp_rev_dec,
            tcp_rev_meta.clone(),
            SessionOrigin::ReverseFlow,
            t0,
            PROTO_TCP,
            crate::tcp_flags::TCP_SYN,
            None,
            tcp_sid,
        )
    );
    let _ = table_w0.drain_deltas(64);
    let opening_secs = table_w0.timeout_secs_for(&tcp_fwd);
    let established_secs =
        (crate::session::SessionTimeouts::default().tcp_established_ns / SEC) as u32;
    assert_eq!(
        crate::afxdp::bpf_map::publish_bpf_conntrack_entry(
            crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD,
            -1,
            &tcp_fwd,
            tcp_dec,
            &tcp_fwd_meta,
            0,
            0,
            tcp_sid,
            opening_secs,
            SessionOrigin::ForwardFlow,
            crate::afxdp::bpf_map::SESS_STATE_SYN_SENT,
        ),
        crate::afxdp::bpf_map::ConntrackPublishResult::Written
    );

    // W1 lazily materializes ONLY the reverse row (NO forward row on W1!).
    assert!(table_w1.upsert_synced_with_origin(
        crate::session::SessionInstall {
            key: tcp_rev.clone(),
            decision: tcp_rev_dec,
            metadata: tcp_rev_meta.clone(),
            source_nat_static: None,
            origin: SessionOrigin::WorkerLocalImport,
            now_ns: t0 + 1_000_000,
            protocol: PROTO_TCP,
            tcp_flags: crate::tcp_flags::TCP_SYN,
            generation: 0,
            session_id: tcp_sid,
            tcp_close_class: 0,
            tcp_handshake_state: TcpHandshakeState::Opening.to_wire(),
            persistent_lease_hold: None,
            fwd_packets: 0,
            rev_packets: 0,
        },
        false,
    ));
    assert!(table_w1.probe_with_origin(&tcp_fwd).is_none());

    // Server SYN-ACK hits W1 reverse-only -> HandshakePending + Promoted relay to W0.
    let syn_ack_flags = crate::tcp_flags::TCP_SYN | crate::tcp_flags::TCP_ACK;
    assert!(
        table_w1
            .lookup_with_origin_with_ack(
                &tcp_rev,
                t0 + 2_000_000,
                syn_ack_flags,
                0,
                Some(CLIENT_ISN + 1)
            )
            .is_some()
    );
    table_w1.note_tcp_seq_scaled(
        &tcp_rev,
        SERVER_ISN,
        CLIENT_ISN + 1,
        65535,
        None,
        0,
        syn_ack_flags,
        0,
    );
    let mut relays = Vec::new();
    table_w1.drain_handshake_relays_into(&mut relays);
    assert_eq!(relays.len(), 1, "T7 Part B: W1 SYN-ACK must emit Promoted relay");
    assert_eq!(relays[0].stage, crate::session::HandshakeRelayStage::Promoted);
    assert_eq!(relays[0].reverse_key, tcp_rev);
    assert_eq!(relays[0].target_worker, Some(0));
    assert!(!relays[0].emit_ha_update);

    // W0 applies Promoted relay, then receives client ACK -> Established + Completed relay.
    assert!(table_w0.apply_handshake_relay(&relays[0], t0 + 3_000_000));
    assert!(
        table_w0
            .lookup_with_origin_with_ack(
                &tcp_fwd,
                t0 + 4_000_000,
                crate::tcp_flags::TCP_ACK,
                0,
                Some(SERVER_ISN + 1)
            )
            .is_some()
    );
    assert_eq!(
        table_w0.handshake_state_wire_for(&tcp_fwd),
        TcpHandshakeState::Established.to_wire()
    );
    let _ = table_w0.drain_deltas(64);
    relays.clear();
    table_w0.drain_handshake_relays_into(&mut relays);
    assert_eq!(relays.len(), 1, "T7 Part B: W0 ACK must emit Completed relay");
    assert_eq!(relays[0].stage, crate::session::HandshakeRelayStage::Completed);
    assert_eq!(relays[0].reverse_key, tcp_rev);
    assert!(!relays[0].emit_ha_update);

    // W1 (reverse-only!) dispatches Completed relay -> reverse upgrades to 1800s Established
    // AND conntrack mirror restamps to 1800s / SESS_STATE_ESTABLISHED via reverse_key fallback!
    let w1_cmd_q = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    w1_cmd_q
        .lock()
        .expect("w1_cmd_q")
        .push_back(WorkerCommand::HandshakeRelay(relays[0].clone()));
    let mut w1_scratch = VecDeque::new();
    let _ = crate::afxdp::session_glue::apply_worker_commands(
        &w1_cmd_q,
        &mut table_w1,
        SteeringMap::unshared_for_test(-1),
        crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD,
        -1,
        &coordinator.forwarding,
        ha_state.as_ref(),
        coordinator.dynamic_neighbors_ref(),
        1,
        &mut w1_scratch,
    );
    assert!(table_w1.probe_with_origin(&tcp_fwd).is_none());
    assert_eq!(
        table_w1.handshake_state_wire_for(&tcp_rev),
        TcpHandshakeState::Established.to_wire(),
        "T7 Part B: reverse-only W1 must upgrade to Established on Completed relay"
    );
    assert_eq!(
        table_w1.timeout_secs_for(&tcp_rev),
        established_secs,
        "T7 Part B: reverse-only W1 must move to 1800s established timeout"
    );
    let ct_after = crate::afxdp::bpf_map::conntrack_row_for_test(&tcp_fwd)
        .expect("conntrack row present");
    assert_eq!(ct_after.timeout_secs, established_secs);
    assert_eq!(ct_after.state, crate::afxdp::bpf_map::SESS_STATE_ESTABLISHED);

    // Server RST hits W1 (reverse-only!) -> W1 queues Closed relay with emit_ha_update = true
    // and emits 0 HA deltas itself; W0 applies Closed relay -> Closing (30s, #18537 preserved)
    // AND emits 1 HA Update delta with zero relay loops!
    let _ = table_w1.drain_deltas(64);
    assert!(
        table_w1
            .lookup_with_origin_with_ack(
                &tcp_rev,
                t0 + 6_000_000,
                crate::tcp_flags::TCP_RST,
                0,
                None
            )
            .is_some()
    );
    assert!(
        table_w1.drain_deltas(64).is_empty(),
        "T7 Part B: reverse-only W1 has no local forward row so emits 0 HA Updates directly"
    );
    relays.clear();
    table_w1.drain_handshake_relays_into(&mut relays);
    assert_eq!(relays.len(), 1, "T7 Part B: reverse-only W1 RST must queue Closed relay");
    assert_eq!(relays[0].stage, crate::session::HandshakeRelayStage::Closed);
    assert_eq!(relays[0].reverse_key, tcp_rev);
    assert_ne!(relays[0].close_bits & crate::session::RELAY_CLOSE_RESET, 0);
    assert!(
        relays[0].emit_ha_update,
        "T7 Part B: reverse-only Closed relay must set emit_ha_update = true"
    );
    assert!(table_w0.apply_handshake_relay(&relays[0], t0 + 7_000_000));
    assert_eq!(
        table_w0.close_class_wire_for(&tcp_fwd),
        crate::session::TcpCloseClass::Closing.to_wire(),
        "T7 Part B (#18537): W0 must move to refreshable Closing (not Reset) on relayed RST"
    );
    let w0_ha_updates = table_w0.drain_deltas(64);
    assert_eq!(
        w0_ha_updates.len(),
        1,
        "T7 Part B: author worker W0 must emit exactly 1 HA Update on emit_ha_update relay"
    );
    assert_eq!(w0_ha_updates[0].kind, crate::session::SessionDeltaKind::Update);
    assert_eq!(w0_ha_updates[0].key, tcp_fwd);
    assert_eq!(w0_ha_updates[0].session_id, tcp_sid);
    assert_eq!(
        w0_ha_updates[0].tcp_close_class,
        crate::session::TcpCloseClass::Closing.to_wire()
    );
    assert!(
        !table_w0.has_pending_handshake_relays(),
        "T7 Part B: author-worker HA Update emission must NOT re-queue a relay (zero loops)"
    );

    // Reverse-only NonTcpPromoted relay + reverse-only Closed receiver & negative controls.
    const APP_TIMEOUT_SECS: u32 = 3_600;
    const APP_TIMEOUT_NS: u64 = (APP_TIMEOUT_SECS as u64) * SEC;
    let mut udp_fwd = test_key();
    udp_fwd.protocol = PROTO_UDP;
    udp_fwd.src_port = 47_250;
    udp_fwd.dst_port = 5353;
    let udp_rev = reverse_session_key(&udp_fwd, NatDecision::default());
    let udp_sid = (0u64 << 48) | 0x7250;
    let mut table_w2 = SessionTable::new();
    table_w2.set_session_id_namespace(0, 2);
    let mut udp_rev_meta_w2 = tcp_rev_meta.clone();
    udp_rev_meta_w2.inactivity_timeout_ns = Some(APP_TIMEOUT_NS);
    assert!(
        table_w2.install_with_protocol_with_origin_and_source_nat_with_session_id(
            udp_rev.clone(),
            test_decision(),
            udp_rev_meta_w2,
            SessionOrigin::ReverseFlow,
            t0,
            PROTO_UDP,
            0,
            None,
            udp_sid,
        )
    );
    assert_ne!(table_w2.timeout_secs_for(&udp_rev), APP_TIMEOUT_SECS);
    assert!(table_w2.apply_handshake_relay(
        &crate::session::HandshakeRelay {
            forward_key: udp_fwd.clone(),
            reverse_key: udp_rev.clone(),
            session_id: udp_sid,
            stage: crate::session::HandshakeRelayStage::NonTcpPromoted,
            target_worker: None,
            synack_ack: None,
            server_ack_end: None,
            close_bits: 0,
            emit_ha_update: false,
        },
        t0 + SEC,
    ));
    assert_eq!(
        table_w2.timeout_secs_for(&udp_rev),
        APP_TIMEOUT_SECS,
        "T7 Part B: reverse-only NonTcpPromoted relay must promote onto app timeout"
    );

    // Seat 3 NB3: reverse-only Closed receiver + negative controls (Promoted refusal,
    // wrong session_id, mismatched reverse_key, !serves_handshake_relay idle replica).
    let mut rev_rx_fwd = test_key();
    rev_rx_fwd.protocol = PROTO_TCP;
    rev_rx_fwd.src_port = 47_260;
    rev_rx_fwd.dst_port = 443;
    let rev_rx_rev = reverse_session_key(&rev_rx_fwd, NatDecision::default());
    let rev_rx_sid = (0u64 << 48) | 0x7260;
    let mut table_rev_rx = SessionTable::new();
    table_rev_rx.set_session_id_namespace(0, 3);
    assert!(table_rev_rx.upsert_synced_with_origin(
        crate::session::SessionInstall {
            key: rev_rx_rev.clone(),
            decision: test_decision(),
            metadata: tcp_rev_meta.clone(),
            source_nat_static: None,
            origin: SessionOrigin::WorkerLocalImport,
            now_ns: t0,
            protocol: PROTO_TCP,
            tcp_flags: crate::tcp_flags::TCP_SYN,
            generation: 0,
            session_id: rev_rx_sid,
            tcp_close_class: 0,
            tcp_handshake_state: TcpHandshakeState::HandshakePending.to_wire(),
            persistent_lease_hold: None,
            fwd_packets: 0,
            rev_packets: 0,
        },
        false,
    ));
    // Idle replica (`!serves_handshake_relay()`): Closed & Completed must be refused.
    assert!(
        !table_rev_rx.apply_handshake_relay(
            &crate::session::HandshakeRelay {
                forward_key: rev_rx_fwd.clone(),
                reverse_key: rev_rx_rev.clone(),
                session_id: rev_rx_sid,
                stage: crate::session::HandshakeRelayStage::Closed,
                target_worker: None,
                synack_ack: None,
                server_ack_end: None,
                close_bits: crate::session::RELAY_CLOSE_FIN_FORWARD,
                emit_ha_update: false,
            },
            t0 + SEC,
        ),
        "T7 Part B: idle reverse-only replica (!serves_handshake_relay) must refuse Closed relay"
    );
    // Mark `served_here = true` via reverse packet hit.
    assert!(
        table_rev_rx
            .lookup_with_origin_with_ack(
                &rev_rx_rev,
                t0 + 2 * SEC,
                crate::tcp_flags::TCP_ACK,
                0,
                None
            )
            .is_some()
    );
    // Negative controls on serving reverse-only row:
    assert!(
        !table_rev_rx.apply_handshake_relay(
            &crate::session::HandshakeRelay {
                forward_key: rev_rx_fwd.clone(),
                reverse_key: rev_rx_rev.clone(),
                session_id: rev_rx_sid,
                stage: crate::session::HandshakeRelayStage::Promoted,
                target_worker: None,
                synack_ack: Some(100),
                server_ack_end: Some(200),
                close_bits: 0,
                emit_ha_update: false,
            },
            t0 + 3 * SEC,
        ),
        "T7 Part B: reverse-only must refuse Promoted relay"
    );
    assert!(
        !table_rev_rx.apply_handshake_relay(
            &crate::session::HandshakeRelay {
                forward_key: rev_rx_fwd.clone(),
                reverse_key: rev_rx_rev.clone(),
                session_id: rev_rx_sid.wrapping_add(1),
                stage: crate::session::HandshakeRelayStage::Closed,
                target_worker: None,
                synack_ack: None,
                server_ack_end: None,
                close_bits: crate::session::RELAY_CLOSE_FIN_FORWARD,
                emit_ha_update: false,
            },
            t0 + 3 * SEC,
        ),
        "T7 Part B: reverse-only must refuse wrong session_id"
    );
    let mut wrong_fwd = rev_rx_fwd.clone();
    wrong_fwd.src_port += 1;
    assert!(
        !table_rev_rx.apply_handshake_relay(
            &crate::session::HandshakeRelay {
                forward_key: wrong_fwd,
                reverse_key: rev_rx_rev.clone(),
                session_id: rev_rx_sid,
                stage: crate::session::HandshakeRelayStage::Closed,
                target_worker: None,
                synack_ack: None,
                server_ack_end: None,
                close_bits: crate::session::RELAY_CLOSE_FIN_FORWARD,
                emit_ha_update: false,
            },
            t0 + 3 * SEC,
        ),
        "T7 Part B: reverse-only must refuse mismatched forward_key/reverse_key"
    );
    // Positive reverse-only Closed receiver: advances to Closing!
    assert!(
        table_rev_rx.apply_handshake_relay(
            &crate::session::HandshakeRelay {
                forward_key: rev_rx_fwd.clone(),
                reverse_key: rev_rx_rev.clone(),
                session_id: rev_rx_sid,
                stage: crate::session::HandshakeRelayStage::Closed,
                target_worker: None,
                synack_ack: None,
                server_ack_end: None,
                close_bits: crate::session::RELAY_CLOSE_FIN_FORWARD,
                emit_ha_update: false,
            },
            t0 + 4 * SEC,
        ),
        "T7 Part B: serving reverse-only row must accept matching Closed relay"
    );
    assert_eq!(
        table_rev_rx.close_class_wire_for(&rev_rx_rev),
        crate::session::TcpCloseClass::Closing.to_wire()
    );

    // Seat 1 B1 + B2: cross-worker synthesized `ReverseFlow` (`install_reverse_session_from_forward_match`
    // on W1 carrying W0's session_id) emits Promoted + Closed relays, downgrades Reset -> Closing
    // in `shared_close_publications`, AND W0 handling the Closed relay via `apply_worker_commands`
    // restamps `shared_sessions[F]`, `shared_nat_sessions`, and `shared_forward_wire_sessions`!
    let mut b1_fwd = test_key();
    b1_fwd.protocol = PROTO_TCP;
    b1_fwd.src_port = 47_270;
    b1_fwd.dst_port = 443;
    let mut b1_dec = test_decision();
    b1_dec.nat.rewrite_src = Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)));
    b1_dec.nat.rewrite_src_port = Some(26_270);
    let b1_rev = reverse_session_key(&b1_fwd, b1_dec.nat);
    let b1_wire = crate::session::forward_wire_key(&b1_fwd, b1_dec.nat);
    let mut table_b1_w0 = SessionTable::new();
    table_b1_w0.set_session_id_namespace(0, 0);
    assert!(table_b1_w0.install_with_protocol_with_origin(
        b1_fwd.clone(),
        b1_dec,
        tcp_fwd_meta.clone(),
        SessionOrigin::ForwardFlow,
        t0,
        PROTO_TCP,
        crate::tcp_flags::TCP_SYN,
    ));
    let b1_sid = table_b1_w0.session_id_for(&b1_fwd);
    table_b1_w0.seed_tcp_isn(&b1_fwd, CLIENT_ISN, 0, crate::tcp_flags::TCP_SYN);
    let b1_shared_fwd = table_b1_w0.synced_entry_for(&b1_fwd).expect("b1 shared fwd");
    publish_shared_session(
        &coordinator.sessions.synced,
        &coordinator.sessions.nat,
        &coordinator.sessions.forward_wire,
        &coordinator.sessions.owner_rg_indexes,
        &b1_shared_fwd,
    );
    let mut table_b1_w1 = SessionTable::new();
    table_b1_w1.set_session_id_namespace(0, 1);
    let b1_fwd_match = crate::session::ForwardSessionMatch {
        key: b1_fwd.clone(),
        decision: b1_dec,
        metadata: tcp_fwd_meta.clone(),
        forwarding_generation: crate::session::ForwardingGenerationStamp::default(),
        aux: crate::session::SessionLookupAux {
            session_id: b1_sid,
            ..crate::session::SessionLookupAux::unknown()
        },
        synced_synthesis: false,
    };
    let (_, b1_rev_installed) = crate::afxdp::shared_ops::install_reverse_session_from_forward_match(
        &mut table_b1_w1,
        SteeringMap::unshared_for_test(-1),
        &coordinator.sessions.synced,
        &coordinator.sessions.nat,
        &coordinator.sessions.forward_wire,
        &coordinator.sessions.owner_rg_indexes,
        &peer_queues_of_0,
        &by_id,
        &coordinator.forwarding,
        ha_state.as_ref(),
        coordinator.dynamic_neighbors_ref(),
        &b1_rev,
        b1_fwd_match,
        t0 + 1_000_000,
        (t0 + 1_000_000) / SEC,
        0,
        PROTO_TCP,
        crate::tcp_flags::TCP_SYN,
    );
    assert!(b1_rev_installed);
    assert!(
        table_b1_w1
            .lookup_with_origin_with_ack(&b1_rev, t0 + 2_000_000, syn_ack_flags, 0, Some(CLIENT_ISN + 1))
            .is_some()
    );
    table_b1_w1.note_tcp_seq_scaled(&b1_rev, SERVER_ISN, CLIENT_ISN + 1, 65535, None, 0, syn_ack_flags, 0);
    relays.clear();
    table_b1_w1.drain_handshake_relays_into(&mut relays);
    assert_eq!(
        relays.len(),
        1,
        "Seat 1 B1: cross-worker ReverseFlow SYN-ACK must emit Promoted relay"
    );
    assert_eq!(relays[0].stage, crate::session::HandshakeRelayStage::Promoted);
    assert!(table_b1_w0.apply_handshake_relay(&relays[0], t0 + 3_000_000));
    assert!(
        table_b1_w0
            .lookup_with_origin_with_ack(&b1_fwd, t0 + 4_000_000, crate::tcp_flags::TCP_ACK, 0, Some(SERVER_ISN + 1))
            .is_some()
    );
    relays.clear();
    table_b1_w0.drain_handshake_relays_into(&mut relays);
    assert_eq!(relays.len(), 1);
    assert!(table_b1_w1.apply_handshake_relay(&relays[0], t0 + 5_000_000));
    assert_eq!(
        table_b1_w1.handshake_state_wire_for(&b1_rev),
        TcpHandshakeState::Established.to_wire()
    );
    // Server RST hits W1's cross-worker ReverseFlow:
    assert!(
        table_b1_w1
            .lookup_with_origin_with_ack(&b1_rev, t0 + 6_000_000, crate::tcp_flags::TCP_RST, 0, None)
            .is_some()
    );
    let b1_w1_pubs = table_b1_w1.shared_close_publications(&b1_rev);
    assert_eq!(
        b1_w1_pubs[0].as_ref().map(|p| p.close_class),
        Some(crate::session::TcpCloseClass::Closing.to_wire()),
        "Seat 1 B1 (#18537): cross-worker ReverseFlow RST must downgrade Reset -> Closing in shared_close_publications"
    );
    relays.clear();
    table_b1_w1.drain_handshake_relays_into(&mut relays);
    assert_eq!(relays.len(), 1, "Seat 1 B1: cross-worker ReverseFlow RST must emit Closed relay");
    assert_eq!(relays[0].stage, crate::session::HandshakeRelayStage::Closed);
    assert!(relays[0].emit_ha_update);
    // Seat 1 B2: W0 dispatches Closed relay through `apply_worker_commands` -> returns
    // `handshake_relay_close_publications` and restamps shared_sessions[F], shared_nat_sessions,
    // and shared_forward_wire_sessions!
    let w0_cmd_q = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    w0_cmd_q
        .lock()
        .expect("w0_cmd_q")
        .push_back(WorkerCommand::HandshakeRelay(relays[0].clone()));
    let mut w0_scratch = VecDeque::new();
    let w0_cmd_res = crate::afxdp::session_glue::apply_worker_commands(
        &w0_cmd_q,
        &mut table_b1_w0,
        SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        &coordinator.forwarding,
        ha_state.as_ref(),
        coordinator.dynamic_neighbors_ref(),
        0,
        &mut w0_scratch,
    );
    assert!(
        !w0_cmd_res.handshake_relay_close_publications.is_empty(),
        "Seat 1 B2: Closed relay dispatch must collect shared_close_publications"
    );
    let raised = crate::afxdp::shared_ops::restamp_shared_close_classes(
        &coordinator.sessions.synced,
        &coordinator.sessions.nat,
        &coordinator.sessions.forward_wire,
        &w0_cmd_res.handshake_relay_close_publications,
    );
    assert!(raised >= 3, "Seat 1 B2: expected forward + nat + wire close classes raised, got {raised}");
    assert_eq!(
        coordinator.sessions.synced.get_cloned(&b1_fwd).map(|e| e.tcp_close_class),
        Some(crate::session::TcpCloseClass::Closing.to_wire())
    );
    assert_eq!(
        coordinator.sessions.nat.lock().expect("nat").get(&b1_rev).map(|e| e.tcp_close_class),
        Some(crate::session::TcpCloseClass::Closing.to_wire())
    );
    assert_eq!(
        coordinator.sessions.forward_wire.lock().expect("wire").get(&b1_wire).map(|e| e.tcp_close_class),
        Some(crate::session::TcpCloseClass::Closing.to_wire())
    );

    // Seat 1 B3: when both W0 and W1 hold local SyncImport of F and W0 promotes F to SharedPromote
    // (no eager UpsertSynced), W1 hitting NotCurrent(SharedLocal) converts its local row in place
    // to WorkerLocalImport so subsequent closes emit HA Update & shared_close_publications.
    let b3_entry = synced_tcp_entry(47_280, 443, 1, None, 0x18792_B300);
    let b3_key = b3_entry.key.clone();
    assert_eq!(
        coordinator.upsert_synced_session(b3_entry.clone()),
        SyncedImportOutcome::Applied
    );
    let mut table_b3_w0 = SessionTable::new();
    table_b3_w0.set_session_id_namespace(0, 0);
    let mut table_b3_w1 = SessionTable::new();
    table_b3_w1.set_session_id_namespace(0, 1);
    for t in [&mut table_b3_w0, &mut table_b3_w1] {
        assert!(t.upsert_synced_with_origin(
            crate::session::SessionInstall {
                key: b3_key.clone(),
                decision: b3_entry.decision,
                metadata: b3_entry.metadata.clone(),
                source_nat_static: None,
                origin: SessionOrigin::SyncImport,
                now_ns: t0,
                protocol: PROTO_TCP,
                tcp_flags: crate::tcp_flags::TCP_ACK,
                generation: 1,
                session_id: b3_entry.session_id,
                tcp_close_class: 0,
                tcp_handshake_state: TcpHandshakeState::Established.to_wire(),
                persistent_lease_hold: None,
                fwd_packets: 1,
                rev_packets: 1,
            },
            false,
        ));
    }
    let shared_refs_b3 = crate::afxdp::session_glue::SharedSessionRefs {
        sessions: &coordinator.sessions.synced,
        nat_sessions: &coordinator.sessions.nat,
        forward_wire_sessions: &coordinator.sessions.forward_wire,
        owner_rg_indexes: &coordinator.sessions.owner_rg_indexes,
        peer_worker_commands: &peer_queues_of_0,
        worker_commands_by_id: &by_id,
        conntrack: crate::afxdp::session_glue::ConntrackFds { v4: -1, v6: -1 },
        tick: crate::afxdp::session_glue::Tick::from_ns(t0 + SEC),
    };
    // W0 promotes to SharedPromote in shared_sessions.
    let _ = crate::afxdp::session_glue::maybe_promote_synced_session(
        &mut table_b3_w0,
        SteeringMap::unshared_for_test(-1),
        shared_refs_b3,
        &coordinator.forwarding,
        &b3_key,
        b3_entry.decision,
        b3_entry.metadata.clone(),
        SessionOrigin::SyncImport,
        false,
        PROTO_TCP,
        crate::tcp_flags::TCP_ACK,
        crate::afxdp::session_glue::SessionHitVerdict::Owner,
    );
    // W1 attempts promote -> hits NotCurrent(SharedLocal) -> converts local SyncImport -> WorkerLocalImport!
    let _ = crate::afxdp::session_glue::maybe_promote_synced_session(
        &mut table_b3_w1,
        SteeringMap::unshared_for_test(-1),
        shared_refs_b3,
        &coordinator.forwarding,
        &b3_key,
        b3_entry.decision,
        b3_entry.metadata.clone(),
        SessionOrigin::SyncImport,
        false,
        PROTO_TCP,
        crate::tcp_flags::TCP_ACK,
        crate::afxdp::session_glue::SessionHitVerdict::Owner,
    );
    assert_eq!(
        table_b3_w1.entry_with_origin(&b3_key).map(|(_, _, o)| o),
        Some(SessionOrigin::WorkerLocalImport),
        "Seat 1 B3: NotCurrent(SharedLocal) must convert sibling SyncImport to WorkerLocalImport"
    );
    let _ = table_b3_w1.drain_deltas(64);
    assert!(
        table_b3_w1
            .lookup_with_origin_with_ack(&b3_key, t0 + 2 * SEC, crate::tcp_flags::TCP_FIN, 0, None)
            .is_some()
    );
    assert!(
        !table_b3_w1.drain_deltas(64).is_empty(),
        "Seat 1 B3: converted WorkerLocalImport sibling must emit HA Update on close"
    );
    assert!(
        table_b3_w1.shared_close_publications(&b3_key)[0].is_some(),
        "Seat 1 B3: converted WorkerLocalImport sibling must publish shared close class"
    );

    // Seat 2 B2: in-flight targeted UpsertSynced race — replacing materialized incarnation A (on W1)
    // with incarnation B pre-stamps W1's bit on B BEFORE publish, so W0 closing B before W1 drains
    // UpsertSynced(B) enqueues DeleteLocalSibling behind UpsertSynced(B) in FIFO order!
    for q in &queues {
        q.lock().expect("q").clear();
    }
    let mut b2_inc_a = synced_tcp_entry(47_290, 443, 1, None, 0x18792_B201);
    b2_inc_a.generation = 1;
    let b2_key = b2_inc_a.key.clone();
    assert_eq!(
        coordinator.upsert_synced_session(b2_inc_a.clone()),
        SyncedImportOutcome::Applied
    );
    coordinator.sessions.synced.mark_materialized_worker(&b2_key, 1);
    let mut b2_inc_b = synced_tcp_entry(47_290, 443, 1, None, 0x18792_B202);
    b2_inc_b.generation = 2;
    assert_eq!(
        coordinator.upsert_synced_session(b2_inc_b.clone()),
        SyncedImportOutcome::Applied
    );
    let b2_mask = coordinator
        .sessions
        .synced
        .with_entry(&b2_key, |e| e.map(|e| e.materialized_workers))
        .unwrap_or(0);
    assert_ne!(
        b2_mask & (1u128 << 1),
        0,
        "Seat 2 B2: replacement import targeting W1 must pre-stamp W1 bit on new incarnation"
    );
    // W0 closes B BEFORE W1 drains UpsertSynced(B):
    let b2_close = crate::session::SessionDelta {
            app_id: 0,
        provenance: crate::session::ExportProvenance::Incremental,
        kind: crate::session::SessionDeltaKind::Close,
        key: b2_key.clone(),
        decision: b2_inc_b.decision,
        metadata: b2_inc_b.metadata.clone(),
        policy_generation: 0,
        origin: SessionOrigin::SharedPromote,
        fabric_redirect_sync: false,
        created_ns: t0,
        last_seen_ns: t0 + SEC,
        counters: crate::session::SessionCounters::default(),
        observed_tos: 0,
        observed_tcp_flags: crate::tcp_flags::TCP_FIN,
        session_id: b2_inc_b.session_id,
        bulk_resync: false,
        is_admission: false,
        tcp_close_class: crate::session::TcpCloseClass::Closing.to_wire(),
        tcp_handshake_state: TcpHandshakeState::Established.to_wire(),
        pptp_call_ids: 0,
        purge_retirement: false,
        source_nat_static: None,
    };
    let _ = crate::afxdp::session_delta::flush_session_deltas(
        &ident_w0,
        None,
        SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        &[b2_close],
        &coordinator.sessions.synced,
        &coordinator.sessions.nat,
        &coordinator.sessions.forward_wire,
        &coordinator.sessions.owner_rg_indexes,
        &recent_deltas,
        &peer_queues_of_0,
        &by_id_map,
        &None,
        &coordinator.forwarding,
        &runtime_view,
        &mut wedged,
        &mut bulk_wedged,
        None,
    );
    {
        let w1_cmds = queues[1].lock().expect("w1 queue");
        let upsert_pos = w1_cmds
            .iter()
            .position(|c| matches!(c, WorkerCommand::UpsertSynced(e) if e.key == b2_key && e.session_id == b2_inc_b.session_id))
            .expect("Seat 2 B2: targeted UpsertSynced(B) queued on W1");
        let delete_pos = w1_cmds
            .iter()
            .position(|c| matches!(c, WorkerCommand::DeleteLocalSibling(k) if *k == b2_key))
            .expect("Seat 2 B2: DeleteLocalSibling(B) must be queued behind UpsertSynced(B) on W1");
        assert!(
            upsert_pos < delete_pos,
            "Seat 2 B2: DeleteLocalSibling must trail targeted UpsertSynced in FIFO order"
        );
    }
    queues[1].lock().expect("w1 queue").clear();

    // --- Part C: Split-RSS non-TCP reverse-only keep-alive via ct_slice_forward_pairs ---
    let mut ka_fwd = test_key();
    ka_fwd.protocol = PROTO_UDP;
    ka_fwd.src_port = 47_300;
    ka_fwd.dst_port = 4500;
    let mut ka_dec = test_decision();
    ka_dec.nat.rewrite_src = Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)));
    ka_dec.nat.rewrite_src_port = Some(26_300);
    let ka_rev = reverse_session_key(&ka_fwd, ka_dec.nat);
    let ka_wire = crate::session::forward_wire_key(&ka_fwd, ka_dec.nat);
    let mut ka_rev_dec = ka_dec;
    ka_rev_dec.nat = ka_dec.nat.reverse(
        ka_fwd.src_ip,
        ka_fwd.dst_ip,
        ka_fwd.src_port,
        ka_fwd.dst_port,
    );
    let ka_sid = (0u64 << 48) | 0x7300;
    let mut ka_shared_fwd = synced_tcp_entry(47_300, 4500, 1, Some(26_300), ka_sid);
    ka_shared_fwd.key = ka_fwd.clone();
    ka_shared_fwd.protocol = PROTO_UDP;
    ka_shared_fwd.decision = ka_dec;
    ka_shared_fwd.origin = SessionOrigin::ForwardFlow;
    ka_shared_fwd.rev_packets = 0;
    ka_shared_fwd.fwd_packets = 1;
    let mut ka_shared_rev = ka_shared_fwd.clone();
    ka_shared_rev.key = ka_rev.clone();
    ka_shared_rev.decision = ka_rev_dec;
    ka_shared_rev.metadata.is_reverse = true;
    publish_shared_session(
        &coordinator.sessions.synced,
        &coordinator.sessions.nat,
        &coordinator.sessions.forward_wire,
        &coordinator.sessions.owner_rg_indexes,
        &ka_shared_fwd,
    );
    publish_shared_session(
        &coordinator.sessions.synced,
        &coordinator.sessions.nat,
        &coordinator.sessions.forward_wire,
        &coordinator.sessions.owner_rg_indexes,
        &ka_shared_rev,
    );
    let mut table_ka_w1 = SessionTable::new();
    table_ka_w1.set_session_id_namespace(0, 1);
    assert!(table_ka_w1.upsert_synced_with_origin(
        crate::session::SessionInstall {
            key: ka_rev.clone(),
            decision: ka_rev_dec,
            metadata: ka_shared_rev.metadata.clone(),
            source_nat_static: None,
            origin: SessionOrigin::WorkerLocalImport,
            now_ns: t0,
            protocol: PROTO_UDP,
            tcp_flags: 0,
            generation: 0,
            session_id: ka_sid,
            tcp_close_class: 0,
            tcp_handshake_state: 0,
            persistent_lease_hold: None,
            fwd_packets: 0,
            rev_packets: 0,
        },
        false,
    ));
    let t_reply = t0 + 15 * SEC;
    for i in 0..3u64 {
        let _ = table_ka_w1.account_packet_at(&ka_rev, 128, 0, 0, t_reply + i);
    }
    let mut counted = Vec::new();
    let _ = table_ka_w1.ct_slice_forward_pairs(0, 128, &mut counted);
    assert_eq!(counted.len(), 1, "T7 Part C: reverse-only row must emit in ct_slice_forward_pairs");
    assert_eq!(counted[0].0, ka_fwd);
    assert_eq!(counted[0].2, 0);
    assert_eq!(counted[0].3, 3);
    assert_eq!(counted[0].4, t_reply + 2);
    assert_eq!(counted[0].5, ka_sid);
    crate::afxdp::shared_ops::restamp_shared_packet_counts_batch(
        &coordinator.sessions.synced,
        &coordinator.sessions.forward_wire,
        table_ka_w1.session_id_namespace(),
        &counted,
    );
    let fwd_after = coordinator
        .sessions
        .synced
        .get_cloned(&ka_fwd)
        .expect("ka_fwd present");
    assert_eq!(fwd_after.rev_packets, 3);
    assert_eq!(fwd_after.sibling_last_seen_ns, t_reply + 2);
    assert_eq!(fwd_after.last_served_ns, t_reply + 2);
    let rev_after = coordinator
        .sessions
        .synced
        .get_cloned(&ka_rev)
        .expect("ka_rev present");
    assert_eq!(
        rev_after.rev_packets, 3,
        "T7 Part C: canonical forward NAT lookup must restamp exact SNAT reverse_key"
    );
    let wire_after = coordinator
        .sessions
        .forward_wire
        .lock()
        .expect("wire")
        .get(&ka_wire)
        .cloned()
        .expect("ka_wire present");
    assert_eq!(
        wire_after.rev_packets, 3,
        "T7 Part C: canonical forward NAT lookup must restamp exact forward_wire_key"
    );
    // Seat 2 B4: verify `ct_slice_forward_pairs` reconstructed exact canonical forward `NatDecision`
    // (not reverse NAT) AND stale-incarnation rejection leaves replacement incarnation untouched!
    assert_eq!(
        counted[0].1, ka_dec.nat,
        "T7 Part C (Seat 2 B4): ct_slice_forward_pairs must emit canonical forward NatDecision"
    );
    let ka_sid_new = (0u64 << 48) | 0x7301;
    let mut ka_new_fwd = ka_shared_fwd.clone();
    ka_new_fwd.session_id = ka_sid_new;
    ka_new_fwd.rev_packets = 0;
    ka_new_fwd.sibling_last_seen_ns = 0;
    let mut ka_new_rev = ka_shared_rev.clone();
    ka_new_rev.session_id = ka_sid_new;
    ka_new_rev.rev_packets = 0;
    publish_shared_session(
        &coordinator.sessions.synced,
        &coordinator.sessions.nat,
        &coordinator.sessions.forward_wire,
        &coordinator.sessions.owner_rg_indexes,
        &ka_new_fwd,
    );
    publish_shared_session(
        &coordinator.sessions.synced,
        &coordinator.sessions.nat,
        &coordinator.sessions.forward_wire,
        &coordinator.sessions.owner_rg_indexes,
        &ka_new_rev,
    );
    // Delayed restamp from old incarnation `ka_sid` must NOT pollute replacement `ka_sid_new`!
    crate::afxdp::shared_ops::restamp_shared_packet_counts_batch(
        &coordinator.sessions.synced,
        &coordinator.sessions.forward_wire,
        table_ka_w1.session_id_namespace(),
        &counted,
    );
    let ka_new_fwd_after = coordinator.sessions.synced.get_cloned(&ka_fwd).expect("new fwd");
    assert_eq!(ka_new_fwd_after.rev_packets, 0, "Seat 2 B4: stale restamp must not pollute new fwd rev_packets");
    assert_eq!(ka_new_fwd_after.sibling_last_seen_ns, 0, "Seat 2 B4: stale restamp must not pollute new fwd sibling_last_seen_ns");
    let ka_new_rev_after = coordinator.sessions.synced.get_cloned(&ka_rev).expect("new rev");
    assert_eq!(ka_new_rev_after.rev_packets, 0, "Seat 2 B4: stale restamp must not pollute new rev rev_packets");

    // Seat 2 B4 + Seat 3 NB3: NAT64 reverse-only `ct_slice_forward_pairs` reconstructs exact NAT64
    // forward NAT and restamps both IPv6 forward and IPv4 reverse rows!
    let nat64_fwd = SessionKey {
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_UDP,
        src_ip: IpAddr::V6("2001:db8:61::100".parse().unwrap()),
        dst_ip: IpAddr::V6("64:ff9b::198.51.100.20".parse().unwrap()),
        src_port: 47_350,
        dst_port: 53,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let mut nat64_dec = test_decision();
    nat64_dec.nat = NatDecision {
        rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 20))),
        rewrite_dst: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20))),
        rewrite_src_port: Some(20_350),
        rewrite_dst_port: None,
        source_nat_icmp: None,
        nat64: true,
        nptv6: false,
    };
    let nat64_rev = reverse_session_key(&nat64_fwd, nat64_dec.nat);
    let mut nat64_rev_dec = nat64_dec;
    nat64_rev_dec.nat = nat64_dec.nat.reverse(
        nat64_fwd.src_ip,
        nat64_fwd.dst_ip,
        nat64_fwd.src_port,
        nat64_fwd.dst_port,
    );
    let nat64_sid = (0u64 << 48) | 0x7350;
    let mut nat64_shared_fwd = ka_shared_fwd.clone();
    nat64_shared_fwd.key = nat64_fwd.clone();
    nat64_shared_fwd.decision = nat64_dec;
    nat64_shared_fwd.session_id = nat64_sid;
    nat64_shared_fwd.rev_packets = 0;
    let mut nat64_shared_rev = nat64_shared_fwd.clone();
    nat64_shared_rev.key = nat64_rev.clone();
    nat64_shared_rev.decision = nat64_rev_dec;
    nat64_shared_rev.metadata.is_reverse = true;
    publish_shared_session(
        &coordinator.sessions.synced,
        &coordinator.sessions.nat,
        &coordinator.sessions.forward_wire,
        &coordinator.sessions.owner_rg_indexes,
        &nat64_shared_fwd,
    );
    publish_shared_session(
        &coordinator.sessions.synced,
        &coordinator.sessions.nat,
        &coordinator.sessions.forward_wire,
        &coordinator.sessions.owner_rg_indexes,
        &nat64_shared_rev,
    );
    let mut table_n64_w1 = SessionTable::new();
    table_n64_w1.set_session_id_namespace(0, 1);
    assert!(table_n64_w1.upsert_synced_with_origin(
        crate::session::SessionInstall {
            key: nat64_rev.clone(),
            decision: nat64_rev_dec,
            metadata: nat64_shared_rev.metadata.clone(),
            source_nat_static: None,
            origin: SessionOrigin::WorkerLocalImport,
            now_ns: t0,
            protocol: PROTO_UDP,
            tcp_flags: 0,
            generation: 0,
            session_id: nat64_sid,
            tcp_close_class: 0,
            tcp_handshake_state: 0,
            persistent_lease_hold: None,
            fwd_packets: 0,
            rev_packets: 0,
        },
        false,
    ));
    let _ = table_n64_w1.account_packet_at(&nat64_rev, 96, 0, 0, t_reply + 50);
    let mut n64_counted = Vec::new();
    let _ = table_n64_w1.ct_slice_forward_pairs(0, 128, &mut n64_counted);
    assert_eq!(n64_counted.len(), 1);
    assert_eq!(n64_counted[0].0, nat64_fwd);
    assert_eq!(
        n64_counted[0].1, nat64_dec.nat,
        "Seat 2 B4: NAT64 reverse-only ct_slice_forward_pairs must reconstruct exact forward NAT64 decision"
    );
    crate::afxdp::shared_ops::restamp_shared_packet_counts_batch(
        &coordinator.sessions.synced,
        &coordinator.sessions.forward_wire,
        table_n64_w1.session_id_namespace(),
        &n64_counted,
    );
    assert_eq!(
        coordinator.sessions.synced.get_cloned(&nat64_fwd).map(|e| e.rev_packets),
        Some(1)
    );
    assert_eq!(
        coordinator.sessions.synced.get_cloned(&nat64_rev).map(|e| e.rev_packets),
        Some(1)
    );

    // --- Part D: ABA-safe clear_materialized_worker_for_incarnation ---
    let mut aba_a = synced_tcp_entry(47_400, 443, 1, None, 0x18792_ABA1);
    aba_a.materialized_workers = (1u128 << 0) | (1u128 << 1);
    let aba_key = aba_a.key.clone();
    coordinator.sessions.synced.insert(aba_key.clone(), aba_a);
    // Replacement incarnation B under the same key, materialized on W1.
    let mut aba_b = synced_tcp_entry(47_400, 443, 1, None, 0x18792_ABA2);
    aba_b.materialized_workers = 1u128 << 1;
    coordinator.sessions.synced.insert(aba_key.clone(), aba_b);
    // Delayed reap of incarnation A must NOT clear W1's bit on incarnation B!
    coordinator
        .sessions
        .synced
        .clear_materialized_worker_for_incarnation(&aba_key, 1, 0x18792_ABA1);
    let mask_after_stale = coordinator
        .sessions
        .synced
        .with_entry(&aba_key, |e| e.map(|e| e.materialized_workers))
        .unwrap_or(0);
    assert_eq!(
        mask_after_stale,
        1u128 << 1,
        "T7 Part D: stale session_id must NOT clear replacement incarnation's materialized bit"
    );
    // Matching incarnation B reap clears W1's bit cleanly.
    coordinator
        .sessions
        .synced
        .clear_materialized_worker_for_incarnation(&aba_key, 1, 0x18792_ABA2);
    let mask_after_match = coordinator
        .sessions
        .synced
        .with_entry(&aba_key, |e| e.map(|e| e.materialized_workers))
        .unwrap_or(0);
    assert_eq!(
        mask_after_match, 0,
        "T7 Part D: matching session_id must clear worker 1's materialized bit"
    );
}

// ---------------------------------------------------------------------------
// T8: #18792 Split-RSS Hitless Failover SNAT Shared Companion & Zero False Miss
// ---------------------------------------------------------------------------

fn build_udp_v4_frame(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    dst_mac: [u8; 6],
) -> Vec<u8> {
    let mut frame = Vec::new();
    super::write_eth_header(
        &mut frame,
        dst_mac,
        [0xba, 0x86, 0xe9, 0xf6, 0x4b, 0xd5],
        0,
        0x0800,
    );
    let s = src.octets();
    let d = dst.octets();
    let payload = b"xpf-udp-probe!";
    let udp_len = (8 + payload.len()) as u16;
    let ip_len = 20u16 + udp_len;
    frame.extend_from_slice(&[
        0x45,
        0x00,
        (ip_len >> 8) as u8,
        ip_len as u8,
        0x00,
        0x01,
        0x00,
        0x00,
        64,
        PROTO_UDP,
        0x00,
        0x00,
        s[0],
        s[1],
        s[2],
        s[3],
        d[0],
        d[1],
        d[2],
        d[3],
    ]);
    let ip_sum = crate::afxdp::checksum16(&frame[14..34]);
    frame[24] = (ip_sum >> 8) as u8;
    frame[25] = ip_sum as u8;
    frame.extend_from_slice(&src_port.to_be_bytes());
    frame.extend_from_slice(&dst_port.to_be_bytes());
    frame.extend_from_slice(&udp_len.to_be_bytes());
    frame.extend_from_slice(&0u16.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn build_v4_packet_and_meta(
    protocol: u8,
    ingress_ifindex: i32,
    ingress_vlan_id: u16,
    src: Ipv4Addr,
    dst: Ipv4Addr,
    sport: u16,
    dport: u16,
    dst_mac: [u8; 6],
    config_generation: u64,
) -> (Vec<u8>, crate::afxdp::UserspaceDpMeta) {
    let (frame, tcp_flags, payload_offset) = if protocol == PROTO_TCP {
        let f = crate::afxdp::tests_support::build_txn_tcp_syn_frame_v4(
            src,
            dst,
            sport,
            dport,
            crate::tcp_flags::TCP_ACK,
            dst_mac,
        );
        (f, crate::tcp_flags::TCP_ACK, 54u16)
    } else {
        let f = build_udp_v4_frame(src, dst, sport, dport, dst_mac);
        (f, 0u8, 42u16)
    };
    let mut meta =
        crate::afxdp::tests_support::txn_meta_v4(ingress_ifindex as u32, tcp_flags, frame.len() as u16);
    meta.protocol = protocol;
    meta.payload_offset = payload_offset;
    meta.ingress_vlan_id = ingress_vlan_id;
    meta.config_generation = config_generation;
    crate::afxdp::tests_split_rg_failback_18531::set_flow(
        &mut meta,
        IpAddr::V4(src),
        IpAddr::V4(dst),
        sport,
        dport,
    );
    (frame, meta)
}

#[test]
fn t8_split_rss_failover_snat_shared_companion_and_zero_false_miss_18792() {
    use crate::afxdp::tests_split_rg_failback_18531::{
        LAN, LAN_HOST, LAN_IFINDEX, SNAT_IP, WAN, WAN_HOST, WAN_PARENT_IFINDEX, WAN_UNIT_IFINDEX,
        bindings, fw1_owner_forwarding, owner_ha,
    };
    use crate::afxdp::tests_support::txn_run_multi_binding_with_shared_maps;

    const POOL_CLIENT: Ipv4Addr = Ipv4Addr::new(10, 0, 61, 241);
    const POOL_SNAT_IP: Ipv4Addr = Ipv4Addr::new(172, 16, 80, 7);
    const LAN_DST_MAC: [u8; 6] = [0x02, 0xbf, 0x72, 0x16, 0x02, 0x03];
    const WAN_DST_MAC: [u8; 6] = [0x02, 0xbf, 0x72, 0x16, 0x01, 0x01];

    let mut base_forwarding = fw1_owner_forwarding();
    for client in [LAN_HOST, POOL_CLIENT] {
        base_forwarding
            .neighbors
            .entry((LAN_IFINDEX, IpAddr::V4(client)))
            .or_insert(crate::afxdp::NeighborEntry {
                mac: [0x10, 0x66, 0x6a, 0xfd, 0x4b, 0x5c],
            });
    }
    let zones: rustc_hash::FxHashMap<String, u32> = base_forwarding
        .zone_id_to_name
        .iter()
        .map(|(&id, name)| (name.clone(), id))
        .collect();
    let lan_zone_id = *zones.get("lan").expect("lan zone in fw1 snapshot");
    let wan_zone_id = *zones.get("wan").expect("wan zone in fw1 snapshot");

    let build_ha_request = |protocol: u8,
                            client: Ipv4Addr,
                            sport: u16,
                            dport: u16,
                            snat_ip: Ipv4Addr,
                            snat_port: u16,
                            session_id: u64,
                            fwd_packets: u64,
                            rev_packets: u64|
     -> crate::protocol::SessionSyncRequest {
        serde_json::from_value(serde_json::json!({
            "operation": "upsert",
            "addr_family": libc::AF_INET,
            "protocol": protocol,
            "src_ip": client.to_string(),
            "dst_ip": WAN_HOST.to_string(),
            "src_port": sport,
            "dst_port": dport,
            "ingress_zone_id": lan_zone_id,
            "egress_zone_id": wan_zone_id,
            "ingress_zone": "lan",
            "egress_zone": "wan",
            "ingress_ifindex": LAN_IFINDEX,
            "ingress_vlan_id": 0,
            "nat_scope_ifindex": LAN_IFINDEX,
            "owner_rg_id": 1,
            "egress_ifindex": WAN_UNIT_IFINDEX,
            "tx_ifindex": WAN_PARENT_IFINDEX,
            "tx_vlan_id": 80,
            "next_hop": WAN_HOST.to_string(),
            "neighbor_mac": "10:66:6a:8b:91:a4",
            "src_mac": "02:bf:72:16:01:01",
            "nat_src_ip": snat_ip.to_string(),
            "nat_src_port": snat_port,
            "source_nat_provenance": 1,
            "session_id": session_id,
            "generation": 1,
            "tcp_handshake_state": if protocol == PROTO_TCP {
                TcpHandshakeState::Established.to_wire()
            } else {
                0
            },
            "fwd_packets": fwd_packets,
            "rev_packets": rev_packets,
        }))
        .expect("realistic HA SessionSyncRequest")
    };

    // --- Part A & Part B: Crash takeover split-RSS matrix ---
    // Full matrix: (Interface SNAT, Pool SNAT) x (TCP, UDP) x
    //   (W_rev hits BEFORE W_fwd [SyncImport, both zero & carried counters],
    //    W_fwd promotes F to SharedPromote BEFORE W_rev hits).
    let mut sid_counter = (1u64 << 63) | 0x18792_0000;
    for (nat_label, client, snat_ip, snat_port_base) in [
        ("interface", LAN_HOST, SNAT_IP, 42_000u16),
        ("pool", POOL_CLIENT, POOL_SNAT_IP, 34_000u16),
    ] {
        for (proto_label, protocol) in [("tcp", PROTO_TCP), ("udp", PROTO_UDP)] {
            for (phase_label, fwd_first, fwd_pkts, rev_pkts) in [
                ("rev_before_fwd_zero_cnt", false, 0u64, 0u64),
                ("rev_before_fwd_carried_cnt", false, 128u64, 64u64),
                ("fwd_promotes_then_rev", true, 64u64, 32u64),
            ] {
                sid_counter += 1;
                let sport = snat_port_base + (sid_counter as u16 & 0xff);
                let snat_port = sport;
                let dport = 5210u16;

                let (coordinator, queues, _rx) = make_coordinator(6, base_forwarding.clone());
                // Standby node imports synced session from peer (zero worker fan-out).
                set_rgs(&coordinator, false, false);
                let req = build_ha_request(
                    protocol,
                    client,
                    sport,
                    dport,
                    snat_ip,
                    snat_port,
                    sid_counter,
                    fwd_pkts,
                    rev_pkts,
                );
                let entry = crate::server::helpers::build_synced_session_entry(&req, &zones, 0)
                    .expect("build_synced_session_entry");
                let fwd_key = entry.key.clone();
                let rev_key = reverse_session_key(&fwd_key, entry.decision.nat);
                assert_eq!(
                    coordinator.upsert_synced_session(entry),
                    SyncedImportOutcome::Applied,
                    "{nat_label}/{proto_label}/{phase_label}: standby import applied"
                );
                assert!(
                    queues.iter().all(|q| q.lock().unwrap().is_empty()),
                    "{nat_label}/{proto_label}/{phase_label}: standby import has 0 worker fan-out"
                );

                // Crash takeover / planned RG1 move: activate RG1 + RG2 on fw1.
                set_rgs(&coordinator, true, true);
                let now_secs = crate::afxdp::monotonic_nanos() / 1_000_000_000;
                let ha = owner_ha(now_secs);

                let mut w_fwd = SessionTable::new();
                w_fwd.set_session_id_namespace(1, 0);
                w_fwd.set_forwarding_revalidation_gen(7, 9);
                let mut w_rev = SessionTable::new();
                w_rev.set_session_id_namespace(1, 4);
                w_rev.set_forwarding_revalidation_gen(7, 9);

                if fwd_first {
                    let (fwd_frame, fwd_meta) = build_v4_packet_and_meta(
                        protocol,
                        LAN_IFINDEX,
                        0,
                        client,
                        WAN_HOST,
                        sport,
                        dport,
                        LAN_DST_MAC,
                        7,
                    );
                    let mut b_fwd = bindings();
                    let (_batch, dbg_fwd, _) = txn_run_multi_binding_with_shared_maps(
                        &mut b_fwd,
                        LAN,
                        &mut w_fwd,
                        &coordinator.forwarding,
                        &ha,
                        &fwd_frame,
                        fwd_meta,
                        &coordinator.sessions.synced,
                        &coordinator.sessions.nat,
                        &coordinator.sessions.forward_wire,
                        &coordinator.sessions.owner_rg_indexes,
                        7,
                        0,
                    );
                    assert_eq!(
                        dbg_fwd.snat_revoked_sessions, 0,
                        "{nat_label}/{proto_label}/{phase_label}: W_fwd must not revoke"
                    );
                    assert_eq!(
                        b_fwd[WAN].live.tx_packets.load(Ordering::Relaxed),
                        1,
                        "{nat_label}/{proto_label}/{phase_label}: W_fwd forwards to WAN"
                    );
                    assert_eq!(
                        coordinator
                            .sessions
                            .synced
                            .get_cloned(&fwd_key)
                            .map(|e| e.origin),
                        Some(SessionOrigin::SharedPromote),
                        "{nat_label}/{proto_label}/{phase_label}: W_fwd promoted F to SharedPromote"
                    );
                } else {
                    assert_eq!(
                        coordinator
                            .sessions
                            .synced
                            .get_cloned(&fwd_key)
                            .map(|e| e.origin),
                        Some(SessionOrigin::SyncImport),
                        "{nat_label}/{proto_label}/{phase_label}: F is still SyncImport before W_fwd hits"
                    );
                }

                // Now W_rev (which holds NO local forward row!) receives the WAN reply.
                assert!(
                    w_rev.entry_with_origin_quiet(&fwd_key).is_none(),
                    "{nat_label}/{proto_label}/{phase_label}: W_rev has no local forward row"
                );
                let miss_before_r1 = w_rev.lookup_miss_counts().0;
                let (rev_frame, rev_meta) = build_v4_packet_and_meta(
                    protocol,
                    WAN_UNIT_IFINDEX,
                    80,
                    WAN_HOST,
                    snat_ip,
                    dport,
                    snat_port,
                    WAN_DST_MAC,
                    7,
                );
                let mut b_rev = bindings();
                let (_batch, dbg_rev, _) = txn_run_multi_binding_with_shared_maps(
                    &mut b_rev,
                    WAN,
                    &mut w_rev,
                    &coordinator.forwarding,
                    &ha,
                    &rev_frame,
                    rev_meta,
                    &coordinator.sessions.synced,
                    &coordinator.sessions.nat,
                    &coordinator.sessions.forward_wire,
                    &coordinator.sessions.owner_rg_indexes,
                    7,
                    4,
                );
                assert_eq!(
                    w_rev.lookup_miss_counts().0 - miss_before_r1,
                    0,
                    "{nat_label}/{proto_label}/{phase_label}: initial lazy reverse hit (reply 1) must produce 0 false lookup_miss_no_handle"
                );
                assert_eq!(
                    dbg_rev.session_hit, 1,
                    "{nat_label}/{proto_label}/{phase_label}: W_rev hits shared reverse"
                );
                assert_eq!(
                    dbg_rev.snat_revoked_sessions, 0,
                    "{nat_label}/{proto_label}/{phase_label}: P0 regression — W_rev MUST NOT StaleSourceNat-revoke split-RSS synced/promoted session"
                );
                assert_eq!(
                    b_rev[LAN].live.tx_packets.load(Ordering::Relaxed),
                    1,
                    "{nat_label}/{proto_label}/{phase_label}: reply delivered to LAN"
                );
                assert!(
                    w_rev.entry_with_origin_quiet(&rev_key).is_some(),
                    "{nat_label}/{proto_label}/{phase_label}: W_rev lazily materialized reverse row"
                );
                if fwd_first {
                    assert_eq!(
                        w_rev.len(),
                        1,
                        "{nat_label}/{proto_label}/{phase_label}: when F was already SharedPromote on W_fwd, W_rev holds ONLY the reverse half"
                    );
                } else {
                    assert_eq!(
                        w_rev.len(),
                        2,
                        "{nat_label}/{proto_label}/{phase_label}: when F was still SyncImport, W_rev's post-gate promotion (#18552 B1) promotes both R and F"
                    );
                    assert_eq!(
                        coordinator
                            .sessions
                            .synced
                            .get_cloned(&fwd_key)
                            .map(|e| e.origin),
                        Some(SessionOrigin::SharedPromote),
                        "{nat_label}/{proto_label}/{phase_label}: W_rev promoted F to SharedPromote in shared_sessions"
                    );
                }

                // Second reply on W_rev (already materialized locally; for `fwd_first == true`,
                // W_rev still holds only R with no local forward row; for `fwd_first == false`,
                // W_rev holds both R and F after post-gate #18552 B1 promotion) must also succeed
                // with 0 snat_revoked and 0 false lookup_miss_no_handle!
                let miss_before = w_rev.lookup_miss_counts().0;
                let (rev_frame2, rev_meta2) = build_v4_packet_and_meta(
                    protocol,
                    WAN_UNIT_IFINDEX,
                    80,
                    WAN_HOST,
                    snat_ip,
                    dport,
                    snat_port,
                    WAN_DST_MAC,
                    7,
                );
                let mut b_rev2 = bindings();
                let (_batch2, dbg_rev2, _) = txn_run_multi_binding_with_shared_maps(
                    &mut b_rev2,
                    WAN,
                    &mut w_rev,
                    &coordinator.forwarding,
                    &ha,
                    &rev_frame2,
                    rev_meta2,
                    &coordinator.sessions.synced,
                    &coordinator.sessions.nat,
                    &coordinator.sessions.forward_wire,
                    &coordinator.sessions.owner_rg_indexes,
                    7,
                    4,
                );
                assert_eq!(
                    dbg_rev2.snat_revoked_sessions, 0,
                    "{nat_label}/{proto_label}/{phase_label}: second reply on W_rev must not revoke"
                );
                assert_eq!(
                    b_rev2[LAN].live.tx_packets.load(Ordering::Relaxed),
                    1,
                    "{nat_label}/{proto_label}/{phase_label}: second reply delivered to LAN"
                );
                assert_eq!(
                    w_rev.lookup_miss_counts().0 - miss_before,
                    0,
                    "{nat_label}/{proto_label}/{phase_label}: reverse-only hit must produce 0 false lookup_miss_no_handle"
                );
            }
        }
    }

    // --- Part C: #16217 established-with-traffic parity & Negative Controls ---
    // 1. Withdrawn SNAT rules MUST STILL revoke on BOTH SyncImport and SharedPromote
    //    (even when established with carried traffic!).
    for (label, promote_first) in [("sync_import", false), ("shared_promote", true)] {
        sid_counter += 1;
        let sport = 43_100 + (sid_counter as u16 & 0xff);
        let (coordinator, _queues, _rx) = make_coordinator(6, base_forwarding.clone());
        set_rgs(&coordinator, false, false);
        let req = build_ha_request(
            PROTO_TCP,
            LAN_HOST,
            sport,
            5210,
            SNAT_IP,
            sport,
            sid_counter,
            500,
            400,
        );
        let entry = crate::server::helpers::build_synced_session_entry(&req, &zones, 0)
            .expect("build_synced_session_entry");
        let fwd_key = entry.key.clone();
        assert_eq!(
            coordinator.upsert_synced_session(entry),
            SyncedImportOutcome::Applied
        );
        set_rgs(&coordinator, true, true);
        if promote_first {
            coordinator.sessions.synced.with_entry_mut(&fwd_key, |e| {
                if let Some(row) = e {
                    row.origin = SessionOrigin::SharedPromote;
                }
            });
        }
        let mut withdrawn = base_forwarding.clone();
        withdrawn.source_nat_rules.clear();
        let now_secs = crate::afxdp::monotonic_nanos() / 1_000_000_000;
        let ha = owner_ha(now_secs);
        let mut w_rev = SessionTable::new();
        w_rev.set_session_id_namespace(1, 4);
        w_rev.set_forwarding_revalidation_gen(8, 9);
        let (rev_frame, rev_meta) = build_v4_packet_and_meta(
            PROTO_TCP,
            WAN_UNIT_IFINDEX,
            80,
            WAN_HOST,
            SNAT_IP,
            5210,
            sport,
            WAN_DST_MAC,
            8,
        );
        let mut b_rev = bindings();
        let (_batch, dbg_rev, _) = txn_run_multi_binding_with_shared_maps(
            &mut b_rev,
            WAN,
            &mut w_rev,
            &withdrawn,
            &ha,
            &rev_frame,
            rev_meta,
            &coordinator.sessions.synced,
            &coordinator.sessions.nat,
            &coordinator.sessions.forward_wire,
            &coordinator.sessions.owner_rg_indexes,
            8,
            4,
        );
        assert_eq!(
            dbg_rev.snat_revoked_sessions, 1,
            "negative control ({label}): withdrawn SNAT rules MUST still revoke"
        );
        assert_eq!(
            b_rev[LAN].live.tx_packets.load(Ordering::Relaxed),
            0,
            "negative control ({label}): withdrawn reply must be dropped"
        );
    }

    // 2. #16217 parity: established SyncImport with carried counters vs zero counters
    //    under a non-withdrawal FIB-only egress mismatch (unmapped egress_ifindex = 999).
    for (label, fwd_pkts, rev_pkts, want_revoked, want_tx) in [
        ("established_with_traffic_declines", 720_449u64, 61_823u64, 0u64, 1u64),
        ("trafficless_revokes", 0u64, 0u64, 1u64, 0u64),
    ] {
        sid_counter += 1;
        let sport = 43_500 + (sid_counter as u16 & 0xff);
        let (coordinator, _queues, _rx) = make_coordinator(6, base_forwarding.clone());
        set_rgs(&coordinator, false, false);
        let req = build_ha_request(
            PROTO_TCP,
            LAN_HOST,
            sport,
            5210,
            SNAT_IP,
            sport,
            sid_counter,
            fwd_pkts,
            rev_pkts,
        );
        let entry = crate::server::helpers::build_synced_session_entry(&req, &zones, 0)
            .expect("build_synced_session_entry");
        let fwd_key = entry.key.clone();
        assert_eq!(
            coordinator.upsert_synced_session(entry),
            SyncedImportOutcome::Applied
        );
        // Simulate unmapped/stale FIB egress on the shared forward row (not rule withdrawal),
        // with no #19187 peer_egress_ifindex fallback so #16217 alone decides.
        coordinator.sessions.synced.with_entry_mut(&fwd_key, |e| {
            if let Some(row) = e {
                row.decision.resolution.egress_ifindex = 999;
                row.decision.resolution.tx_ifindex = 999;
                row.metadata.peer_egress_ifindex = None;
            }
        });
        set_rgs(&coordinator, true, true);
        let now_secs = crate::afxdp::monotonic_nanos() / 1_000_000_000;
        let ha = owner_ha(now_secs);
        let mut w_rev = SessionTable::new();
        w_rev.set_session_id_namespace(1, 4);
        w_rev.set_forwarding_revalidation_gen(7, 9);
        let (rev_frame, rev_meta) = build_v4_packet_and_meta(
            PROTO_TCP,
            WAN_UNIT_IFINDEX,
            80,
            WAN_HOST,
            SNAT_IP,
            5210,
            sport,
            WAN_DST_MAC,
            7,
        );
        let mut b_rev = bindings();
        let (_batch, dbg_rev, _) = txn_run_multi_binding_with_shared_maps(
            &mut b_rev,
            WAN,
            &mut w_rev,
            &coordinator.forwarding,
            &ha,
            &rev_frame,
            rev_meta,
            &coordinator.sessions.synced,
            &coordinator.sessions.nat,
            &coordinator.sessions.forward_wire,
            &coordinator.sessions.owner_rg_indexes,
            7,
            4,
        );
        assert_eq!(
            dbg_rev.snat_revoked_sessions, want_revoked,
            "#16217 shared parity ({label}): unexpected revocation outcome"
        );
        assert_eq!(
            b_rev[LAN].live.tx_packets.load(Ordering::Relaxed),
            want_tx,
            "#16217 shared parity ({label}): unexpected LAN tx count"
        );
    }

    // --- Part D: Security Matrix — ALL 7 invalidation classes MUST revoke on BOTH
    //     established traffic-carrying SyncImport AND SharedPromote shared companions ---
    // Helper: publish a forward + synthesized reverse pair in `shared_sessions`, install
    // ONLY the reverse row in `w_rev` (`canonical_key == None`), and run production
    // `source_nat_revocation_on_session_hit_with_demotion_window`.
    let now_secs = crate::afxdp::monotonic_nanos() / 1_000_000_000;
    let ha_owner = owner_ha(now_secs);
    let ha_split = crate::afxdp::tests_split_rg_failback_18531::split_ha(now_secs);
    let run_shared_rev_reval = |forwarding: &ForwardingState,
                                ha: &BTreeMap<i32, crate::afxdp::HAGroupRuntime>,
                                fwd: SyncedSessionEntry,
                                rev_override: Option<SyncedSessionEntry>,
                                local_rev_closing: bool,
                                arrival_ifindex: u32,
                                arrival_vlan: u16,
                                fabric_link: bool|
     -> Option<(Option<SessionKey>, bool)> {
        let shared = Arc::new(crate::afxdp::ShardedSharedSessions::new());
        let rev = rev_override.unwrap_or_else(|| {
            let rev_key = reverse_session_key(&fwd.key, fwd.decision.nat);
            let mut rev_meta = fwd.metadata.clone();
            rev_meta.is_reverse = true;
            rev_meta.forward_ingress_vlan_id = None;
            std::mem::swap(&mut rev_meta.ingress_zone, &mut rev_meta.egress_zone);
            SyncedSessionEntry {
                key: rev_key,
                decision: crate::afxdp::SessionDecision {
                    nat: fwd.decision.nat.reverse(
                        fwd.key.src_ip,
                        fwd.key.dst_ip,
                        fwd.key.src_port,
                        fwd.key.dst_port,
                    ),
                    ..fwd.decision
                },
                metadata: rev_meta,
                ..fwd.clone()
            }
        });
        let rev_key = rev.key.clone();
        let rev_dec = rev.decision;
        let rev_meta = rev.metadata.clone();
        let rev_origin = rev.origin;
        let rev_static = rev.source_nat_static;
        shared.insert(fwd.key.clone(), fwd);
        shared.insert(rev_key.clone(), rev.clone());

        let mut w_rev = SessionTable::new();
        w_rev.set_session_id_namespace(1, 4);
        w_rev.set_forwarding_revalidation_gen(8, 9);
        assert!(w_rev.upsert_synced_with_origin(rev.into_session_install(1_000_000), false));
        if local_rev_closing {
            w_rev.mark_closing_for_test(&rev_key);
        }
        assert!(
            w_rev
                .entry_with_origin_quiet(&reverse_session_key(&rev_key, rev_dec.nat))
                .is_none(),
            "fixture: W_rev holds no local forward companion"
        );
        let flow = SessionFlow {
            src_ip: rev_key.src_ip,
            dst_ip: rev_key.dst_ip,
            forward_key: rev_key.clone(),
        };
        crate::afxdp::poll_descriptor::source_nat_revocation_for_test(
            forwarding,
            &mut w_rev,
            &rev_key,
            &rev_meta,
            arrival_ifindex,
            arrival_vlan,
            rev_dec,
            &flow,
            rev_origin,
            rev_static,
            2_000_000,
            fabric_link,
            Some((ha, now_secs)),
            Some(&shared),
            4,
        )
    };

    for (orig_label, origin) in [
        ("SyncImport", SessionOrigin::SyncImport),
        ("SharedPromote", SessionOrigin::SharedPromote),
    ] {
        // Base established, traffic-carrying forward synced row (interface SNAT).
        let make_base_fwd = |sid: u64, client: Ipv4Addr, sport: u16, snat_ip: Ipv4Addr, snat_port: u16| {
            let req = build_ha_request(
                PROTO_TCP,
                client,
                sport,
                5210,
                snat_ip,
                snat_port,
                sid,
                500,
                400,
            );
            let mut e = crate::server::helpers::build_synced_session_entry(&req, &zones, 0)
                .expect("build_synced_session_entry");
            e.origin = origin;
            e
        };

        // Class 1: Static-vs-dynamic provenance mismatch (`stored_static == Some(false)`
        //          with a same-tuple static SNAT rule added).
        {
            sid_counter += 1;
            let sport = 44_100 + (sid_counter as u16 & 0xff);
            let fwd = make_base_fwd(sid_counter, LAN_HOST, sport, SNAT_IP, sport);
            let mut fwd_static_added = base_forwarding.clone();
            fwd_static_added.static_nat = crate::nat::StaticNatTable::from_snapshots(
                &[crate::StaticNATRuleSnapshot {
                    name: "same-tuple-static-18792".to_string(),
                    from_zone: "wan".to_string(),
                    external_ip: SNAT_IP.to_string(),
                    internal_ip: LAN_HOST.to_string(),
                    match_destination_port: sport,
                    mapped_port: sport,
                    ..Default::default()
                }],
                &crate::nat::NatCounterStore::default(),
            );
            assert!(
                run_shared_rev_reval(
                    &fwd_static_added,
                    &ha_owner,
                    fwd,
                    None,
                    false,
                    WAN_UNIT_IFINDEX as u32,
                    80,
                    false,
                )
                .is_some(),
                "{orig_label} class 1 (static-vs-dynamic provenance mismatch) MUST revoke"
            );
        }

        // Class 2: Static SNAT withdrawn (`stored_static == Some(true)` with no static rule).
        {
            sid_counter += 1;
            let sport = 44_200 + (sid_counter as u16 & 0xff);
            let mut fwd = make_base_fwd(sid_counter, LAN_HOST, sport, SNAT_IP, sport);
            fwd.source_nat_static = Some(true);
            assert!(
                run_shared_rev_reval(
                    &base_forwarding,
                    &ha_owner,
                    fwd,
                    None,
                    false,
                    WAN_UNIT_IFINDEX as u32,
                    80,
                    false,
                )
                .is_some(),
                "{orig_label} class 2 (static SNAT withdrawn) MUST revoke"
            );
        }

        // Class 3: Missing provenance (`stored_static == None`, incl. HA-imported NPTv6 shape).
        {
            sid_counter += 1;
            let sport = 44_300 + (sid_counter as u16 & 0xff);
            let mut fwd = make_base_fwd(sid_counter, LAN_HOST, sport, SNAT_IP, sport);
            fwd.source_nat_static = None;
            assert!(
                run_shared_rev_reval(
                    &base_forwarding,
                    &ha_owner,
                    fwd,
                    None,
                    false,
                    WAN_UNIT_IFINDEX as u32,
                    80,
                    false,
                )
                .is_some(),
                "{orig_label} class 3 (missing provenance None) MUST revoke"
            );
        }

        // Class 4: NAT64 prefix/rule withdrawn.
        {
            sid_counter += 1;
            let sport = 44_400 + (sid_counter as u16 & 0xff);
            let mut fwd = make_base_fwd(sid_counter, LAN_HOST, sport, SNAT_IP, sport);
            fwd.key.addr_family = libc::AF_INET6 as u8;
            fwd.key.src_ip = IpAddr::V6("2001:db8:61::102".parse().unwrap());
            fwd.key.dst_ip = IpAddr::V6("64:ff9b::ac10:50c8".parse().unwrap());
            fwd.decision.nat.nat64 = true;
            fwd.decision.nat.rewrite_src = Some(IpAddr::V4(POOL_SNAT_IP));
            fwd.decision.nat.rewrite_dst = Some(IpAddr::V4(WAN_HOST));
            fwd.source_nat_static = None;
            let mut no_nat64 = base_forwarding.clone();
            no_nat64.nat64 = crate::nat64::Nat64State::default();
            assert!(
                run_shared_rev_reval(
                    &no_nat64,
                    &ha_owner,
                    fwd,
                    None,
                    false,
                    WAN_UNIT_IFINDEX as u32,
                    80,
                    false,
                )
                .is_some(),
                "{orig_label} class 4 (NAT64 rule withdrawn) MUST revoke"
            );
        }

        // Class 5: NPTv6 rule withdrawn.
        {
            sid_counter += 1;
            let sport = 44_500 + (sid_counter as u16 & 0xff);
            let mut fwd = make_base_fwd(sid_counter, LAN_HOST, sport, SNAT_IP, sport);
            fwd.key.addr_family = libc::AF_INET6 as u8;
            fwd.key.src_ip = IpAddr::V6("fd00:61::102".parse().unwrap());
            fwd.key.dst_ip = IpAddr::V6("2001:db8:80::200".parse().unwrap());
            fwd.decision.nat.nptv6 = true;
            fwd.decision.nat.rewrite_src = Some(IpAddr::V6("2001:db8:61::102".parse().unwrap()));
            fwd.decision.nat.rewrite_src_port = None;
            fwd.source_nat_static = None;
            let mut no_nptv6 = base_forwarding.clone();
            no_nptv6.nptv6 = Default::default();
            assert!(
                run_shared_rev_reval(
                    &no_nptv6,
                    &ha_owner,
                    fwd,
                    None,
                    false,
                    WAN_UNIT_IFINDEX as u32,
                    80,
                    false,
                )
                .is_some(),
                "{orig_label} class 5 (NPTv6 rule withdrawn) MUST revoke"
            );
        }

        // Class 6: Composed DNAT+SNAT destination rule withdrawn (`!destination_valid`).
        {
            sid_counter += 1;
            let sport = 44_600 + (sid_counter as u16 & 0xff);
            let mut fwd = make_base_fwd(sid_counter, LAN_HOST, sport, SNAT_IP, sport);
            fwd.decision.nat.rewrite_dst = Some(IpAddr::V4(Ipv4Addr::new(172, 16, 80, 201)));
            fwd.decision.nat.rewrite_dst_port = Some(8443);
            assert!(
                run_shared_rev_reval(
                    &base_forwarding,
                    &ha_owner,
                    fwd,
                    None,
                    false,
                    WAN_UNIT_IFINDEX as u32,
                    80,
                    false,
                )
                .is_some(),
                "{orig_label} class 6 (DNAT withdrawn) MUST revoke"
            );
        }

        // Class 7a: Dynamic SNAT rebound (even with `nat_scope_ifindex == None`!).
        {
            sid_counter += 1;
            let sport = 44_700 + (sid_counter as u16 & 0xff);
            let mut fwd = make_base_fwd(
                sid_counter,
                POOL_CLIENT,
                sport,
                Ipv4Addr::new(172, 16, 80, 99),
                34_567,
            );
            fwd.metadata.nat_scope_ifindex = None;
            assert!(
                run_shared_rev_reval(
                    &base_forwarding,
                    &ha_owner,
                    fwd,
                    None,
                    false,
                    WAN_UNIT_IFINDEX as u32,
                    80,
                    false,
                )
                .is_some(),
                "{orig_label} class 7a (dynamic SNAT rebound with nat_scope_ifindex=None) MUST revoke"
            );
        }

        // Class 7b: Dynamic SNAT allocation conflict (`InvalidAllocationConflict`).
        {
            sid_counter += 1;
            let sport = 44_800 + (sid_counter as u16 & 0xff);
            let pool_port = 35_001u16;
            let fwd = make_base_fwd(sid_counter, POOL_CLIENT, sport, POOL_SNAT_IP, pool_port);
            let conflict_forwarding = base_forwarding.clone();
            // Another live flow already owns `(POOL_SNAT_IP, pool_port)` in the pool allocator.
            let pool_rule = conflict_forwarding
                .source_nat_rules
                .iter()
                .find(|r| r.name == "pool-snat")
                .expect("pool-snat rule");
            let other_flow = SourceNatFlowKey {
                protocol: PROTO_TCP,
                src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 242)),
                dst_ip: IpAddr::V4(WAN_HOST),
                src_port: 55_555,
                dst_port: 5210,
                routing_scope: 0,
            };
            assert!(
                pool_rule.pool_allocator.reserve_flow(
                    other_flow,
                    TranslatedTuple {
                        ip: IpAddr::V4(POOL_SNAT_IP),
                        port: pool_port,
                    },
                    0,
                    false,
                    1_000_000,
                    NatHolder::Worker(0),
                ),
                "fixture: conflicting flow reserves the translated tuple"
            );
            let res = run_shared_rev_reval(
                &conflict_forwarding,
                &ha_owner,
                fwd,
                None,
                false,
                WAN_UNIT_IFINDEX as u32,
                80,
                false,
            );
            assert_eq!(
                res,
                Some((None, true)),
                "{orig_label} class 7b (InvalidAllocationConflict) MUST revoke with allocation_conflict=true"
            );
        }
    }

    // SharedPromote with StructuralUnmappedEgress (`egress_ifindex = 999`) MUST revoke
    // (only unpromoted cluster-synced `is_cluster_synced_origin()` rows may decline).
    {
        sid_counter += 1;
        let sport = 45_001u16;
        let req = build_ha_request(
            PROTO_TCP,
            LAN_HOST,
            sport,
            5210,
            SNAT_IP,
            sport,
            sid_counter,
            500,
            400,
        );
        let mut fwd = crate::server::helpers::build_synced_session_entry(&req, &zones, 0)
            .expect("build_synced_session_entry");
        fwd.origin = SessionOrigin::SharedPromote;
        fwd.decision.resolution.egress_ifindex = 999;
        fwd.decision.resolution.tx_ifindex = 999;
        fwd.metadata.peer_egress_ifindex = None;
        assert!(
            run_shared_rev_reval(
                &base_forwarding,
                &ha_owner,
                fwd,
                None,
                false,
                WAN_UNIT_IFINDEX as u32,
                80,
                false,
            )
            .is_some(),
            "SharedPromote with unmapped egress MUST NOT take the unpromoted cluster-synced #16217 decline"
        );
    }

    // SyncImport with StructuralUnmappedEgress MUST still revoke when all dynamic SNAT rules are withdrawn.
    {
        sid_counter += 1;
        let sport = 45_002u16;
        let req = build_ha_request(
            PROTO_TCP,
            LAN_HOST,
            sport,
            5210,
            SNAT_IP,
            sport,
            sid_counter,
            500,
            400,
        );
        let mut fwd = crate::server::helpers::build_synced_session_entry(&req, &zones, 0)
            .expect("build_synced_session_entry");
        fwd.decision.resolution.egress_ifindex = 999;
        fwd.decision.resolution.tx_ifindex = 999;
        fwd.metadata.peer_egress_ifindex = None;
        let mut withdrawn = base_forwarding.clone();
        withdrawn.source_nat_rules.clear();
        assert!(
            run_shared_rev_reval(
                &withdrawn,
                &ha_owner,
                fwd,
                None,
                false,
                WAN_UNIT_IFINDEX as u32,
                80,
                false,
            )
            .is_some(),
            "SyncImport with unmapped egress + withdrawn dynamic SNAT rules MUST revoke"
        );
    }

    // --- Part E: Closing reverse half MUST disable `shared_forward_established_with_traffic` ---
    for (label, shared_rev_close_class, local_rev_closing) in [
        ("shared_reverse_closing", crate::session::TcpCloseClass::Closing.to_wire(), false),
        ("local_reverse_closing", 0u8, true),
    ] {
        sid_counter += 1;
        let sport = 45_100 + (sid_counter as u16 & 0xff);
        let req = build_ha_request(
            PROTO_TCP,
            LAN_HOST,
            sport,
            5210,
            SNAT_IP,
            sport,
            sid_counter,
            500,
            400,
        );
        let mut fwd = crate::server::helpers::build_synced_session_entry(&req, &zones, 0)
            .expect("build_synced_session_entry");
        fwd.decision.resolution.egress_ifindex = 999;
        fwd.decision.resolution.tx_ifindex = 999;
        fwd.metadata.peer_egress_ifindex = None;
        let rev_key = reverse_session_key(&fwd.key, fwd.decision.nat);
        let mut rev_meta = fwd.metadata.clone();
        rev_meta.is_reverse = true;
        rev_meta.forward_ingress_vlan_id = None;
        std::mem::swap(&mut rev_meta.ingress_zone, &mut rev_meta.egress_zone);
        let mut rev = SyncedSessionEntry {
            key: rev_key,
            decision: crate::afxdp::SessionDecision {
                nat: fwd.decision.nat.reverse(
                    fwd.key.src_ip,
                    fwd.key.dst_ip,
                    fwd.key.src_port,
                    fwd.key.dst_port,
                ),
                ..fwd.decision
            },
            metadata: rev_meta,
            ..fwd.clone()
        };
        rev.tcp_close_class = shared_rev_close_class;
        assert!(
            run_shared_rev_reval(
                &base_forwarding,
                &ha_owner,
                fwd,
                Some(rev),
                local_rev_closing,
                WAN_UNIT_IFINDEX as u32,
                80,
                false,
            )
            .is_some(),
            "closing reverse half ({label}) MUST NOT decline via shared_forward_established_with_traffic"
        );
    }

    // --- Part F: Split-RG Planned Move Matrix via SyncImport / SharedPromote shared companions ---
    const FALLBACK_WAN_UNIT_IFINDEX: i32 = 13; // reth0.50 in fw1 snapshot
    for (orig_label, origin) in [
        ("SyncImport", SessionOrigin::SyncImport),
        ("SharedPromote", SessionOrigin::SharedPromote),
    ] {
        // 1. FabricRedirect and HAInactive stored on shared forward companion -> decline (None).
        for (disp_label, disposition) in [
            ("FabricRedirect", ForwardingDisposition::FabricRedirect),
            ("HAInactive", ForwardingDisposition::HAInactive),
        ] {
            sid_counter += 1;
            let sport = 45_200 + (sid_counter as u16 & 0xff);
            let req = build_ha_request(
                PROTO_TCP,
                LAN_HOST,
                sport,
                5210,
                SNAT_IP,
                sport,
                sid_counter,
                10,
                10,
            );
            let mut fwd = crate::server::helpers::build_synced_session_entry(&req, &zones, 0)
                .expect("build_synced_session_entry");
            fwd.origin = origin;
            fwd.decision.resolution.disposition = disposition;
            if disposition == ForwardingDisposition::FabricRedirect {
                fwd.decision.resolution.egress_ifindex =
                    crate::afxdp::tests_split_rg_failback_18531::FABRIC_IFINDEX;
            }
            assert!(
                run_shared_rev_reval(
                    &base_forwarding,
                    &ha_split,
                    fwd,
                    None,
                    false,
                    WAN_UNIT_IFINDEX as u32,
                    80,
                    false,
                )
                .is_none(),
                "split-RG {orig_label}/{disp_label} shared companion MUST decline cleanly"
            );
        }

        // 2. #19187 Arm 2 (post-activation pre-FRR override): RG1 active locally, shared forward
        //    has fallback egress reth0.50 (13) with `peer_egress_ifindex = Some(14)` (reth0.80),
        //    reply arrives on reth0.80 -> valid SNAT passes; withdrawn SNAT STILL revokes!
        {
            sid_counter += 1;
            let sport = 45_300 + (sid_counter as u16 & 0xff);
            let req = build_ha_request(
                PROTO_TCP,
                LAN_HOST,
                sport,
                5210,
                SNAT_IP,
                sport,
                sid_counter,
                0,
                0,
            );
            let mut fwd = crate::server::helpers::build_synced_session_entry(&req, &zones, 0)
                .expect("build_synced_session_entry");
            fwd.origin = origin;
            fwd.decision.resolution.egress_ifindex = FALLBACK_WAN_UNIT_IFINDEX;
            fwd.metadata.peer_egress_ifindex = std::num::NonZeroI32::new(WAN_UNIT_IFINDEX);
            assert!(
                run_shared_rev_reval(
                    &base_forwarding,
                    &ha_owner,
                    fwd.clone(),
                    None,
                    false,
                    WAN_UNIT_IFINDEX as u32,
                    80,
                    false,
                )
                .is_none(),
                "#19187 Arm 2 ({orig_label}): valid SNAT on peer_egress_ifindex MUST survive"
            );
            let mut withdrawn = base_forwarding.clone();
            withdrawn.source_nat_rules.clear();
            assert!(
                run_shared_rev_reval(
                    &withdrawn,
                    &ha_owner,
                    fwd,
                    None,
                    false,
                    WAN_UNIT_IFINDEX as u32,
                    80,
                    false,
                )
                .is_some(),
                "#19187 Arm 2 ({orig_label}): withdrawn SNAT MUST still revoke"
            );
        }
    }

    // 3. #19187 Arm 1 (non-owner peer-egress divergence): RG1 inactive, shared SyncImport
    //    forward has fallback egress reth0.50 (13) with `peer_egress_ifindex = Some(14)` -> decline.
    {
        sid_counter += 1;
        let sport = 45_401u16;
        let req = build_ha_request(
            PROTO_TCP,
            LAN_HOST,
            sport,
            5210,
            SNAT_IP,
            sport,
            sid_counter,
            0,
            0,
        );
        let mut fwd = crate::server::helpers::build_synced_session_entry(&req, &zones, 0)
            .expect("build_synced_session_entry");
        fwd.origin = SessionOrigin::SyncImport;
        fwd.decision.resolution.egress_ifindex = FALLBACK_WAN_UNIT_IFINDEX;
        fwd.metadata.peer_egress_ifindex = std::num::NonZeroI32::new(WAN_UNIT_IFINDEX);
        assert!(
            run_shared_rev_reval(
                &base_forwarding,
                &ha_split,
                fwd,
                None,
                false,
                WAN_UNIT_IFINDEX as u32,
                80,
                false,
            )
            .is_none(),
            "#19187 Arm 1 (SyncImport non-owner divergence) MUST decline cleanly"
        );
    }
}

/// #18792 RG1-split regression (live 3-for-3 on loss/tcp/udp at 09bdb7e6e3):
/// When RG1 (WAN `reth0.80`) moves `fw1 -> fw0` while RG2 (LAN `reth1.0`) stays
/// on `fw1`, `fw0` receives WAN replies (`R_wire`), un-SNATs them to the
/// pre-NAT reply tuple `R_canonical` (`WAN_HOST -> LAN_HOST`), and redirects
/// `R_canonical` over the fabric link (`ge-7-0-0`) to `fw1`.
///
/// Under #18792 lazy per-worker materialization, when `R_canonical` lands on a
/// fabric worker `W_rev_fab != W_fwd` that does not hold `F` locally:
/// 1. `W_rev_fab` misses `shared_sessions[R_canonical]` and synthesizes
///    `R_canonical` via `install_reverse_session_from_forward_match` from
///    `shared_nat_sessions[R_canonical]`.
/// 2. `source_nat_revocation_on_session_hit_with_demotion_window` sees
///    `NoLocalEntry` for `F` and calls `shared_forward_companion_for_reverse_hit`.
/// 3. Pre-fix, `shared_forward_companion_for_reverse_hit` checked ONLY
///    `reverse_session_key(&F, F.nat) == *reverse_key` (`R_wire != R_canonical`)
///    and returned `None`, falling into the sessionless `NoLocalEntry` arm with
///    `forward_egress_ifindex = 4` (`ge-7-0-0`, not in `forwarding.egress`) and
///    revoking EVERY reply with `StaleSourceNat` (`canonical_key: None`) —
///    dropping 100% of RG1 Group 1c UDP probe replies and stalling every
///    split-RSS TCP stream on `fw1`.
///
/// Covers:
/// - RG1 Group 1c UDP probe created on `W_fwd`, RG1 demoted, de-SNAT'd fabric
///   reply `R_canonical` on `W_rev_fab != W_fwd` (Packet 1 synthesize + Packet 2
///   steady hit) -> 0 `StaleSourceNat`, delivered to LAN;
/// - Split-RSS TCP stream (`fw0`-synced `F` promoted on `W_fwd` during crash
///   takeover, then RG1 demoted) with de-SNAT'd fabric reply `R_canonical` on
///   `W_rev_fab != W_fwd` -> 0 `StaleSourceNat`, delivered to LAN;
/// - Active-RG withdrawn-SNAT negative control -> STILL revokes (`StaleSourceNat`);
/// - `#18718` stale-incarnation negative control (`R_canonical` carrying an old
///   `session_id` after `F` is replaced by a new flow on the same tuple) -> MUST
///   NOT borrow the new forward row (`StaleSourceNat`, dropped).
#[test]
fn rg1_split_fabric_canonical_reply_on_different_worker_survives_18792() {
    use crate::afxdp::tests_split_rg_failback_18531::{
        FABRIC, FABRIC_IFINDEX, LAN, LAN_HOST, LAN_IFINDEX, SNAT_IP, WAN_HOST, bindings,
        fw1_owner_forwarding, imported_pair_entry, owner_ha, set_flow, split_ha,
    };
    use crate::afxdp::tests_support::{
        build_txn_tcp_syn_frame_v4, build_udp_frame_v4_full, txn_meta_v4,
        txn_run_multi_binding_with_shared_maps,
    };

    const LOCAL_FABRIC_MAC: [u8; 6] = [0x10, 0x66, 0x6a, 0x3f, 0x67, 0x60];
    const LAN_ROUTER_MAC: [u8; 6] = [0x02, 0xbf, 0x72, 0x16, 0x02, 0x03];
    const UDP_SPORT: u16 = 53055;
    const UDP_DPORT: u16 = 6201;
    const TCP_SPORT: u16 = 44826;
    const TCP_DPORT: u16 = 5211;
    const TCP_ACK: u8 = crate::tcp_flags::TCP_ACK;

    let mut forwarding = fw1_owner_forwarding();
    forwarding
        .neighbors
        .entry((LAN_IFINDEX, IpAddr::V4(LAN_HOST)))
        .or_insert(crate::afxdp::NeighborEntry {
            mac: [0x10, 0x66, 0x6a, 0xfd, 0x4b, 0x5c],
        });
    let now_ns = crate::afxdp::monotonic_nanos();
    let now_secs = now_ns / 1_000_000_000;
    let ha_owner = owner_ha(now_secs);
    let ha_split = split_ha(now_secs);
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::default());

    let build_udp_frame = |dst_mac: [u8; 6], src: Ipv4Addr, dst: Ipv4Addr, sp: u16, dp: u16| {
        let mut frame = build_udp_frame_v4_full(dst_mac, src, dst, 64);
        let l4 = 14 + 20;
        frame[l4..l4 + 2].copy_from_slice(&sp.to_be_bytes());
        frame[l4 + 2..l4 + 4].copy_from_slice(&dp.to_be_bytes());
        frame[l4 + 6..l4 + 8].copy_from_slice(&0u16.to_be_bytes());
        frame
    };

    let build_fabric_udp_reply = |fwd: &ForwardingState, sp: u16, dp: u16| {
        let mut frame = build_udp_frame(LOCAL_FABRIC_MAC, WAN_HOST, LAN_HOST, sp, dp);
        let [_, _, hi, lo] = fwd.zone_name_to_id["wan"].to_be_bytes();
        frame[6..12].copy_from_slice(&[
            0x02,
            0xbf,
            0x72,
            crate::afxdp::FABRIC_ZONE_MAC_MAGIC,
            hi,
            lo,
        ]);
        let mut meta = txn_meta_v4(FABRIC_IFINDEX as u32, 0, frame.len() as u16);
        meta.protocol = PROTO_UDP;
        set_flow(&mut meta, IpAddr::V4(WAN_HOST), IpAddr::V4(LAN_HOST), sp, dp);
        (frame, meta)
    };

    let build_fabric_tcp_reply = |fwd: &ForwardingState, sp: u16, dp: u16| {
        let mut frame =
            build_txn_tcp_syn_frame_v4(WAN_HOST, LAN_HOST, sp, dp, TCP_ACK, LOCAL_FABRIC_MAC);
        let [_, _, hi, lo] = fwd.zone_name_to_id["wan"].to_be_bytes();
        frame[6..12].copy_from_slice(&[
            0x02,
            0xbf,
            0x72,
            crate::afxdp::FABRIC_ZONE_MAC_MAGIC,
            hi,
            lo,
        ]);
        let mut meta = txn_meta_v4(FABRIC_IFINDEX as u32, TCP_ACK, frame.len() as u16);
        set_flow(&mut meta, IpAddr::V4(WAN_HOST), IpAddr::V4(LAN_HOST), sp, dp);
        (frame, meta)
    };

    // -------------------------------------------------------------------------
    // Case 1: RG1 Group 1c UDP probe created on W_fwd (W4), RG1 demoted fw1->fw0,
    //         de-SNAT'd fabric reply R_canonical lands on W_rev_fab (W5 != W4).
    // -------------------------------------------------------------------------
    {
        let shared_sessions = Arc::new(crate::afxdp::ShardedSharedSessions::new());
        let shared_nat = Arc::new(std::sync::Mutex::new(crate::afxdp::types::FastMap::default()));
        let shared_wire =
            Arc::new(std::sync::Mutex::new(crate::afxdp::types::FastMap::default()));
        let shared_owner_rg = crate::afxdp::SharedSessionOwnerRgIndexes::default();

        let mut w_fwd = SessionTable::new();
        w_fwd.set_session_id_namespace(1, 4);
        w_fwd.set_forwarding_revalidation_gen(7, 9);

        let lan_frame = build_udp_frame(LAN_ROUTER_MAC, LAN_HOST, WAN_HOST, UDP_SPORT, UDP_DPORT);
        let mut lan_meta = txn_meta_v4(LAN_IFINDEX as u32, 0, lan_frame.len() as u16);
        lan_meta.protocol = PROTO_UDP;
        set_flow(
            &mut lan_meta,
            IpAddr::V4(LAN_HOST),
            IpAddr::V4(WAN_HOST),
            UDP_SPORT,
            UDP_DPORT,
        );
        let mut b_create = bindings();
        let (_, dbg_create, _) = txn_run_multi_binding_with_shared_maps(
            &mut b_create,
            LAN,
            &mut w_fwd,
            &forwarding,
            &ha_owner,
            &lan_frame,
            lan_meta,
            &shared_sessions,
            &shared_nat,
            &shared_wire,
            &shared_owner_rg,
            7,
            1,
        );
        assert_eq!(dbg_create.session_miss, 1, "Group 1c UDP probe installs on W_fwd");
        assert_eq!(
            b_create[0].live.tx_packets.load(Ordering::Relaxed),
            1,
            "initial UDP probe exits WAN while fw1 owns RG1+RG2"
        );

        // RG1 moves fw1 -> fw0 (RG2 stays on fw1).
        crate::afxdp::shared_ops::demote_shared_owner_rgs(
            &shared_sessions,
            &shared_nat,
            &shared_wire,
            &shared_owner_rg,
            &forwarding,
            &dynamic_neighbors,
            &[1],
        );

        // W_rev_fab (W5 != W4) holds NO local forward row F.
        let mut w_rev_fab = SessionTable::new();
        w_rev_fab.set_session_id_namespace(1, 5);
        w_rev_fab.set_forwarding_revalidation_gen(7, 10);

        let udp_fwd_key = SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_UDP,
            src_ip: IpAddr::V4(LAN_HOST),
            dst_ip: IpAddr::V4(WAN_HOST),
            src_port: UDP_SPORT,
            dst_port: UDP_DPORT,
            discriminator: Default::default(),
            routing_domain: 0,
        };
        let udp_rev_canonical_key = SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_UDP,
            src_ip: IpAddr::V4(WAN_HOST),
            dst_ip: IpAddr::V4(LAN_HOST),
            src_port: UDP_DPORT,
            dst_port: UDP_SPORT,
            discriminator: Default::default(),
            routing_domain: 0,
        };
        for pkt in 1..=2 {
            let (fab_frame, fab_meta) = build_fabric_udp_reply(&forwarding, UDP_DPORT, UDP_SPORT);
            let mut b_fab = bindings();
            let (_, dbg_fab, _) = txn_run_multi_binding_with_shared_maps(
                &mut b_fab,
                FABRIC,
                &mut w_rev_fab,
                &forwarding,
                &ha_split,
                &fab_frame,
                fab_meta,
                &shared_sessions,
                &shared_nat,
                &shared_wire,
                &shared_owner_rg,
                7,
                2,
            );
            assert_eq!(
                dbg_fab.session_hit, 1,
                "UDP fabric reply pkt {pkt} hits synthesized R_canonical on W_rev_fab"
            );
            assert_eq!(
                dbg_fab.snat_revoked_sessions, 0,
                "UDP Group 1c fabric reply pkt {pkt} on W_rev_fab != W_fwd MUST NOT StaleSourceNat"
            );
            assert_eq!(
                b_fab[LAN].live.tx_packets.load(Ordering::Relaxed),
                1,
                "UDP Group 1c fabric reply pkt {pkt} MUST be delivered to LAN"
            );
            if pkt == 1 {
                assert!(
                    w_rev_fab.entry_with_origin_quiet(&udp_fwd_key).is_none(),
                    "anti-vacuity: W_rev_fab must NOT hold local forward row F"
                );
                assert!(
                    w_rev_fab
                        .entry_with_origin_quiet(&udp_rev_canonical_key)
                        .is_some(),
                    "anti-vacuity: W_rev_fab must hold synthesized R_canonical after pkt 1"
                );
            }
        }

        // Negative control 1: Active-RG withdrawn SNAT MUST STILL revoke on W_rev_fab.
        let mut withdrawn = forwarding.clone();
        withdrawn.source_nat_rules.clear();
        let (fab_frame, mut fab_meta) = build_fabric_udp_reply(&withdrawn, UDP_DPORT, UDP_SPORT);
        fab_meta.config_generation = 8;
        let mut b_withdrawn = bindings();
        let (_, dbg_withdrawn, _) = txn_run_multi_binding_with_shared_maps(
            &mut b_withdrawn,
            FABRIC,
            &mut w_rev_fab,
            &withdrawn,
            &ha_owner,
            &fab_frame,
            fab_meta,
            &shared_sessions,
            &shared_nat,
            &shared_wire,
            &shared_owner_rg,
            8,
            3,
        );
        assert_eq!(
            dbg_withdrawn.snat_revoked_sessions, 1,
            "active-RG negative control: withdrawn SNAT on R_canonical MUST still revoke"
        );
        assert_eq!(
            b_withdrawn[LAN].live.tx_packets.load(Ordering::Relaxed),
            0,
            "active-RG negative control: withdrawn SNAT reply MUST be dropped"
        );

        // Negative control 2 (#18718): Replacing F in shared_sessions with a new
        // incarnation (`session_id` changed) MUST reject W_rev_fab's old R_canonical.
        let fwd_key = SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_UDP,
            src_ip: IpAddr::V4(LAN_HOST),
            dst_ip: IpAddr::V4(WAN_HOST),
            src_port: UDP_SPORT,
            dst_port: UDP_DPORT,
            discriminator: Default::default(),
            routing_domain: 0,
        };
        shared_sessions.with_entry_mut(&fwd_key, |entry| {
            let f = entry.expect("fixture: shared forward row exists");
            f.session_id = f.session_id.wrapping_add(1);
        });
        let (fab_frame, mut fab_meta) = build_fabric_udp_reply(&forwarding, UDP_DPORT, UDP_SPORT);
        fab_meta.config_generation = 9;
        let mut b_stale_id = bindings();
        let (_, dbg_stale_id, _) = txn_run_multi_binding_with_shared_maps(
            &mut b_stale_id,
            FABRIC,
            &mut w_rev_fab,
            &forwarding,
            &ha_split,
            &fab_frame,
            fab_meta,
            &shared_sessions,
            &shared_nat,
            &shared_wire,
            &shared_owner_rg,
            9,
            4,
        );
        assert_eq!(
            dbg_stale_id.snat_revoked_sessions, 1,
            "#18718 negative control: stale R_canonical incarnation MUST NOT borrow replaced F"
        );
        assert_eq!(
            b_stale_id[LAN].live.tx_packets.load(Ordering::Relaxed),
            0,
            "#18718 negative control: stale R_canonical reply MUST be dropped"
        );
    }

    // -------------------------------------------------------------------------
    // Case 2: Split-RSS TCP stream (fw0-synced F promoted on W_fwd during fw0
    //         crash takeover, then RG1 demoted fw1 -> fw0), de-SNAT'd fabric
    //         reply R_canonical arrives on W_rev_fab != W_fwd.
    // -------------------------------------------------------------------------
    {
        let shared_sessions = Arc::new(crate::afxdp::ShardedSharedSessions::new());
        let shared_nat = Arc::new(std::sync::Mutex::new(crate::afxdp::types::FastMap::default()));
        let shared_wire =
            Arc::new(std::sync::Mutex::new(crate::afxdp::types::FastMap::default()));
        let shared_owner_rg = crate::afxdp::SharedSessionOwnerRgIndexes::default();

        let tcp_key = SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_TCP,
            src_ip: IpAddr::V4(LAN_HOST),
            dst_ip: IpAddr::V4(WAN_HOST),
            src_port: TCP_SPORT,
            dst_port: TCP_DPORT,
            discriminator: Default::default(),
            routing_domain: 0,
        };
        let mut fwd_entry = imported_pair_entry(&forwarding, tcp_key, IpAddr::V4(SNAT_IP));
        fwd_entry.origin = SessionOrigin::SharedPromote;
        fwd_entry.session_id = (3u64 << 48) | 8;
        let rev_wire_entry = crate::afxdp::shared_ops::synthesized_synced_reverse_entry(
            &forwarding,
            &ha_owner,
            &dynamic_neighbors,
            &fwd_entry,
            now_secs,
        )
        .expect("synthesized reverse wire companion");
        publish_shared_session(
            &shared_sessions,
            &shared_nat,
            &shared_wire,
            &shared_owner_rg,
            &fwd_entry,
        );
        publish_shared_session(
            &shared_sessions,
            &shared_nat,
            &shared_wire,
            &shared_owner_rg,
            &rev_wire_entry,
        );

        // RG1 moves fw1 -> fw0 (demotes shared rows to SyncImport, stamps peer_egress_ifindex).
        crate::afxdp::shared_ops::demote_shared_owner_rgs(
            &shared_sessions,
            &shared_nat,
            &shared_wire,
            &shared_owner_rg,
            &forwarding,
            &dynamic_neighbors,
            &[1],
        );

        // W_rev_fab != W_fwd receives de-SNAT'd TCP ACK reply R_canonical on ge-7-0-0.
        let mut w_rev_fab = SessionTable::new();
        w_rev_fab.set_session_id_namespace(1, 5);
        w_rev_fab.set_forwarding_revalidation_gen(7, 11);

        let tcp_rev_canonical_key = SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_TCP,
            src_ip: IpAddr::V4(WAN_HOST),
            dst_ip: IpAddr::V4(LAN_HOST),
            src_port: TCP_DPORT,
            dst_port: TCP_SPORT,
            discriminator: Default::default(),
            routing_domain: 0,
        };
        let tcp_fwd_key = fwd_entry.key.clone();
        for pkt in 1..=2 {
            let (fab_frame, fab_meta) = build_fabric_tcp_reply(&forwarding, TCP_DPORT, TCP_SPORT);
            let mut b_fab = bindings();
            let (_, dbg_fab, _) = txn_run_multi_binding_with_shared_maps(
                &mut b_fab,
                FABRIC,
                &mut w_rev_fab,
                &forwarding,
                &ha_split,
                &fab_frame,
                fab_meta,
                &shared_sessions,
                &shared_nat,
                &shared_wire,
                &shared_owner_rg,
                7,
                2,
            );
            assert_eq!(
                dbg_fab.session_hit, 1,
                "TCP fabric reply pkt {pkt} hits synthesized R_canonical on W_rev_fab"
            );
            assert_eq!(
                dbg_fab.snat_revoked_sessions, 0,
                "TCP split-RSS fabric reply pkt {pkt} on W_rev_fab != W_fwd MUST NOT StaleSourceNat"
            );
            assert_eq!(
                b_fab[LAN].live.tx_packets.load(Ordering::Relaxed),
                1,
                "TCP split-RSS fabric reply pkt {pkt} MUST be delivered to LAN"
            );
            if pkt == 1 {
                assert!(
                    w_rev_fab.entry_with_origin_quiet(&tcp_fwd_key).is_none(),
                    "anti-vacuity: W_rev_fab must NOT hold local forward row F"
                );
                assert!(
                    w_rev_fab
                        .entry_with_origin_quiet(&tcp_rev_canonical_key)
                        .is_some(),
                    "anti-vacuity: W_rev_fab must hold synthesized R_canonical after pkt 1"
                );
            }
        }
    }

    // -------------------------------------------------------------------------
    // Case 3: Hostile-review fail-closed & boundary controls for R_canonical
    //         (S1-F1, S1-F2, S1-F3, S3-F1, S3-F2) + with_three_keys shard dedup.
    // -------------------------------------------------------------------------
    {
        let run_canonical_reval = |fwd_routing_domain: u32,
                                   rev_routing_domain: u32,
                                   reverse_nat_override: Option<NatDecision>,
                                   reverse_static: Option<bool>,
                                   fabric_link: bool,
                                   install_local_rev: bool,
                                   publish_shared_rev_canonical: bool,
                                   wire_rev_override: Option<(u64, u8)>,
                                   unmapped_egress: bool| {
            let shared = Arc::new(crate::afxdp::ShardedSharedSessions::new());
            let fwd_key = SessionKey {
                addr_family: libc::AF_INET as u8,
                protocol: PROTO_TCP,
                src_ip: IpAddr::V4(LAN_HOST),
                dst_ip: IpAddr::V4(WAN_HOST),
                src_port: 46_100,
                dst_port: TCP_DPORT,
                discriminator: Default::default(),
                routing_domain: fwd_routing_domain,
            };
            let mut fwd = imported_pair_entry(&forwarding, fwd_key.clone(), IpAddr::V4(SNAT_IP));
            fwd.origin = SessionOrigin::SyncImport;
            fwd.session_id = (4u64 << 48) | 77;
            fwd.source_nat_static = Some(false);
            fwd.metadata.forward_ingress_vlan_id = None;
            if unmapped_egress {
                fwd.decision.resolution.egress_ifindex = 999;
                fwd.decision.resolution.tx_ifindex = 999;
                fwd.metadata.peer_egress_ifindex = None;
            }
            let rev_wire_key = reverse_session_key(&fwd.key, fwd.decision.nat);
            let mut rev_wire = crate::afxdp::shared_ops::synthesized_synced_reverse_entry(
                &forwarding,
                &ha_owner,
                &dynamic_neighbors,
                &fwd,
                now_secs,
            )
            .expect("synthesized wire reverse");
            assert_eq!(rev_wire.key, rev_wire_key);
            if let Some((sid, close_class)) = wire_rev_override {
                rev_wire.session_id = sid;
                rev_wire.tcp_close_class = close_class;
            }
            let mut rev_canonical_key =
                crate::session::reverse_canonical_key(&fwd.key, fwd.decision.nat);
            rev_canonical_key.routing_domain = rev_routing_domain;
            let expected_rev_nat = fwd.decision.nat.reverse(
                fwd.key.src_ip,
                fwd.key.dst_ip,
                fwd.key.src_port,
                fwd.key.dst_port,
            );
            let rev_nat = reverse_nat_override.unwrap_or(expected_rev_nat);
            let rev_dec = crate::afxdp::SessionDecision {
                resolution: rev_wire.decision.resolution,
                nat: rev_nat,
                install_table_domain: 0,
                install_table_check: 0,
            };
            let mut rev_meta = rev_wire.metadata.clone();
            rev_meta.forward_ingress_vlan_id = Some(0);
            rev_meta.fabric_ingress = false;
            rev_meta.nat_scope_ifindex = Some(LAN_IFINDEX);
            shared.insert(fwd.key.clone(), fwd.clone());
            shared.insert(rev_wire.key.clone(), rev_wire);

            let mut w_rev = SessionTable::new();
            w_rev.set_session_id_namespace(1, 5);
            w_rev.set_forwarding_revalidation_gen(7, 11);
            if install_local_rev {
                assert!(
                    w_rev.install_with_protocol_with_origin_and_source_nat_with_session_id(
                        rev_canonical_key.clone(),
                        rev_dec,
                        rev_meta.clone(),
                        SessionOrigin::ReverseFlow,
                        1_000_000,
                        PROTO_TCP,
                        TCP_ACK,
                        reverse_static,
                        fwd.session_id,
                    )
                );
            }
            if publish_shared_rev_canonical {
                let mut shared_rev = SyncedSessionEntry {
                    key: rev_canonical_key.clone(),
                    decision: rev_dec,
                    metadata: rev_meta.clone(),
                    origin: SessionOrigin::ReverseFlow,
                    protocol: PROTO_TCP,
                    tcp_flags: TCP_ACK,
                    session_id: fwd.session_id,
                    source_nat_static: reverse_static,
                    ..fwd.clone()
                };
                shared_rev.tcp_close_class = 0;
                shared.insert(rev_canonical_key.clone(), shared_rev);
            }

            let flow = SessionFlow {
                src_ip: rev_canonical_key.src_ip,
                dst_ip: rev_canonical_key.dst_ip,
                forward_key: rev_canonical_key.clone(),
            };
            crate::afxdp::poll_descriptor::source_nat_revocation_for_test(
                &forwarding,
                &mut w_rev,
                &rev_canonical_key,
                &rev_meta,
                FABRIC_IFINDEX as u32,
                0,
                rev_dec,
                &flow,
                SessionOrigin::ReverseFlow,
                reverse_static,
                2_000_000,
                fabric_link,
                Some((&ha_split, now_secs)),
                Some(&shared),
                5,
            )
        };

        // Baseline positive: same domain 0, fabric_link=true, matching nat/static/incarnation -> None.
        assert!(
            run_canonical_reval(0, 0, None, Some(false), true, true, true, None, false).is_none(),
            "baseline R_canonical fabric hit must survive"
        );
        // S3-F2 positive: same non-zero routing_domain (1 == 1) -> survives.
        assert!(
            run_canonical_reval(1, 1, None, Some(false), true, true, true, None, false).is_none(),
            "S3-F2: same non-zero routing_domain (1 == 1) on R_canonical must survive"
        );
        // S3-F2 negative: cross-routing-domain (1 vs 2, and 1 vs 0) -> fails closed.
        assert!(
            run_canonical_reval(1, 2, None, Some(false), true, true, true, None, false).is_some(),
            "S3-F2: cross-routing-domain (1 vs 2) on R_canonical must fail closed"
        );
        assert!(
            run_canonical_reval(1, 0, None, Some(false), true, true, true, None, false).is_some(),
            "S3-F2: cross-routing-domain (1 vs 0) on R_canonical must fail closed"
        );
        // S3-F1 negative: mismatched reverse_nat (e.g. port rewrite differs) -> fails closed.
        let wrong_nat = NatDecision {
            rewrite_dst: Some(IpAddr::V4(LAN_HOST)),
            rewrite_dst_port: Some(46_100),
            ..NatDecision::default()
        };
        assert!(
            run_canonical_reval(0, 0, Some(wrong_nat), Some(false), true, true, true, None, false)
                .is_some(),
            "S3-F1: mismatched reverse_nat on R_canonical must fail closed"
        );
        // S1-F2 negative: non-fabric direct arrival (`fabric_link_ingress == false`) -> fails closed.
        assert!(
            run_canonical_reval(0, 0, None, Some(false), false, true, true, None, false).is_some(),
            "S1-F2: direct non-fabric arrival on R_canonical must fail closed"
        );
        // S1-F1 negative: no concrete incarnation (`local == None && rev_opt == None`) -> fails closed.
        assert!(
            run_canonical_reval(0, 0, None, Some(false), true, false, false, None, false).is_some(),
            "S1-F1: R_canonical without concrete local or shared incarnation must fail closed"
        );
        // S1-F1 negative: mismatched `source_nat_static` (`Some(true)` vs `Some(false)`) -> fails closed.
        assert!(
            run_canonical_reval(0, 0, None, Some(true), true, true, true, None, false).is_some(),
            "S1-F1: mismatched source_nat_static on R_canonical must fail closed"
        );
        assert!(
            run_canonical_reval(0, 0, None, None, true, true, true, None, false).is_some(),
            "S1-F1: absent source_nat_static against dynamic F on R_canonical must fail closed"
        );
        // S1-F3 positive control: unmapped egress on open SyncImport + open R_wire takes #16217 decline.
        assert!(
            run_canonical_reval(0, 0, None, Some(false), true, true, true, None, true).is_none(),
            "S1-F3 premise: open SyncImport F + open R_wire takes #16217 unmapped-egress decline"
        );
        // S1-F3 negative: closed `shared_sessions[R_wire]` (`tcp_close_class != 0`) disables #16217 decline.
        assert!(
            run_canonical_reval(
                0,
                0,
                None,
                Some(false),
                true,
                true,
                true,
                Some(((4u64 << 48) | 77, crate::session::TcpCloseClass::Closing.to_wire())),
                true,
            )
            .is_some(),
            "S1-F3: closed shared R_wire must disable #16217 decline on R_canonical"
        );
        // S1-F3 negative: incarnation-mismatched `shared_sessions[R_wire]` fails closed even with mapped egress.
        assert!(
            run_canonical_reval(
                0,
                0,
                None,
                Some(false),
                true,
                true,
                true,
                Some(((4u64 << 48) | 999, 0)),
                false,
            )
            .is_some(),
            "S1-F3: incarnation-mismatched shared R_wire must fail closed on R_canonical"
        );

        // ShardedSharedSessions::with_three_keys dedup & ascending lock-order pin
        // across 1-shard (all equal), 2-shard (two equal), and 3-shard (all distinct) tuples.
        let shared3 = Arc::new(crate::afxdp::ShardedSharedSessions::new());
        let mut keys = Vec::new();
        for port in 1000u16..1500u16 {
            let k = SessionKey {
                addr_family: libc::AF_INET as u8,
                protocol: PROTO_TCP,
                src_ip: IpAddr::V4(LAN_HOST),
                dst_ip: IpAddr::V4(WAN_HOST),
                src_port: port,
                dst_port: TCP_DPORT,
                discriminator: Default::default(),
                routing_domain: 0,
            };
            let mut e = imported_pair_entry(&forwarding, k.clone(), IpAddr::V4(SNAT_IP));
            e.session_id = port as u64;
            shared3.insert(k.clone(), e);
            keys.push(k);
        }
        let k0 = &keys[0];
        let s0 = shared3.shard_index(k0);
        let k_same = keys
            .iter()
            .skip(1)
            .find(|k| shared3.shard_index(k) == s0)
            .expect("pigeonhole: two keys share shard s0");
        let k_diff1 = keys
            .iter()
            .find(|k| shared3.shard_index(k) != s0)
            .expect("distinct shard 1");
        let s1 = shared3.shard_index(k_diff1);
        let k_diff2 = keys
            .iter()
            .find(|k| {
                let s = shared3.shard_index(k);
                s != s0 && s != s1
            })
            .expect("distinct shard 2");
        for (a, b, c) in [
            (k0, k0, k0),
            (k0, k_same, k_diff1),
            (k_diff1, k0, k_same),
            (k_diff2, k_diff1, k0),
        ] {
            let got = shared3.with_three_keys(a, b, c, |e1, e2, e3| {
                (
                    e1.map(|e| e.session_id),
                    e2.map(|e| e.session_id),
                    e3.map(|e| e.session_id),
                )
            });
            assert_eq!(
                got,
                (
                    Some(a.src_port as u64),
                    Some(b.src_port as u64),
                    Some(c.src_port as u64)
                ),
                "with_three_keys must resolve all three entries without self-deadlock"
            );
        }
    }
}
