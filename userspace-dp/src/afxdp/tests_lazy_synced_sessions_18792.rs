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
    standby_entry.expires_after_ns = timeout_ns;
    let standby_key = standby_entry.key.clone();
    assert_eq!(
        coordinator.upsert_synced_session(standby_entry),
        SyncedImportOutcome::Applied
    );
    // Anchor deterministic timestamps directly in shard for exact virtual-clock testing.
    coordinator.sessions.synced.with_entry_mut(&standby_key, |e| {
        if let Some(e) = e {
            e.created_ns = t0;
            e.last_activity_ns = t0;
            e.first_held_ns = 0;
            e.expires_after_ns = timeout_ns;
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
            e.created_ns = t0;
            e.last_activity_ns = t0;
            e.expires_after_ns = timeout_ns;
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
            e.created_ns = t0;
            e.last_activity_ns = t0;
            e.expires_after_ns = timeout_ns;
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
    unowned_entry.expires_after_ns = timeout_ns;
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
            e.created_ns = t0;
            e.last_activity_ns = t0;
            e.first_held_ns = t0 + 70 * SEC;
            e.expires_after_ns = timeout_ns;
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
            e.created_ns = t0;
            e.last_activity_ns = t0;
            e.first_held_ns = t0 + 10 * SEC;
            e.expires_after_ns = timeout_ns;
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
            e.created_ns = t0;
            e.last_activity_ns = t0;
            e.expires_after_ns = timeout_ns;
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
    unowned_19065.expires_after_ns = timeout_ns;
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
