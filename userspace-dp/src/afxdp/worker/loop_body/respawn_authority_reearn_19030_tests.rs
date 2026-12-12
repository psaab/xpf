//! #19030: after a worker respawn/bring-up that preserves `shared_sessions`
//! and replays every locally-owned row as `WorkerLocalImport`, the first
//! packet hit on any worker on a forwarding node re-earns local authority
//! (`SharedPromote`) cleanly so subsequent idle expiry emits Close + HA delete
//! + RT_FLOW SESSION_CLOSE + NAT release exactly once.

use super::*;
use crate::afxdp::testfx::{
    test_forwarding_state_split_rgs, test_key, test_metadata, test_resolution,
};
use crate::protocol::SessionDeltaInfo;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::AtomicU32;
use std::sync::{Arc, Barrier};

const SEC: u64 = 1_000_000_000;
const WORKERS: usize = 3;

struct Worker {
    table: SessionTable,
    queue: Arc<crate::afxdp::WorkerCommandQueue>,
    barrier: super::housekeeping::ClosePermitBarrier,
    overflow: Vec<SessionDelta>,
    recycles: Vec<(u32, u64)>,
    wedged: bool,
    pending_flush: Vec<SessionDelta>,
}

struct ReearnFixture {
    t0: u64,
    coord: crate::afxdp::Coordinator,
    workers: Vec<Worker>,
    recent: Arc<Mutex<VecDeque<SessionDeltaInfo>>>,
    event_stream: Option<crate::event_stream::EventStreamWorkerHandle>,
    event_rx: std::sync::mpsc::Receiver<crate::event_stream::codec::EventFrame>,
    frames: Vec<crate::event_stream::codec::EventFrame>,
    runtime: RuntimeViewChannel,
    rg_epochs: [AtomicU32; crate::afxdp::flow_cache::MAX_RG_EPOCHS],
    pptp: crate::session::pptp_control::PptpControlInbox,
    forwarding: ForwardingState,
    neighbors: Arc<ShardedNeighborMap>,
    fwd_entry: SyncedSessionEntry,
    rev_entry: Option<SyncedSessionEntry>,
}

fn ha_active_rgs(rgs: &[i32], now_ns: u64) -> BTreeMap<i32, HAGroupRuntime> {
    let now_secs = now_ns / SEC;
    let mut ha = BTreeMap::new();
    for &rg in &[1, 2] {
        let active = rgs.contains(&rg);
        ha.insert(
            rg,
            HAGroupRuntime {
                active,
                watchdog_timestamp: now_secs,
                lease: if active {
                    HAGroupRuntime::active_lease_until(now_secs, now_secs)
                } else {
                    Default::default()
                },
            },
        );
    }
    ha
}

fn ha_expired_lease(now_ns: u64) -> BTreeMap<i32, HAGroupRuntime> {
    let now_secs = now_ns / SEC;
    let expired_secs = now_secs.saturating_sub(60);
    let mut ha = BTreeMap::new();
    for rg in [1, 2] {
        ha.insert(
            rg,
            HAGroupRuntime {
                active: true,
                watchdog_timestamp: expired_secs,
                lease: HAGroupRuntime::active_lease_until(expired_secs, expired_secs),
            },
        );
    }
    ha
}

fn forwarding_with_snat_pool() -> ForwardingState {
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
            name: "pool-19030".to_string(),
            from_zone: "lan".to_string(),
            to_zone: "wan".to_string(),
            source_addresses: vec!["0.0.0.0/0".to_string()],
            pool_name: "p19030".to_string(),
            pool_addresses: vec!["203.0.113.30/32".to_string()],
            port_low: 41000,
            port_high: 41000,
            ..crate::SourceNATRuleSnapshot::default()
        }]);
    forwarding
}

fn make_entry(
    key: SessionKey,
    nat: crate::nat::NatDecision,
    origin: SessionOrigin,
    session_id: u64,
    owner_rg_id: i32,
    is_reverse: bool,
    resolution: ForwardingResolution,
) -> SyncedSessionEntry {
    let mut metadata = test_metadata();
    metadata.owner_rg_id = owner_rg_id;
    metadata.is_reverse = is_reverse;
    metadata.inactivity_timeout_ns = Some(60 * SEC);
    if is_reverse {
        std::mem::swap(&mut metadata.ingress_zone, &mut metadata.egress_zone);
    }
    let protocol = key.protocol;
    SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
        key,
        decision: SessionDecision {
            resolution,
            nat,
            install_table_domain: 0,
            install_table_check: 0,
        },
        metadata,
        source_nat_static: if nat.rewrite_src.is_some() {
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
        rev_packets: 12,
        fwd_packets: 12,
        sibling_last_seen_ns: 0,
        last_served_ns: 0,
        pptp_call_ids: 0,
        persistent_lease_hold: None,
    }
}

fn reverse_lan_resolution() -> ForwardingResolution {
    ForwardingResolution {
        disposition: ForwardingDisposition::ForwardCandidate,
        local_ifindex: 0,
        egress_ifindex: 6,
        tx_ifindex: 6,
        tunnel_endpoint_id: 0,
        next_hop: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102))),
        neighbor_mac: Some([0xde, 0xad, 0xbe, 0xef, 0x00, 0x01]),
        src_mac: Some([0x02, 0xbf, 0x72, 0x00, 0x61, 0x01]),
        tx_vlan_id: 0,
        source_ifindex: 0,
        outer_egress_ifindex: 0,
        route_mtu: 0,
        transport_route_mtu: 0,
    }
}

impl ReearnFixture {
    fn new(
        src_port: u16,
        protocol: u8,
        origin: SessionOrigin,
        with_snat: bool,
        with_reverse: bool,
    ) -> Self {
        let t0 = crate::afxdp::neighbor::monotonic_nanos();
        let forwarding = forwarding_with_snat_pool();
        let fwd_key = SessionKey {
            protocol,
            src_port,
            dst_port: 5201,
            ..test_key()
        };
        let fwd_nat = if with_snat {
            crate::nat::NatDecision {
                rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 30))),
                rewrite_src_port: Some(41000),
                ..crate::nat::NatDecision::default()
            }
        } else {
            crate::nat::NatDecision::default()
        };
        let session_id = (1u64 << 48) | u64::from(src_port);
        let fwd_entry = make_entry(
            fwd_key.clone(),
            fwd_nat,
            origin,
            session_id,
            1,
            false,
            test_resolution(),
        );
        let rev_entry = with_reverse.then(|| {
            let rev_key = crate::session::reverse_session_key(&fwd_key, fwd_nat);
            let rev_nat = fwd_nat.reverse(
                fwd_key.src_ip,
                fwd_key.dst_ip,
                fwd_key.src_port,
                fwd_key.dst_port,
            );
            let rev_origin = match origin {
                SessionOrigin::ForwardFlow | SessionOrigin::LocalMiss => SessionOrigin::ReverseFlow,
                other => other,
            };
            make_entry(
                rev_key,
                rev_nat,
                rev_origin,
                session_id,
                2,
                true,
                reverse_lan_resolution(),
            )
        });

        let mut coord = crate::afxdp::Coordinator::new();
        coord.forwarding = forwarding.clone();
        coord
            .ha
            .rg_runtime
            .store(Arc::new(ha_active_rgs(&[1, 2], t0)));
        crate::afxdp::shared_ops::publish_shared_session(
            &coord.sessions.synced,
            &coord.sessions.nat,
            &coord.sessions.forward_wire,
            &coord.sessions.owner_rg_indexes,
            &fwd_entry,
        );
        if let Some(ref rev) = rev_entry {
            crate::afxdp::shared_ops::publish_shared_session(
                &coord.sessions.synced,
                &coord.sessions.nat,
                &coord.sessions.forward_wire,
                &coord.sessions.owner_rg_indexes,
                rev,
            );
        }

        let workers = (0..WORKERS)
            .map(|w| {
                let mut table = SessionTable::new();
                table.set_session_id_namespace(0, w as u32);
                Worker {
                    table,
                    queue: Arc::new(crate::afxdp::WorkerCommandQueue::new()),
                    barrier: Default::default(),
                    overflow: Vec::new(),
                    recycles: Vec::new(),
                    wedged: false,
                    pending_flush: Vec::new(),
                }
            })
            .collect();

        let (event_handle, event_rx) = crate::event_stream::test_worker_handle_connected(
            1 << 16,
            crate::event_stream::DataplaneEventRateLimitConfig {
                events_per_second: 0,
                burst: 0,
                session_close_events_per_second: 0,
                session_close_burst: 0,
                session_create_events_per_second: 0,
                session_create_burst: 0,
            },
        );

        Self {
            t0,
            coord,
            workers,
            recent: Arc::new(Mutex::new(VecDeque::new())),
            event_stream: Some(event_handle),
            event_rx,
            frames: Vec::new(),
            runtime: RuntimeViewChannel::default(),
            rg_epochs: std::array::from_fn(|_| AtomicU32::new(0)),
            pptp: crate::session::pptp_control::PptpControlInbox::default(),
            forwarding,
            neighbors: Arc::new(ShardedNeighborMap::new()),
            fwd_entry,
            rev_entry,
        }
    }

    fn queues_by_id(&self) -> BTreeMap<u32, Arc<crate::afxdp::WorkerCommandQueue>> {
        self.workers
            .iter()
            .enumerate()
            .map(|(w, worker)| (w as u32, worker.queue.clone()))
            .collect()
    }

    fn peer_queues(&self, w: usize) -> Vec<Arc<crate::afxdp::WorkerCommandQueue>> {
        self.workers
            .iter()
            .enumerate()
            .filter(|(p, _)| *p != w)
            .map(|(_, worker)| worker.queue.clone())
            .collect()
    }

    /// Production worker teardown (`stop_inner(false)`) + bring-up replay
    /// (`replay_synced_sessions` + `replay_late_synced_sessions`), then
    /// optionally drain each fresh worker's command queue.
    fn respawn_and_replay(&mut self, now_ns: u64, drain_queues: bool) {
        self.coord.stop_inner(false);
        self.coord.forwarding = self.forwarding.clone();
        let command_queues = crate::afxdp::types::WorkerCommandQueues::new(self.queues_by_id());
        let entries = self.coord.snapshot_shared_session_entries();
        let replayed = self.coord.replay_synced_sessions(
            &entries,
            &command_queues,
            SteeringMap::unshared_for_test(-1),
        );
        assert!(
            replayed > 0,
            "FIXTURE: expected preserved entries on replay"
        );
        for (w, worker) in self.workers.iter().enumerate() {
            crate::afxdp::coordinator::replay_late_synced_sessions(
                &self.coord,
                w as u32,
                &worker.queue,
                &[],
            );
            // #18792 (P4): neither bring-up replay nor late replay eagerly
            // enqueues per-session `UpsertSynced` commands onto worker queues.
            assert!(
                worker
                    .queue
                    .lock()
                    .unwrap()
                    .iter()
                    .all(|cmd| cmd.synced_upsert().is_none()),
                "#18792 (P4): respawn replay must not eagerly enqueue UpsertSynced on worker {w}"
            );
            // Seed `WorkerCommand::UpsertSynced(synced_replica_entry(entry))`
            // so the #19030 cells continue pinning both replica-present re-earn
            // (`drain_queues = true`) and late-arriving P2 replica races
            // (`drain_queues = false`).
            let mut q = worker.queue.lock().unwrap();
            for entry in &entries {
                q.push_back(WorkerCommand::UpsertSynced(
                    crate::afxdp::shared_ops::synced_replica_entry(entry),
                ));
            }
        }
        if drain_queues {
            self.apply_commands(now_ns, &ha_active_rgs(&[1, 2], now_ns));
        }
    }

    fn apply_commands(&mut self, now_ns: u64, ha: &BTreeMap<i32, HAGroupRuntime>) {
        for (w, worker) in self.workers.iter_mut().enumerate() {
            crate::afxdp::session_glue::apply_worker_commands(
                &worker.queue,
                &mut worker.table,
                SteeringMap::unshared_for_test(-1),
                -1,
                -1,
                &self.forwarding,
                ha,
                &self.neighbors,
                w as u32,
                &mut VecDeque::new(),
            );
        }
        let _ = now_ns;
    }

    fn hit_packet(
        &mut self,
        w: usize,
        key: &SessionKey,
        ha: &BTreeMap<i32, HAGroupRuntime>,
        now_ns: u64,
        fabric_ingress: bool,
    ) -> crate::afxdp::shared_ops::ResolvedFlowSessionDecision {
        let peers = self.peer_queues(w);
        let command_queues = crate::afxdp::types::WorkerCommandQueues::new(self.queues_by_id());
        let shared = crate::afxdp::session_glue::SharedSessionRefs {
            sessions: &self.coord.sessions.synced,
            nat_sessions: &self.coord.sessions.nat,
            forward_wire_sessions: &self.coord.sessions.forward_wire,
            owner_rg_indexes: &self.coord.sessions.owner_rg_indexes,
            peer_worker_commands: &peers,
            worker_commands_by_id: &command_queues,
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
            &mut self.workers[w].table,
            SteeringMap::unshared_for_test(-1),
            shared,
            &self.forwarding,
            ha,
            &self.neighbors,
            &flow,
            key.protocol,
            tcp_flags,
            6,
            0,
            fabric_ingress,
            fabric_ingress,
            0,
            w as u32,
            crate::afxdp::session_glue::SessionHitVerdict::Owner,
        )
        .expect("FIXTURE: packet hit must resolve")
    }

    fn count_queued_deletes(&self) -> usize {
        self.workers
            .iter()
            .map(|worker| {
                worker
                    .queue
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|cmd| {
                        matches!(
                            cmd,
                            WorkerCommand::DeleteSynced(_)
                                | WorkerCommand::DeleteLocalSibling(_)
                                | WorkerCommand::DeleteSyncedConditional { .. }
                                | WorkerCommand::DeleteLocalSiblingConditional { .. }
                        )
                    })
                    .count()
            })
            .sum()
    }

    fn round(&mut self, now_ns: u64, ha: &BTreeMap<i32, HAGroupRuntime>) {
        let by_id = self.queues_by_id();
        let command_queues = crate::afxdp::types::WorkerCommandQueues::new(by_id.clone());
        let shared_runtime = self.runtime.reader();
        for w in 0..WORKERS {
            let peers = self.peer_queues(w);
            let worker = &mut self.workers[w];
            let collected = &mut worker.pending_flush;
            let mut collect = |_: &mut SessionTable,
                               _: &mut [BindingWorker],
                               _: &mut bool,
                               deltas: &[SessionDelta]| {
                collected.extend(deltas.iter().cloned());
            };
            let _ = run_session_housekeeping(
                &mut worker.table,
                &mut Vec::new(),
                &WorkerBindingLookup::default(),
                &self.forwarding,
                ha,
                now_ns,
                now_ns / SEC,
                &self.rg_epochs,
                SteeringMap::unshared_for_test(-1),
                -1,
                -1,
                w as u32,
                &command_queues,
                &self.pptp,
                Some(&worker.queue),
                &peers,
                &self.coord.sessions.synced,
                &self.coord.sessions.nat,
                &self.coord.sessions.forward_wire,
                &self.coord.sessions.owner_rg_indexes,
                &shared_runtime,
                &mut worker.wedged,
                &mut worker.recycles,
                &mut worker.overflow,
                &mut worker.barrier,
                &mut collect,
            );
        }
        for w in 0..WORKERS {
            let peers = self.peer_queues(w);
            let worker = &mut self.workers[w];
            let deltas = std::mem::take(&mut worker.pending_flush);
            if deltas.is_empty() {
                continue;
            }
            super::flush_session_deltas_loop(
                &mut worker.table,
                &mut [],
                SteeringMap::unshared_for_test(-1),
                -1,
                -1,
                &self.coord.sessions.synced,
                &self.coord.sessions.nat,
                &self.coord.sessions.forward_wire,
                &self.coord.sessions.owner_rg_indexes,
                &self.recent,
                &peers,
                &by_id,
                &self.event_stream,
                &self.forwarding,
                &shared_runtime,
                &mut worker.wedged,
                &mut false,
                &mut None,
                now_ns,
                w as u32,
                &deltas,
            );
        }
        self.apply_commands(now_ns, ha);
    }

    fn drain_frames(&mut self) {
        while let Ok(frame) = self.event_rx.try_recv() {
            self.frames.push(frame);
        }
    }

    fn ha_closes(&mut self) -> usize {
        self.drain_frames();
        let key = &self.fwd_entry.key;
        let header = crate::event_stream::codec::FRAME_HEADER_SIZE;
        self.frames
            .iter()
            .map(|frame| frame.as_bytes())
            .filter(|bytes| {
                bytes.len() >= header + 6
                    && bytes[4] == crate::event_stream::codec::MSG_SESSION_CLOSE
                    && bytes[header + 1] == key.protocol
                    && u16::from_le_bytes([bytes[header + 2], bytes[header + 3]]) == key.src_port
                    && u16::from_le_bytes([bytes[header + 4], bytes[header + 5]]) == key.dst_port
            })
            .count()
    }

    fn rt_flow_closes(&mut self) -> usize {
        self.drain_frames();
        let session_id = self.fwd_entry.session_id;
        let header = crate::event_stream::codec::FRAME_HEADER_SIZE;
        self.frames
            .iter()
            .map(|frame| frame.as_bytes())
            .filter(|bytes| {
                bytes.len() >= header + 160
                    && bytes[4] == crate::event_stream::codec::MSG_SESSION_CLOSE_RT_FLOW
                    && u64::from_le_bytes(
                        bytes[header + 152..header + 160]
                            .try_into()
                            .expect("8-byte session_id"),
                    ) == session_id
            })
            .count()
    }
}

/// #19030 cells 1 & 2:
/// - Respawn preserves `SharedPromote` in `shared_sessions` and replays it as
///   `WorkerLocalImport` to every fresh worker (holding the NAT reservation).
/// - First packet on any worker forwards cleanly, re-earns `SharedPromote` on
///   that worker with NO Close delta and NO `DeleteSynced` fan-out; siblings
///   stay `WorkerLocalImport` replicas.
/// - Subsequent idle period closes the session EXACTLY ONCE (1 HA Close +
///   1 RT_FLOW SESSION_CLOSE), removes the shared row, and releases the NAT
///   pool reservation.
#[test]
fn respawn_forward_hit_reearns_authority_and_closes_once_with_nat_release_19030() {
    let mut fx = ReearnFixture::new(59030, PROTO_UDP, SessionOrigin::SharedPromote, true, false);
    let fwd_key = fx.fwd_entry.key.clone();
    assert_eq!(
        fx.coord
            .sessions
            .owner_rg_indexes
            .unowned_local_authority
            .len(),
        0,
        "precondition: before respawn, local authority is held"
    );

    fx.respawn_and_replay(fx.t0, true);
    assert_eq!(
        fx.coord
            .sessions
            .owner_rg_indexes
            .unowned_local_authority
            .len(),
        1,
        "respawn must mark preserved SharedPromote row as unowned"
    );
    for w in 0..WORKERS {
        assert_eq!(
            fx.workers[w]
                .table
                .entry_with_origin(&fwd_key)
                .map(|(_, _, o)| o),
            Some(SessionOrigin::WorkerLocalImport),
            "every respawned worker starts with WorkerLocalImport replica"
        );
    }
    assert_eq!(
        crate::nat::source_nat_pool_statuses(&fx.forwarding.source_nat_rules)[0].used_ports,
        1,
        "precondition: respawned replicas hold the SNAT pool port"
    );

    // First packet hits worker 1 (arbitrary non-0 worker).
    let t_hit = fx.t0 + 2 * SEC;
    let ha = ha_active_rgs(&[1, 2], t_hit);
    let resolved = fx.hit_packet(1, &fwd_key, &ha, t_hit, false);
    assert_eq!(
        resolved.decision.resolution.disposition,
        ForwardingDisposition::ForwardCandidate
    );
    assert!(
        !resolved.promotion_deferred,
        "uncontended authority re-earn must not defer flow-cache seeding"
    );
    assert_eq!(
        fx.workers[1]
            .table
            .entry_with_origin(&fwd_key)
            .map(|(_, _, o)| o),
        Some(SessionOrigin::SharedPromote),
        "hitting worker must re-earn SharedPromote authority"
    );
    assert_eq!(
        fx.coord
            .sessions
            .owner_rg_indexes
            .unowned_local_authority
            .len(),
        0,
        "re-earn publish must clear unowned_local_authority"
    );
    assert_eq!(
        fx.count_queued_deletes(),
        0,
        "re-earn must emit zero DeleteSynced fan-out"
    );
    // Drain replicated upserts on siblings; siblings remain replicas.
    fx.apply_commands(t_hit, &ha);
    for w in [0, 2] {
        assert_eq!(
            fx.workers[w]
                .table
                .entry_with_origin(&fwd_key)
                .map(|(_, _, o)| o),
            Some(SessionOrigin::WorkerLocalImport),
            "sibling worker {w} must remain a WorkerLocalImport replica"
        );
    }
    // Re-earn emits no Close delta (only Open).
    let worker1_deltas = fx.workers[1].table.drain_deltas(16);
    assert!(
        worker1_deltas
            .iter()
            .all(|d| d.kind != crate::session::SessionDeltaKind::Close),
        "re-earn must emit no Close delta, got: {worker1_deltas:?}"
    );
    assert_eq!(fx.ha_closes(), 0, "no HA close on re-earn");
    assert_eq!(fx.rt_flow_closes(), 0, "no RT_FLOW close on re-earn");

    // Subsequent idle period past the 60s timeout + restore-fence evidence
    // cadence -> session closes EXACTLY ONCE, removes shared row & NAT port.
    let mut now = t_hit + 65 * SEC;
    for _ in 0..8 {
        let ha_now = ha_active_rgs(&[1, 2], now);
        fx.round(now, &ha_now);
        now += 10 * SEC;
    }
    assert_eq!(
        fx.ha_closes(),
        1,
        "idle session must emit HA delete exactly once"
    );
    assert_eq!(
        fx.rt_flow_closes(),
        1,
        "idle session must emit RT_FLOW SESSION_CLOSE exactly once"
    );
    assert!(
        !fx.coord
            .sessions
            .synced
            .lock()
            .unwrap()
            .contains_key(&fwd_key),
        "shared row must be removed on expiry close"
    );
    assert_eq!(
        crate::nat::source_nat_pool_statuses(&fx.forwarding.source_nat_rules)[0].used_ports,
        0,
        "SNAT pool port reservation must be released after expiry close"
    );
}

/// #19030: a REVERSE-only packet after respawn must re-earn BOTH the reverse
/// row and its forward partner `F` to `SharedPromote`, because only the forward
/// half (`!is_reverse`) emits the expiry Close + HA delete when the flow later
/// goes idle.
#[test]
fn respawn_reverse_hit_reearns_forward_partner_and_closes_once_19030() {
    let mut fx = ReearnFixture::new(59031, PROTO_UDP, SessionOrigin::SharedPromote, false, true);
    let fwd_key = fx.fwd_entry.key.clone();
    let rev_key = fx.rev_entry.as_ref().unwrap().key.clone();

    fx.respawn_and_replay(fx.t0, true);
    assert_eq!(
        fx.coord
            .sessions
            .owner_rg_indexes
            .unowned_local_authority
            .len(),
        2,
        "both forward and reverse SharedPromote rows start unowned after respawn"
    );

    let t_hit = fx.t0 + 2 * SEC;
    let ha = ha_active_rgs(&[1, 2], t_hit);
    let resolved = fx.hit_packet(2, &rev_key, &ha, t_hit, false);
    assert_eq!(
        resolved.decision.resolution.disposition,
        ForwardingDisposition::ForwardCandidate
    );
    assert_eq!(
        fx.workers[2]
            .table
            .entry_with_origin(&rev_key)
            .map(|(_, _, o)| o),
        Some(SessionOrigin::SharedPromote),
        "reverse hit must re-earn reverse row"
    );
    assert_eq!(
        fx.workers[2]
            .table
            .entry_with_origin(&fwd_key)
            .map(|(_, _, o)| o),
        Some(SessionOrigin::SharedPromote),
        "reverse hit must also re-earn forward partner so expiry Close fires"
    );
    assert_eq!(
        fx.coord
            .sessions
            .owner_rg_indexes
            .unowned_local_authority
            .len(),
        0,
        "both halves cleared from unowned_local_authority"
    );
    assert_eq!(fx.count_queued_deletes(), 0);
    fx.apply_commands(t_hit, &ha);
    for w in [0, 1] {
        assert_eq!(
            fx.workers[w]
                .table
                .entry_with_origin(&fwd_key)
                .map(|(_, _, o)| o),
            Some(SessionOrigin::WorkerLocalImport),
            "sibling {w} forward stays WorkerLocalImport"
        );
    }

    let mut now = t_hit + 65 * SEC;
    for _ in 0..8 {
        let ha_now = ha_active_rgs(&[1, 2], now);
        fx.round(now, &ha_now);
        now += 10 * SEC;
    }
    assert_eq!(
        fx.ha_closes(),
        1,
        "reverse-reearned session must close once (HA)"
    );
    assert_eq!(
        fx.rt_flow_closes(),
        1,
        "reverse-reearned session must close once (RT_FLOW)"
    );
    assert!(
        !fx.coord
            .sessions
            .synced
            .lock()
            .unwrap()
            .contains_key(&fwd_key)
    );

    // Split-RG reverse hit (Seat 3 Mutant 3): R belongs to active RG 2 while F
    // belongs to standby RG 1. Reverse hit promotes R alone and must NOT
    // promote F or clear F's unowned mark.
    let mut fx_split =
        ReearnFixture::new(59070, PROTO_UDP, SessionOrigin::SharedPromote, false, true);
    let split_fwd = fx_split.fwd_entry.key.clone();
    let split_rev = fx_split.rev_entry.as_ref().unwrap().key.clone();
    fx_split.respawn_and_replay(fx_split.t0, true);
    let t_split = fx_split.t0 + 2 * SEC;
    let ha_rg2_only = ha_active_rgs(&[2], t_split);
    let res_split = fx_split.hit_packet(1, &split_rev, &ha_rg2_only, t_split, false);
    assert_eq!(
        res_split.decision.resolution.disposition,
        ForwardingDisposition::ForwardCandidate
    );
    assert_eq!(
        fx_split.workers[1]
            .table
            .entry_with_origin(&split_rev)
            .map(|(_, _, o)| o),
        Some(SessionOrigin::SharedPromote),
        "split-RG reverse hit must re-earn R (active RG 2)"
    );
    assert_eq!(
        fx_split.workers[1]
            .table
            .entry_with_origin(&split_fwd)
            .map(|(_, _, o)| o),
        Some(SessionOrigin::WorkerLocalImport),
        "split-RG reverse hit must NOT re-earn F (standby RG 1)"
    );
    assert_eq!(
        fx_split
            .coord
            .sessions
            .owner_rg_indexes
            .unowned_local_authority
            .len(),
        1,
        "F (standby RG 1) must stay in unowned_local_authority"
    );
}

/// #19030: raw local origins (`ForwardFlow`) and pre-queue-drain shared-hit
/// materializations both re-earn `SharedPromote` cleanly after respawn.
#[test]
fn respawn_raw_local_origin_and_pre_drain_materialize_reearn_19030() {
    // Part A: raw local origin `ForwardFlow` preserved across respawn.
    let mut fx_a = ReearnFixture::new(59032, PROTO_UDP, SessionOrigin::ForwardFlow, false, false);
    let key_a = fx_a.fwd_entry.key.clone();
    fx_a.respawn_and_replay(fx_a.t0, true);
    assert_eq!(
        fx_a.coord
            .sessions
            .owner_rg_indexes
            .unowned_local_authority
            .len(),
        1
    );
    let t_hit = fx_a.t0 + 2 * SEC;
    let ha = ha_active_rgs(&[1, 2], t_hit);
    let _ = fx_a.hit_packet(0, &key_a, &ha, t_hit, false);
    assert_eq!(
        fx_a.workers[0]
            .table
            .entry_with_origin(&key_a)
            .map(|(_, _, o)| o),
        Some(SessionOrigin::SharedPromote),
        "raw ForwardFlow row must re-earn SharedPromote after respawn"
    );
    assert_eq!(
        fx_a.coord
            .sessions
            .owner_rg_indexes
            .unowned_local_authority
            .len(),
        0
    );

    // Part B: packet hits a respawned worker BEFORE its UpsertSynced queue
    // drains -> materializes from shared_sessions as WorkerLocalImport AND
    // immediately re-earns SharedPromote on that same packet.
    let mut fx_b = ReearnFixture::new(59033, PROTO_UDP, SessionOrigin::SharedPromote, false, false);
    let key_b = fx_b.fwd_entry.key.clone();
    fx_b.respawn_and_replay(fx_b.t0, false); // queues NOT drained yet!
    assert!(
        fx_b.workers[0].table.entry_with_origin(&key_b).is_none(),
        "precondition: worker 0 table is empty before queue drain"
    );
    let t_hit_b = fx_b.t0 + 2 * SEC;
    let ha_b = ha_active_rgs(&[1, 2], t_hit_b);
    let resolved = fx_b.hit_packet(0, &key_b, &ha_b, t_hit_b, false);
    assert_eq!(
        resolved.decision.resolution.disposition,
        ForwardingDisposition::ForwardCandidate
    );
    assert_eq!(
        fx_b.workers[0]
            .table
            .entry_with_origin(&key_b)
            .map(|(_, _, o)| o),
        Some(SessionOrigin::SharedPromote),
        "pre-drain shared-hit materialize must re-earn SharedPromote immediately"
    );
    assert_eq!(
        fx_b.coord
            .sessions
            .owner_rg_indexes
            .unowned_local_authority
            .len(),
        0
    );
}

/// #19030 cell 3:
/// - Concurrent 2-worker race after respawn: across 16 rounds on two real OS
///   threads racing at a barrier, EXACTLY ONE worker wins `SharedPromote` and
///   the other remains `WorkerLocalImport` (with zero Close / DeleteSynced).
/// - Steady-state replica hit: while Worker 0 holds authority, a packet hitting
///   Worker 1's `WorkerLocalImport` replica does NOT steal authority and does
///   NOT suppress flow-cache seeding.
#[test]
fn respawn_concurrent_two_worker_race_and_steady_state_no_steal_19030() {
    for round in 0..16u16 {
        let mut fx = ReearnFixture::new(
            59040 + round,
            PROTO_UDP,
            SessionOrigin::SharedPromote,
            false,
            false,
        );
        let fwd_key = fx.fwd_entry.key.clone();
        fx.respawn_and_replay(fx.t0, true);

        let t_hit = fx.t0 + 2 * SEC;
        let ha = ha_active_rgs(&[1, 2], t_hit);
        let shared_sessions = Arc::clone(&fx.coord.sessions.synced);
        let shared_nat = Arc::clone(&fx.coord.sessions.nat);
        let shared_wire = Arc::clone(&fx.coord.sessions.forward_wire);
        let indexes = fx.coord.sessions.owner_rg_indexes.clone();
        let forwarding = fx.forwarding.clone();
        let neighbors = Arc::clone(&fx.neighbors);
        let q0 = Arc::clone(&fx.workers[0].queue);
        let q1 = Arc::clone(&fx.workers[1].queue);
        let by_id: BTreeMap<u32, Arc<crate::afxdp::WorkerCommandQueue>> =
            BTreeMap::from([(0, Arc::clone(&q0)), (1, Arc::clone(&q1))]);
        let command_queues = Arc::new(crate::afxdp::types::WorkerCommandQueues::new(by_id));
        let mut t0_table = std::mem::replace(&mut fx.workers[0].table, SessionTable::new());
        let mut t1_table = std::mem::replace(&mut fx.workers[1].table, SessionTable::new());
        let shared_gate = crate::afxdp::bpf_map::global_tuple_gate();
        let start = Arc::new(Barrier::new(2));

        let (o0, o1) = std::thread::scope(|s| {
            let b0 = Arc::clone(&start);
            let g0 = Arc::clone(&shared_gate);
            let ss0 = Arc::clone(&shared_sessions);
            let sn0 = Arc::clone(&shared_nat);
            let sw0 = Arc::clone(&shared_wire);
            let idx0 = indexes.clone();
            let fwd0 = forwarding.clone();
            let ha0 = ha.clone();
            let nb0 = Arc::clone(&neighbors);
            let cq0 = Arc::clone(&command_queues);
            let peer0 = vec![Arc::clone(&q1)];
            let k0 = fwd_key.clone();

            let h0 = s.spawn(move || {
                // Production uses one process-global TupleGate; adopt the
                // shared gate on spawned test threads (#18834/#18552).
                crate::afxdp::bpf_map::adopt_tuple_gate_for_test(g0);
                let flow = SessionFlow {
                    src_ip: k0.src_ip,
                    dst_ip: k0.dst_ip,
                    forward_key: k0.clone(),
                };
                let shared = crate::afxdp::session_glue::SharedSessionRefs {
                    sessions: &ss0,
                    nat_sessions: &sn0,
                    forward_wire_sessions: &sw0,
                    owner_rg_indexes: &idx0,
                    peer_worker_commands: &peer0,
                    worker_commands_by_id: &cq0,
                    conntrack: crate::afxdp::session_glue::ConntrackFds { v4: -1, v6: -1 },
                    tick: crate::afxdp::session_glue::Tick::from_ns(t_hit),
                };
                b0.wait();
                let _ = crate::afxdp::session_glue::resolve_flow_session_decision(
                    &mut t0_table,
                    SteeringMap::unshared_for_test(-1),
                    shared,
                    &fwd0,
                    &ha0,
                    &nb0,
                    &flow,
                    k0.protocol,
                    0,
                    6,
                    0,
                    false,
                    false,
                    0,
                    0,
                    crate::afxdp::session_glue::SessionHitVerdict::Owner,
                )
                .expect("worker 0 hit");
                let origin = t0_table.entry_with_origin(&k0).map(|(_, _, o)| o);
                let deltas = t0_table.drain_deltas(16);
                (t0_table, origin, deltas)
            });

            let b1 = Arc::clone(&start);
            let g1 = Arc::clone(&shared_gate);
            let ss1 = Arc::clone(&shared_sessions);
            let sn1 = Arc::clone(&shared_nat);
            let sw1 = Arc::clone(&shared_wire);
            let idx1 = indexes.clone();
            let fwd1 = forwarding.clone();
            let ha1 = ha.clone();
            let nb1 = Arc::clone(&neighbors);
            let cq1 = Arc::clone(&command_queues);
            let peer1 = vec![Arc::clone(&q0)];
            let k1 = fwd_key.clone();

            let h1 = s.spawn(move || {
                crate::afxdp::bpf_map::adopt_tuple_gate_for_test(g1);
                let flow = SessionFlow {
                    src_ip: k1.src_ip,
                    dst_ip: k1.dst_ip,
                    forward_key: k1.clone(),
                };
                let shared = crate::afxdp::session_glue::SharedSessionRefs {
                    sessions: &ss1,
                    nat_sessions: &sn1,
                    forward_wire_sessions: &sw1,
                    owner_rg_indexes: &idx1,
                    peer_worker_commands: &peer1,
                    worker_commands_by_id: &cq1,
                    conntrack: crate::afxdp::session_glue::ConntrackFds { v4: -1, v6: -1 },
                    tick: crate::afxdp::session_glue::Tick::from_ns(t_hit),
                };
                b1.wait();
                let _ = crate::afxdp::session_glue::resolve_flow_session_decision(
                    &mut t1_table,
                    SteeringMap::unshared_for_test(-1),
                    shared,
                    &fwd1,
                    &ha1,
                    &nb1,
                    &flow,
                    k1.protocol,
                    0,
                    6,
                    0,
                    false,
                    false,
                    0,
                    1,
                    crate::afxdp::session_glue::SessionHitVerdict::Owner,
                )
                .expect("worker 1 hit");
                let origin = t1_table.entry_with_origin(&k1).map(|(_, _, o)| o);
                let deltas = t1_table.drain_deltas(16);
                (t1_table, origin, deltas)
            });

            let (tbl0, orig0, deltas0) = h0.join().expect("worker 0 join");
            let (tbl1, orig1, deltas1) = h1.join().expect("worker 1 join");
            fx.workers[0].table = tbl0;
            fx.workers[1].table = tbl1;
            assert!(
                deltas0
                    .iter()
                    .chain(deltas1.iter())
                    .all(|d| d.kind != crate::session::SessionDeltaKind::Close),
                "round {round}: race must emit zero Close deltas"
            );
            (orig0, orig1)
        });

        let winners = [o0, o1]
            .into_iter()
            .filter(|o| *o == Some(SessionOrigin::SharedPromote))
            .count();
        let replicas = [o0, o1]
            .into_iter()
            .filter(|o| *o == Some(SessionOrigin::WorkerLocalImport))
            .count();
        assert_eq!(
            (winners, replicas),
            (1, 1),
            "round {round}: exactly one worker must win SharedPromote and the other stay WorkerLocalImport (got {o0:?}, {o1:?})"
        );
        assert_eq!(
            fx.count_queued_deletes(),
            0,
            "round {round}: zero DeleteSynced during race"
        );
        assert_eq!(
            fx.coord
                .sessions
                .owner_rg_indexes
                .unowned_local_authority
                .len(),
            0
        );

        // Follow-up packet on the losing worker MUST NOT steal authority.
        let loser = if o0 == Some(SessionOrigin::WorkerLocalImport) {
            0
        } else {
            1
        };
        let follow_up = fx.hit_packet(loser, &fwd_key, &ha, t_hit + SEC, false);
        assert!(
            !follow_up.promotion_deferred,
            "round {round}: steady-state replica hit must not suppress flow-cache seed"
        );
        assert_eq!(
            fx.workers[loser]
                .table
                .entry_with_origin(&fwd_key)
                .map(|(_, _, o)| o),
            Some(SessionOrigin::WorkerLocalImport),
            "round {round}: losing worker must not steal authority on follow-up hit"
        );
    }

    // Part B: Steady-state (no respawn) — Worker 0 holds ForwardFlow, Worker 1
    // holds WorkerLocalImport replica. Packet hit on Worker 1 must NOT steal
    // authority AND must exit via `contains_fast` before touching TupleGate
    // (Seat 3 Mutant 2: hold a TupleGate install permit on `key` and assert
    // zero deferrals and zero `SYNCED_PROMOTION_DEFERRED_PERMIT_THIS_THREAD`
    // bumps).
    let mut steady = ReearnFixture::new(59060, PROTO_UDP, SessionOrigin::ForwardFlow, false, false);
    let key = steady.fwd_entry.key.clone();
    assert_eq!(
        steady
            .coord
            .sessions
            .owner_rg_indexes
            .unowned_local_authority
            .len(),
        0
    );
    let ha = ha_active_rgs(&[1, 2], steady.t0);
    // Worker 0 has ForwardFlow; Worker 1 has WorkerLocalImport replica.
    assert!(steady.workers[0].table.upsert_synced_import(
        steady.fwd_entry.clone().into_session_install(steady.t0),
        false,
        0,
        None
    ));
    let replica = crate::afxdp::shared_ops::synced_replica_entry(&steady.fwd_entry);
    assert_eq!(replica.origin, SessionOrigin::WorkerLocalImport);
    assert!(steady.workers[1].table.upsert_synced_import(
        replica.into_session_install(steady.t0),
        false,
        0,
        None
    ));

    let _held_permit = crate::afxdp::bpf_map::global_tuple_gate()
        .try_acquire_install(&key)
        .expect("FIXTURE: hold TupleGate install permit on steady-state key");
    let defer_before = crate::afxdp::session_glue::SYNCED_PROMOTION_DEFERRED_PERMIT_THIS_THREAD
        .with(std::cell::Cell::get);
    let res = steady.hit_packet(1, &key, &ha, steady.t0 + SEC, false);
    let defer_after = crate::afxdp::session_glue::SYNCED_PROMOTION_DEFERRED_PERMIT_THIS_THREAD
        .with(std::cell::Cell::get);
    assert!(
        !res.promotion_deferred,
        "steady-state replica hit must exit via contains_fast without deferring on held TupleGate"
    );
    assert_eq!(
        defer_after - defer_before,
        0,
        "steady-state replica hit must never touch TupleGate or bump deferred-permit counter"
    );
    assert_eq!(
        steady.workers[1]
            .table
            .entry_with_origin(&key)
            .map(|(_, _, o)| o),
        Some(SessionOrigin::WorkerLocalImport),
        "steady-state replica hit must never steal authority from live owner"
    );
    assert_eq!(
        steady.workers[0]
            .table
            .entry_with_origin(&key)
            .map(|(_, _, o)| o),
        Some(SessionOrigin::ForwardFlow),
        "live owner must retain its authority"
    );
}

/// #19030 cell 4 (respecting standby hold / #19065 / forwarding-active):
/// On a non-forwarding RG (standby, expired lease, or wrong active RG),
/// neither a direct hit nor a fabric-ingress hit on a `WorkerLocalImport`
/// replica may re-earn authority.
#[test]
fn respawn_non_forwarding_rg_and_standby_fabric_hit_do_not_reearn_19030() {
    let mut fx = ReearnFixture::new(59061, PROTO_UDP, SessionOrigin::SharedPromote, false, false);
    let key = fx.fwd_entry.key.clone();
    fx.respawn_and_replay(fx.t0, true);
    let t_hit = fx.t0 + 2 * SEC;

    // (1) Whole-node standby, direct hit.
    let standby = ha_active_rgs(&[], t_hit);
    let _ = fx.hit_packet(0, &key, &standby, t_hit, false);
    assert_eq!(
        fx.workers[0]
            .table
            .entry_with_origin(&key)
            .map(|(_, _, o)| o),
        Some(SessionOrigin::WorkerLocalImport),
        "standby direct hit must not re-earn authority"
    );

    // (2) Whole-node standby, fabric-ingress hit (#19065).
    let _ = fx.hit_packet(0, &key, &standby, t_hit + SEC, true);
    assert_eq!(
        fx.workers[0]
            .table
            .entry_with_origin(&key)
            .map(|(_, _, o)| o),
        Some(SessionOrigin::WorkerLocalImport),
        "standby fabric hit (#19065) must not re-earn authority"
    );

    // (3) Expired HA lease on RG 1.
    let expired = ha_expired_lease(t_hit + 2 * SEC);
    let _ = fx.hit_packet(1, &key, &expired, t_hit + 2 * SEC, false);
    assert_eq!(
        fx.workers[1]
            .table
            .entry_with_origin(&key)
            .map(|(_, _, o)| o),
        Some(SessionOrigin::WorkerLocalImport),
        "expired lease must not re-earn authority"
    );

    // (4) Active for RG 2 only (session belongs to RG 1, which is standby).
    let wrong_rg = ha_active_rgs(&[2], t_hit + 3 * SEC);
    let _ = fx.hit_packet(2, &key, &wrong_rg, t_hit + 3 * SEC, true);
    assert_eq!(
        fx.workers[2]
            .table
            .entry_with_origin(&key)
            .map(|(_, _, o)| o),
        Some(SessionOrigin::WorkerLocalImport),
        "wrong active RG (RG 2 active, session owner RG 1) must not re-earn authority"
    );

    // (5) Seat 3 Mutant 3: ForwardCandidate disposition reaches
    // `promote_synced_session_with_conntrack` while `!node_forwards_session_rg`
    // (egress resolves on active RG 2's ifindex 6, so HA enforcement keeps
    // `ForwardCandidate` rather than `HAInactive`, while `metadata.owner_rg_id`
    // is standby RG 1). Proves `node_forwards_session_rg` itself refuses re-earn
    // and is not masked by `HAInactive`.
    let mut fx_fc =
        ReearnFixture::new(59071, PROTO_UDP, SessionOrigin::SharedPromote, false, false);
    // Point dst_ip at LAN client (ifindex 6 = RG 2) while session metadata
    // owner_rg_id stays 1 (standby).
    let fc_key = SessionKey {
        dst_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)),
        src_ip: IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200)),
        ..fx_fc.fwd_entry.key.clone()
    };
    let fc_entry = make_entry(
        fc_key.clone(),
        crate::nat::NatDecision::default(),
        SessionOrigin::SharedPromote,
        (1u64 << 48) | 59071,
        1, // owner_rg_id = 1 (standby under ha_active_rgs(&[2]))
        false,
        reverse_lan_resolution(), // egress_ifindex = 6 (RG 2, active!)
    );
    crate::afxdp::shared_ops::remove_shared_session(
        &fx_fc.coord.sessions.synced,
        &fx_fc.coord.sessions.nat,
        &fx_fc.coord.sessions.forward_wire,
        &fx_fc.coord.sessions.owner_rg_indexes,
        &fx_fc.fwd_entry.key,
    );
    crate::afxdp::shared_ops::publish_shared_session(
        &fx_fc.coord.sessions.synced,
        &fx_fc.coord.sessions.nat,
        &fx_fc.coord.sessions.forward_wire,
        &fx_fc.coord.sessions.owner_rg_indexes,
        &fc_entry,
    );
    fx_fc.fwd_entry = fc_entry;
    fx_fc.coord.stop_inner(false);
    // Install WorkerLocalImport directly with owner_rg_id=1 + ifindex 6
    // resolution (bypassing handle_upsert_synced's owner_rg re-derivation).
    let fc_replica = crate::afxdp::shared_ops::synced_replica_entry(&fx_fc.fwd_entry);
    assert!(fx_fc.workers[0].table.upsert_synced_import(
        fc_replica.into_session_install(fx_fc.t0),
        false,
        0,
        None,
    ));
    let t_fc = fx_fc.t0 + 2 * SEC;
    let ha_fc = ha_active_rgs(&[2], t_fc);
    let res_fc = fx_fc.hit_packet(0, &fc_key, &ha_fc, t_fc, false);
    assert_eq!(
        res_fc.decision.resolution.disposition,
        ForwardingDisposition::ForwardCandidate,
        "premise: hit must reach promote with ForwardCandidate (not HAInactive)"
    );
    assert_eq!(
        fx_fc.workers[0]
            .table
            .entry_with_origin(&fc_key)
            .map(|(_, _, o)| o),
        Some(SessionOrigin::WorkerLocalImport),
        "ForwardCandidate on non-forwarded owner RG 1 must NOT re-earn authority"
    );
    assert_eq!(
        fx_fc
            .coord
            .sessions
            .owner_rg_indexes
            .unowned_local_authority
            .len(),
        1,
        "unowned mark must remain when node_forwards_session_rg declines"
    );

    // Unowned mark stays intact until this node actually forwards RG 1.
    assert_eq!(
        fx.coord
            .sessions
            .owner_rg_indexes
            .unowned_local_authority
            .len(),
        1,
        "non-forwarding hits must preserve unowned_local_authority mark"
    );
    for w in 0..WORKERS {
        assert!(
            fx.workers[w].table.drain_deltas(16).is_empty(),
            "worker {w} must emit zero deltas on non-forwarding hits"
        );
    }
}

/// #19030 cell 5:
/// - `SyncImport` (peer-owned shared row) is never added to
///   `unowned_local_authority` on respawn and follows existing
///   `is_promotable_synced()` promotion rules.
/// - Demoting a respawned local row to `SyncImport` clears its
///   `unowned_local_authority` mark, and a stale `WorkerLocalImport` row
///   cannot re-earn against a peer-synced `SyncImport` shared row.
/// - RG-activation prewarm restoring `SharedPromote` clears its
///   `unowned_local_authority` mark.
#[test]
fn respawn_sync_import_follows_existing_promotion_not_local_reearn_19030() {
    // Part A: peer-owned SyncImport preserved across respawn.
    let mut fx = ReearnFixture::new(59062, PROTO_UDP, SessionOrigin::SyncImport, false, false);
    let key = fx.fwd_entry.key.clone();
    fx.respawn_and_replay(fx.t0, true);
    assert_eq!(
        fx.coord
            .sessions
            .owner_rg_indexes
            .unowned_local_authority
            .len(),
        0,
        "SyncImport shared row must never enter unowned_local_authority"
    );
    assert_eq!(
        fx.workers[0]
            .table
            .entry_with_origin(&key)
            .map(|(_, _, o)| o),
        Some(SessionOrigin::SyncImport),
        "SyncImport replays as SyncImport, not WorkerLocalImport"
    );
    let t_hit = fx.t0 + 2 * SEC;
    let ha = ha_active_rgs(&[1, 2], t_hit);
    let _ = fx.hit_packet(0, &key, &ha, t_hit, false);
    assert_eq!(
        fx.workers[0]
            .table
            .entry_with_origin(&key)
            .map(|(_, _, o)| o),
        Some(SessionOrigin::SharedPromote),
        "SyncImport continues using existing promotable-synced path"
    );

    // Part B: demoting a respawned SharedPromote row to SyncImport clears its
    // unowned_local_authority mark, and a stale WorkerLocalImport copy cannot
    // re-earn against a SyncImport shared row.
    let mut fx_demote =
        ReearnFixture::new(59063, PROTO_UDP, SessionOrigin::SharedPromote, false, false);
    let key_d = fx_demote.fwd_entry.key.clone();
    fx_demote.respawn_and_replay(fx_demote.t0, true);
    assert_eq!(
        fx_demote
            .coord
            .sessions
            .owner_rg_indexes
            .unowned_local_authority
            .len(),
        1
    );
    crate::afxdp::shared_ops::demote_shared_owner_rgs(
        &fx_demote.coord.sessions.synced,
        &fx_demote.coord.sessions.nat,
        &fx_demote.coord.sessions.forward_wire,
        &fx_demote.coord.sessions.owner_rg_indexes,
        &fx_demote.forwarding,
        &fx_demote.neighbors,
        &[1],
    );
    assert_eq!(
        fx_demote
            .coord
            .sessions
            .owner_rg_indexes
            .unowned_local_authority
            .len(),
        0,
        "demote_shared_owner_rgs must clear unowned_local_authority"
    );
    // Even if unowned_local_authority were forcibly marked while shared holds
    // SyncImport, reearn_row_incarnation refuses non-local shared origins.
    {
        let _shared = fx_demote.coord.sessions.synced.lock().unwrap();
        fx_demote
            .coord
            .sessions
            .owner_rg_indexes
            .unowned_local_authority
            .mark_key_under_shared_lock(&key_d);
    }
    let t_d = fx_demote.t0 + 2 * SEC;
    let ha_d = ha_active_rgs(&[1, 2], t_d);
    let _ = fx_demote.hit_packet(0, &key_d, &ha_d, t_d, false);
    assert_eq!(
        fx_demote.workers[0]
            .table
            .entry_with_origin(&key_d)
            .map(|(_, _, o)| o),
        Some(SessionOrigin::WorkerLocalImport),
        "WorkerLocalImport must never re-earn against a peer-synced SyncImport shared row"
    );

    // Part C: RG-activation prewarm restoring SharedPromote clears
    // unowned_local_authority for that forward key.
    let mut fx_prewarm =
        ReearnFixture::new(59064, PROTO_UDP, SessionOrigin::SharedPromote, false, false);
    fx_prewarm.respawn_and_replay(fx_prewarm.t0, true);
    assert_eq!(
        fx_prewarm
            .coord
            .sessions
            .owner_rg_indexes
            .unowned_local_authority
            .len(),
        1
    );
    let queues: Vec<_> = fx_prewarm
        .workers
        .iter()
        .map(|w| Arc::clone(&w.queue))
        .collect();
    let t_p = fx_prewarm.t0 + 2 * SEC;
    let ha_p = ha_active_rgs(&[1, 2], t_p);
    crate::afxdp::shared_ops::prewarm_reverse_synced_sessions_for_owner_rgs(
        &fx_prewarm.coord.sessions.synced,
        &fx_prewarm.coord.sessions.nat,
        &fx_prewarm.coord.sessions.forward_wire,
        &fx_prewarm.coord.sessions.owner_rg_indexes,
        &queues,
        SteeringMap::unshared_for_test(-1),
        &fx_prewarm.forwarding,
        &ha_p,
        &fx_prewarm.neighbors,
        &[1],
        t_p / SEC,
    );
    fx_prewarm.apply_commands(t_p, &ha_p);
    assert_eq!(
        fx_prewarm
            .coord
            .sessions
            .owner_rg_indexes
            .unowned_local_authority
            .len(),
        0,
        "prewarm restoring SharedPromote onto live workers must clear unowned_local_authority"
    );

    // Part D (Seat 3 secondary): RG-activation prewarm fans out raw
    // `ForwardFlow` rows as `WorkerLocalImport` replicas (NOT `SharedPromote`),
    // so it MUST leave `unowned_local_authority` intact for packet-hit re-earn.
    let mut fx_prewarm_raw =
        ReearnFixture::new(59072, PROTO_UDP, SessionOrigin::ForwardFlow, false, false);
    fx_prewarm_raw.respawn_and_replay(fx_prewarm_raw.t0, true);
    assert_eq!(
        fx_prewarm_raw
            .coord
            .sessions
            .owner_rg_indexes
            .unowned_local_authority
            .len(),
        1
    );
    let queues_raw: Vec<_> = fx_prewarm_raw
        .workers
        .iter()
        .map(|w| Arc::clone(&w.queue))
        .collect();
    let t_pr = fx_prewarm_raw.t0 + 2 * SEC;
    let ha_pr = ha_active_rgs(&[1, 2], t_pr);
    crate::afxdp::shared_ops::prewarm_reverse_synced_sessions_for_owner_rgs(
        &fx_prewarm_raw.coord.sessions.synced,
        &fx_prewarm_raw.coord.sessions.nat,
        &fx_prewarm_raw.coord.sessions.forward_wire,
        &fx_prewarm_raw.coord.sessions.owner_rg_indexes,
        &queues_raw,
        SteeringMap::unshared_for_test(-1),
        &fx_prewarm_raw.forwarding,
        &ha_pr,
        &fx_prewarm_raw.neighbors,
        &[1],
        t_pr / SEC,
    );
    fx_prewarm_raw.apply_commands(t_pr, &ha_pr);
    assert_eq!(
        fx_prewarm_raw
            .coord
            .sessions
            .owner_rg_indexes
            .unowned_local_authority
            .len(),
        1,
        "prewarm on raw ForwardFlow (replayed as WorkerLocalImport) must keep unowned_local_authority intact"
    );
}

/// #19030 Seat 1 P1-1 & P1-2 regression:
/// - (a) Pre-publish abort (`ForwardPartner::Skip(NotCurrent(Unproven))`)
///   paired with a concurrent local publish (`prewarm` / `LocalMiss`) must
///   NEVER re-insert the key into `unowned_local_authority` (no rollback
///   split-brain, `len() == 0`).
/// - (b) While Worker 0 holds `install_permits` in-flight during a re-earn
///   (between flip and `publish_shared_session`), `unowned_local_authority`
///   still contains `key`, so a racing sibling Worker 1 on the same
///   `TupleGate` sees `Deferred` (`promotion_deferred == true`, bumping
///   `SYNCED_PROMOTION_DEFERRED_PERMIT_THIS_THREAD`), NOT `NotAttempted`.
#[test]
fn respawn_in_flight_reearn_defers_sibling_and_abort_never_repopulates_cleared_unowned_19030() {
    // Part (b): racing sibling while Worker 0 holds install_permits in-flight
    // receives Deferred (suppressing flow-cache seed) instead of NotAttempted.
    let mut fx = ReearnFixture::new(59073, PROTO_UDP, SessionOrigin::SharedPromote, false, false);
    let fwd_key = fx.fwd_entry.key.clone();
    fx.respawn_and_replay(fx.t0, true);
    let t_hit = fx.t0 + 2 * SEC;
    let ha = ha_active_rgs(&[1, 2], t_hit);

    let shared_sessions = Arc::clone(&fx.coord.sessions.synced);
    let shared_nat = Arc::clone(&fx.coord.sessions.nat);
    let shared_wire = Arc::clone(&fx.coord.sessions.forward_wire);
    let indexes = fx.coord.sessions.owner_rg_indexes.clone();
    let forwarding = fx.forwarding.clone();
    let neighbors = Arc::clone(&fx.neighbors);
    let ha_sibling = ha.clone();
    let q0 = Arc::clone(&fx.workers[0].queue);
    let q1 = Arc::clone(&fx.workers[1].queue);
    let by_id = fx.queues_by_id();
    let sibling_key = fwd_key.clone();
    let mut sibling_table = std::mem::replace(&mut fx.workers[1].table, SessionTable::new());
    let observed = Arc::new(Mutex::new(None::<(bool, Option<SessionOrigin>, u64, bool)>));
    let observed_hook = Arc::clone(&observed);

    crate::afxdp::session_glue::set_promote_after_flip_hook_for_test(move || {
        // Still holding Worker 0's TupleGate install_permits, BEFORE
        // publish_shared_session has run: `key` MUST still be in
        // unowned_local_authority, so Worker 1 enters re-earn, hits TupleGate,
        // and returns Deferred (promotion_deferred == true).
        let still_unowned = indexes.unowned_local_authority.contains_fast(&sibling_key);
        let defer_before = crate::afxdp::session_glue::SYNCED_PROMOTION_DEFERRED_PERMIT_THIS_THREAD
            .with(std::cell::Cell::get);
        let command_queues = crate::afxdp::types::WorkerCommandQueues::new(by_id);
        let peers = vec![q0];
        let shared = crate::afxdp::session_glue::SharedSessionRefs {
            sessions: &shared_sessions,
            nat_sessions: &shared_nat,
            forward_wire_sessions: &shared_wire,
            owner_rg_indexes: &indexes,
            peer_worker_commands: &peers,
            worker_commands_by_id: &command_queues,
            conntrack: crate::afxdp::session_glue::ConntrackFds { v4: -1, v6: -1 },
            tick: crate::afxdp::session_glue::Tick::from_ns(t_hit),
        };
        let flow = SessionFlow {
            src_ip: sibling_key.src_ip,
            dst_ip: sibling_key.dst_ip,
            forward_key: sibling_key.clone(),
        };
        let res = crate::afxdp::session_glue::resolve_flow_session_decision(
            &mut sibling_table,
            SteeringMap::unshared_for_test(-1),
            shared,
            &forwarding,
            &ha_sibling,
            &neighbors,
            &flow,
            sibling_key.protocol,
            0,
            6,
            0,
            false,
            false,
            0,
            1,
            crate::afxdp::session_glue::SessionHitVerdict::Owner,
        )
        .expect("FIXTURE: sibling hit must resolve");
        let defer_after = crate::afxdp::session_glue::SYNCED_PROMOTION_DEFERRED_PERMIT_THIS_THREAD
            .with(std::cell::Cell::get);
        let sib_origin = sibling_table
            .entry_with_origin(&sibling_key)
            .map(|(_, _, o)| o);
        let _ = q1;
        *observed_hook.lock().unwrap() = Some((
            res.promotion_deferred,
            sib_origin,
            defer_after - defer_before,
            still_unowned,
        ));
    });

    let _ = fx.hit_packet(0, &fwd_key, &ha, t_hit, false);
    let (deferred, sib_origin, defer_delta, still_unowned) = observed
        .lock()
        .unwrap()
        .take()
        .expect("after-flip hook must have executed");
    assert!(
        still_unowned,
        "key must stay in unowned_local_authority until publish_shared_session"
    );
    assert!(
        deferred,
        "racing sibling while install_permits is held must get Deferred (promotion_deferred == true)"
    );
    assert_eq!(
        sib_origin,
        Some(SessionOrigin::WorkerLocalImport),
        "deferred sibling must stay WorkerLocalImport"
    );
    assert_eq!(
        defer_delta, 1,
        "deferred sibling must bump SYNCED_PROMOTION_DEFERRED_PERMIT_THIS_THREAD"
    );
    assert_eq!(
        fx.workers[0]
            .table
            .entry_with_origin(&fwd_key)
            .map(|(_, _, o)| o),
        Some(SessionOrigin::SharedPromote)
    );
    assert_eq!(
        fx.coord
            .sessions
            .owner_rg_indexes
            .unowned_local_authority
            .len(),
        0
    );

    // Part (a): pre-publish abort (`ForwardPartner::Skip(Unproven)`) on a
    // reverse hit whose forward partner has `session_id == 0` must leave
    // `unowned_local_authority` untouched — and if a concurrent local publish
    // or prewarm clears `unowned_local_authority`, nothing ever re-inserts it.
    let mut fx_abort =
        ReearnFixture::new(59074, PROTO_UDP, SessionOrigin::SharedPromote, false, true);
    let abort_fwd = fx_abort.fwd_entry.key.clone();
    let abort_rev = fx_abort.rev_entry.as_ref().unwrap().key.clone();
    fx_abort.respawn_and_replay(fx_abort.t0, true);
    // Force shared F's session_id to 0 (Unproven) so reverse_hit_forward_partner
    // aborts via ForwardPartner::Skip(NotCurrent(Unproven)) AFTER R's
    // verify_reearn_row_incarnation succeeded.
    {
        let mut shared = fx_abort.coord.sessions.synced.lock().unwrap();
        shared.get_mut(&abort_fwd).unwrap().session_id = 0;
    }
    let t_ab = fx_abort.t0 + 2 * SEC;
    let ha_ab = ha_active_rgs(&[1, 2], t_ab);
    let res_ab = fx_abort.hit_packet(0, &abort_rev, &ha_ab, t_ab, false);
    assert!(
        res_ab.promotion_deferred,
        "Unproven forward partner skip must suppress flow-cache seed"
    );
    assert_eq!(
        fx_abort.workers[0]
            .table
            .entry_with_origin(&abort_rev)
            .map(|(_, _, o)| o),
        Some(SessionOrigin::WorkerLocalImport),
        "pre-publish abort must leave R as WorkerLocalImport"
    );
    // Simulate concurrent local publish clearing R (and F) before another
    // pre-publish abort attempt: unowned_local_authority stays 0 (no rollback
    // re-insertion).
    let mut local_rev = fx_abort.rev_entry.clone().unwrap();
    local_rev.origin = SessionOrigin::LocalMiss;
    crate::afxdp::shared_ops::publish_shared_session(
        &fx_abort.coord.sessions.synced,
        &fx_abort.coord.sessions.nat,
        &fx_abort.coord.sessions.forward_wire,
        &fx_abort.coord.sessions.owner_rg_indexes,
        &local_rev,
    );
    let mut local_fwd = fx_abort.fwd_entry.clone();
    local_fwd.origin = SessionOrigin::LocalMiss;
    crate::afxdp::shared_ops::publish_shared_session(
        &fx_abort.coord.sessions.synced,
        &fx_abort.coord.sessions.nat,
        &fx_abort.coord.sessions.forward_wire,
        &fx_abort.coord.sessions.owner_rg_indexes,
        &local_fwd,
    );
    assert_eq!(
        fx_abort
            .coord
            .sessions
            .owner_rg_indexes
            .unowned_local_authority
            .len(),
        0,
        "concurrent local publish must leave unowned_local_authority empty with no rollback re-insert"
    );
}

/// #19030 Seat 2 P1-1 & P1-2 + Seat 3 absent-forward `shared_reearn`:
/// - (a) Standalone (`ha_state.is_empty()`, `owner_rg_id == 0`) post-respawn
///   pre-drain materialize + re-earn followed by `apply_commands` draining
///   `UpsertSynced(WorkerLocalImport)`: `SharedPromote` is NOT clobbered back
///   to `WorkerLocalImport` and closes once when idle.
/// - (b) HA active pre-drain materialize + re-earn with SNAT (`with_snat = true`)
///   followed by `apply_commands`: Worker 0 acquires its SNAT holder bit
///   (`used_ports == 1`), keeps it even when siblings do not drain, and
///   releases it (`used_ports == 0`) on idle Close.
/// - (c) Pre-drain (`drain_queues = false`) reverse hit with SNAT exercises
///   `reverse_hit_forward_partner`'s absent-forward `shared_reearn` path,
///   materializes & promotes both R and F, reserves SNAT (`used_ports == 1`),
///   and closes once releasing `used_ports == 0`.
#[test]
fn respawn_standalone_and_pre_drain_snat_reearn_preserve_authority_and_nat_reservation_19030() {
    let empty_ha = BTreeMap::new();

    // Part (a): Standalone pre-drain materialize + re-earn followed by queue drain.
    let mut fx_sa =
        ReearnFixture::new(59075, PROTO_UDP, SessionOrigin::SharedPromote, false, false);
    for iface in fx_sa.forwarding.egress.values_mut() {
        iface.redundancy_group = 0;
    }
    fx_sa.fwd_entry.metadata.owner_rg_id = 0;
    fx_sa.coord.ha.rg_runtime.store(Arc::new(BTreeMap::new()));
    crate::afxdp::shared_ops::publish_shared_session(
        &fx_sa.coord.sessions.synced,
        &fx_sa.coord.sessions.nat,
        &fx_sa.coord.sessions.forward_wire,
        &fx_sa.coord.sessions.owner_rg_indexes,
        &fx_sa.fwd_entry,
    );
    let sa_key = fx_sa.fwd_entry.key.clone();
    fx_sa.respawn_and_replay(fx_sa.t0, false); // queues NOT drained yet
    assert_eq!(
        fx_sa
            .coord
            .sessions
            .owner_rg_indexes
            .unowned_local_authority
            .len(),
        1
    );
    let t_sa = fx_sa.t0 + 2 * SEC;
    let res_sa = fx_sa.hit_packet(0, &sa_key, &empty_ha, t_sa, false);
    assert_eq!(
        res_sa.decision.resolution.disposition,
        ForwardingDisposition::ForwardCandidate
    );
    assert_eq!(
        fx_sa.workers[0]
            .table
            .entry_with_origin(&sa_key)
            .map(|(_, _, o)| o),
        Some(SessionOrigin::SharedPromote),
        "standalone pre-drain hit must re-earn SharedPromote"
    );
    // Now drain the queued replay UpsertSynced(WorkerLocalImport) on ALL workers!
    fx_sa.apply_commands(t_sa, &empty_ha);
    assert_eq!(
        fx_sa.workers[0]
            .table
            .entry_with_origin(&sa_key)
            .map(|(_, _, o)| o),
        Some(SessionOrigin::SharedPromote),
        "standalone queued UpsertSynced must NOT clobber re-earned SharedPromote"
    );
    for w in [1, 2] {
        assert_eq!(
            fx_sa.workers[w]
                .table
                .entry_with_origin(&sa_key)
                .map(|(_, _, o)| o),
            Some(SessionOrigin::WorkerLocalImport)
        );
    }
    let mut now = t_sa + 65 * SEC;
    for _ in 0..8 {
        fx_sa.round(now, &empty_ha);
        now += 10 * SEC;
    }
    assert_eq!(
        fx_sa.ha_closes(),
        1,
        "standalone re-earned session closes once (HA)"
    );
    assert_eq!(
        fx_sa.rt_flow_closes(),
        1,
        "standalone re-earned session closes once (RT_FLOW)"
    );
    assert!(
        !fx_sa
            .coord
            .sessions
            .synced
            .lock()
            .unwrap()
            .contains_key(&sa_key)
    );

    // Part (b): HA active pre-drain forward materialize + re-earn WITH SNAT.
    let mut fx_nat =
        ReearnFixture::new(59076, PROTO_UDP, SessionOrigin::SharedPromote, true, false);
    let nat_key = fx_nat.fwd_entry.key.clone();
    fx_nat.respawn_and_replay(fx_nat.t0, false); // queues NOT drained yet
    assert_eq!(
        crate::nat::source_nat_pool_statuses(&fx_nat.forwarding.source_nat_rules)[0].used_ports,
        1,
        "#18792 (P4): NatHolder::SharedAuthority keeps SNAT port reserved across worker respawn before any worker drains or hits"
    );
    let t_nat = fx_nat.t0 + 2 * SEC;
    let ha_nat = ha_active_rgs(&[1, 2], t_nat);
    let _ = fx_nat.hit_packet(0, &nat_key, &ha_nat, t_nat, false);
    assert_eq!(
        fx_nat.workers[0]
            .table
            .entry_with_origin(&nat_key)
            .map(|(_, _, o)| o),
        Some(SessionOrigin::SharedPromote)
    );
    assert_eq!(
        crate::nat::source_nat_pool_statuses(&fx_nat.forwarding.source_nat_rules)[0].used_ports,
        1,
        "pre-drain forward re-earn must reserve SNAT holder bit for authority worker"
    );
    // Drain ONLY worker 0's queue (leaving siblings without holders, simulating
    // a 1-worker deploy or already-expired siblings) and verify reservation holds.
    let w0_queue = Arc::clone(&fx_nat.workers[0].queue);
    crate::afxdp::session_glue::apply_worker_commands(
        &w0_queue,
        &mut fx_nat.workers[0].table,
        SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        &fx_nat.forwarding,
        &ha_nat,
        &fx_nat.neighbors,
        0,
        &mut VecDeque::new(),
    );
    assert_eq!(
        fx_nat.workers[0]
            .table
            .entry_with_origin(&nat_key)
            .map(|(_, _, o)| o),
        Some(SessionOrigin::SharedPromote)
    );
    assert_eq!(
        crate::nat::source_nat_pool_statuses(&fx_nat.forwarding.source_nat_rules)[0].used_ports,
        1,
        "SNAT port must remain reserved on authority worker after draining declined UpsertSynced"
    );
    // Clear sibling queues so only worker 0 ever held the SNAT bit, then age out.
    for w in [1, 2] {
        fx_nat.workers[w].queue.lock().unwrap().clear();
    }
    let mut now = t_nat + 65 * SEC;
    for _ in 0..8 {
        let ha_now = ha_active_rgs(&[1, 2], now);
        fx_nat.round(now, &ha_now);
        now += 10 * SEC;
    }
    assert_eq!(fx_nat.ha_closes(), 1);
    assert_eq!(fx_nat.rt_flow_closes(), 1);
    assert_eq!(
        crate::nat::source_nat_pool_statuses(&fx_nat.forwarding.source_nat_rules)[0].used_ports,
        0,
        "SNAT pool port must be released when authority worker expires"
    );

    // Part (c): Pre-drain (`drain_queues = false`) reverse hit with SNAT —
    // exercises `reverse_hit_forward_partner`'s absent-forward `shared_reearn`
    // materialize + promote + SNAT holder reservation path.
    let mut fx_rev = ReearnFixture::new(59077, PROTO_UDP, SessionOrigin::SharedPromote, true, true);
    let rev_fwd_key = fx_rev.fwd_entry.key.clone();
    let rev_rev_key = fx_rev.rev_entry.as_ref().unwrap().key.clone();
    fx_rev.respawn_and_replay(fx_rev.t0, false); // queues NOT drained yet!
    assert!(
        fx_rev.workers[2]
            .table
            .entry_with_origin(&rev_fwd_key)
            .is_none()
    );
    assert!(
        fx_rev.workers[2]
            .table
            .entry_with_origin(&rev_rev_key)
            .is_none()
    );
    assert_eq!(
        crate::nat::source_nat_pool_statuses(&fx_rev.forwarding.source_nat_rules)[0].used_ports,
        1,
        "#18792 (P4): NatHolder::SharedAuthority keeps SNAT port reserved across worker respawn"
    );
    let t_rev = fx_rev.t0 + 2 * SEC;
    let ha_rev = ha_active_rgs(&[1, 2], t_rev);
    let res_rev = fx_rev.hit_packet(2, &rev_rev_key, &ha_rev, t_rev, false);
    assert_eq!(
        res_rev.decision.resolution.disposition,
        ForwardingDisposition::ForwardCandidate
    );
    assert_eq!(
        fx_rev.workers[2]
            .table
            .entry_with_origin(&rev_rev_key)
            .map(|(_, _, o)| o),
        Some(SessionOrigin::SharedPromote),
        "pre-drain reverse hit must materialize and re-earn R"
    );
    assert_eq!(
        fx_rev.workers[2]
            .table
            .entry_with_origin(&rev_fwd_key)
            .map(|(_, _, o)| o),
        Some(SessionOrigin::SharedPromote),
        "pre-drain reverse hit must materialize and re-earn absent forward partner F"
    );
    assert_eq!(
        crate::nat::source_nat_pool_statuses(&fx_rev.forwarding.source_nat_rules)[0].used_ports,
        1,
        "pre-drain reverse re-earn of SNAT forward partner must reserve SNAT holder bit"
    );
    assert_eq!(
        fx_rev
            .coord
            .sessions
            .owner_rg_indexes
            .unowned_local_authority
            .len(),
        0
    );
    for w in [0, 1] {
        fx_rev.workers[w].queue.lock().unwrap().clear();
    }
    fx_rev.apply_commands(t_rev, &ha_rev);
    let mut now = t_rev + 65 * SEC;
    for _ in 0..8 {
        let ha_now = ha_active_rgs(&[1, 2], now);
        fx_rev.round(now, &ha_now);
        now += 10 * SEC;
    }
    assert_eq!(fx_rev.ha_closes(), 1);
    assert_eq!(fx_rev.rt_flow_closes(), 1);
    assert_eq!(
        crate::nat::source_nat_pool_statuses(&fx_rev.forwarding.source_nat_rules)[0].used_ports,
        0,
        "SNAT pool port must be released when reverse-reearned authority worker expires"
    );
}

/// #19030 Seat 3: exhaustive truth table over all 11 `SessionOrigin` variants
/// for `is_reearnable_local_authority()` (compiler enforces exhaustiveness if
/// a new variant is ever added).
#[test]
fn session_origin_is_reearnable_local_authority_truth_table_19030() {
    let all = [
        (SessionOrigin::ForwardFlow, true),
        (SessionOrigin::ReverseFlow, true),
        (SessionOrigin::LocalMiss, true),
        (SessionOrigin::SharedPromote, true),
        (SessionOrigin::MissingNeighborSeed, false),
        (SessionOrigin::FabricPuntSeed, false),
        (SessionOrigin::SyncImport, false),
        (SessionOrigin::SyncLiveness, false),
        (SessionOrigin::SharedMaterialize, false),
        (SessionOrigin::WorkerLocalImport, false),
        (SessionOrigin::TunOrigin, false),
    ];
    for (origin, expected) in all {
        let exhaustiveness_pin = match origin {
            SessionOrigin::ForwardFlow
            | SessionOrigin::ReverseFlow
            | SessionOrigin::LocalMiss
            | SessionOrigin::SharedPromote => true,
            SessionOrigin::MissingNeighborSeed
            | SessionOrigin::FabricPuntSeed
            | SessionOrigin::SyncImport
            | SessionOrigin::SyncLiveness
            | SessionOrigin::SharedMaterialize
            | SessionOrigin::WorkerLocalImport
            | SessionOrigin::TunOrigin => false,
        };
        assert_eq!(exhaustiveness_pin, expected);
        assert_eq!(
            origin.is_reearnable_local_authority(),
            expected,
            "unexpected is_reearnable_local_authority for {origin:?}"
        );
    }
}
