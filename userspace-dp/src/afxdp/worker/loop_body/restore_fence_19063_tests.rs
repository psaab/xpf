// #19063 (Part 2a): restored `SharedPromote` copies never close a session
// this node still serves.
//
// The cells drive several workers through the PRODUCTION paths end to end:
// - install: the RG-activation prewarm
//   (`prewarm_reverse_synced_sessions_for_owner_rgs`) into real per-worker
//   command queues, applied by `apply_worker_commands`;
// - service: the read path (`lookup_with_origin` + `account_packet`) and the
//   ct-slice restamp (`restamp_shared_packet_counts_batch`, identity-bound);
// - expiry: `run_session_housekeeping` (which builds the production
//   `ExpireHaContext`) on EVERY worker in the same instant;
// - close: the REAL flush (`flush_session_deltas_loop`) on a connected event
//   stream, then the siblings' command queues.
//
// `ha_closes` counts the type-2 HA session-sync CLOSE frames delivered for
// the tuple, and `rt_flow_closes` the type-14 RT_FLOW SESSION_CLOSE frames
// carrying the session's id. #19068 makes `RT_FLOW SESSION_CLOSE` emission
// exactly once per restored session without changing HA delete authority.
//
// The fixture is cycle 3's (`fix/19026-promote-prewarm-close` at 973b11b0d9)
// without its directory, so the RED runs at Part 1 use the same harness.

use super::*;
use crate::afxdp::testfx::{test_forwarding_state_split_rgs, test_key, test_metadata, test_resolution};
use crate::protocol::SessionDeltaInfo;
use std::sync::atomic::AtomicU32;

#[path = "restore_fence_19046_tests.rs"]
mod restore_fence_19046_tests;

#[path = "rt_flow_close_exactly_once_19068_tests.rs"]
mod rt_flow_close_exactly_once_19068_tests;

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
    /// This worker's production ct-slice state (`run_ct_slice`): cursor,
    /// cycle start, last slice, volume high water, established cursor.
    ct: (usize, u64, u64, u64, usize),
    ct_pending: Option<super::ct_slice::PendingStageCountsEmission>,
}

struct Fixture {
    /// The activation instant: the REAL monotonic clock at fixture creation,
    /// because `apply_worker_commands` stamps installs with it.
    t0: u64,
    workers: Vec<Worker>,
    /// Workers that still run (a "dead" worker's queue is never applied
    /// and its loop never runs).
    alive: Vec<bool>,
    shared_sessions: Arc<crate::afxdp::ShardedSharedSessions>,
    shared_nat: Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_wire: Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    indexes: SharedSessionOwnerRgIndexes,
    recent: Arc<Mutex<VecDeque<SessionDeltaInfo>>>,
    /// The connected event stream the flush delivers HA and RT_FLOW frames
    /// on, and every frame received from it so far.
    event_stream: Option<crate::event_stream::EventStreamWorkerHandle>,
    event_rx: std::sync::mpsc::Receiver<crate::event_stream::codec::EventFrame>,
    frames: Vec<crate::event_stream::codec::EventFrame>,
    runtime: RuntimeViewChannel,
    rg_epochs: [AtomicU32; crate::afxdp::flow_cache::MAX_RG_EPOCHS],
    pptp: crate::session::pptp_control::PptpControlInbox,
    forwarding: ForwardingState,
    neighbors: Arc<ShardedNeighborMap>,
    row: SyncedSessionEntry,
}

fn ha_at(now_ns: u64) -> BTreeMap<i32, HAGroupRuntime> {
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

impl Fixture {
    /// The locally promoted TCP row (owner RG 1) minted by `minting_worker`.
    fn new(minting_worker: u64) -> Self {
        Self::with_protocol(minting_worker, PROTO_TCP)
    }

    /// The same row for `protocol` (TCP rows also take the #18722
    /// node-evidence keep-alive before the fence; UDP rows reach the fence
    /// directly).
    fn with_protocol(minting_worker: u64, protocol: u8) -> Self {
        Self::with_key(
            minting_worker,
            SessionKey {
                protocol,
                ..test_key()
            },
        )
    }

    /// The same row on `key` (IPv4 or IPv6).
    fn with_key(minting_worker: u64, key: SessionKey) -> Self {
        let protocol = key.protocol;
        let req = crate::SessionSyncRequest {
            operation: "upsert".to_string(),
            addr_family: key.addr_family,
            protocol,
            src_ip: key.src_ip.to_string(),
            dst_ip: key.dst_ip.to_string(),
            src_port: key.src_port,
            dst_port: key.dst_port,
            owner_rg_id: 1,
            session_id: (minting_worker << 48) | 0x1906,
            fwd_packets: 12,
            rev_packets: 12,
            ..crate::SessionSyncRequest::default()
        };
        let mut row = crate::server::helpers::build_synced_session_entry(
            &req,
            &rustc_hash::FxHashMap::default(),
            0,
        )
        .expect("FIXTURE: synced entry");
        row.key = key;
        row.decision = SessionDecision {
            resolution: test_resolution(),
            nat: crate::nat::NatDecision::default(),
            install_table_domain: 0,
            install_table_check: 0,
        };
        let mut metadata = test_metadata();
        metadata.inactivity_timeout_ns = Some(60 * SEC);
        row.metadata = metadata;
        row.origin = SessionOrigin::SharedPromote;
        row.tcp_flags = if protocol == PROTO_TCP {
            crate::tcp_flags::TCP_ACK
        } else {
            0
        };
        let indexes = SharedSessionOwnerRgIndexes::default();
        let workers = (0..WORKERS)
            .map(|w| {
                let mut table = SessionTable::new();
                table.set_session_id_namespace(0, w as u32);
                table.set_live_served_registry(Arc::clone(&indexes.live_served_clocks));
                Worker {
                    table,
                    queue: Arc::new(crate::afxdp::WorkerCommandQueue::new()),
                    barrier: Default::default(),
                    overflow: Vec::new(),
                    recycles: Vec::new(),
                    wedged: false,
                    pending_flush: Vec::new(),
                    ct: (0, 0, 0, 0, 0),
                    ct_pending: None,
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
        let fixture = Self {
            t0: crate::afxdp::neighbor::monotonic_nanos(),
            workers,
            alive: vec![true; WORKERS],
            shared_sessions: std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new()),
            shared_nat: Arc::new(Mutex::new(FastMap::default())),
            shared_wire: Arc::new(Mutex::new(FastMap::default())),
            indexes,
            recent: Arc::new(Mutex::new(VecDeque::new())),
            event_stream: Some(event_handle),
            event_rx,
            frames: Vec::new(),
            runtime: RuntimeViewChannel::default(),
            rg_epochs: std::array::from_fn(|_| AtomicU32::new(0)),
            pptp: crate::session::pptp_control::PptpControlInbox::default(),
            forwarding: fence_forwarding_state(),
            neighbors: Arc::new(ShardedNeighborMap::new()),
            row,
        };
        crate::afxdp::shared_ops::publish_shared_session(
            &fixture.shared_sessions,
            &fixture.shared_nat,
            &fixture.shared_wire,
            &fixture.indexes,
            &fixture.row,
        );
        fixture
    }

    fn queues(&self) -> Vec<Arc<crate::afxdp::WorkerCommandQueue>> {
        self.workers.iter().map(|w| w.queue.clone()).collect()
    }

    /// RG activation: the production prewarm pushes the restore to every
    /// worker queue it is handed.
    fn prewarm(&self, now_ns: u64) {
        crate::afxdp::shared_ops::prewarm_reverse_synced_sessions_for_owner_rgs(
            &self.shared_sessions,
            &self.shared_nat,
            &self.shared_wire,
            &self.indexes,
            &self.queues(),
            SteeringMap::unshared_for_test(-1),
            &self.forwarding,
            &ha_at(now_ns),
            &self.neighbors,
            &[1],
            now_ns / SEC,
        );
    }

    /// Each live worker drains its command queue (the loop top).
    fn apply_commands(&mut self, now_ns: u64) {
        let ha = ha_at(now_ns);
        for (w, worker) in self.workers.iter_mut().enumerate() {
            if !self.alive[w] {
                continue;
            }
            crate::afxdp::session_glue::apply_worker_commands(
                &worker.queue,
                &mut worker.table,
                SteeringMap::unshared_for_test(-1),
                -1,
                -1,
                &self.forwarding,
                &ha,
                &self.neighbors,
                w as u32,
                &mut VecDeque::new(),
            );
        }
    }

    /// One packet of the flow served on worker `w` (read path + accounting),
    /// then optionally published by that worker's ct-slice restamp.
    fn serve(&mut self, w: usize, now_ns: u64, restamp: bool) {
        let key = self.row.key.clone();
        self.serve_key(w, &key, now_ns, restamp);
    }

    /// One packet of the REVERSE direction served on worker `w`: the hit
    /// stamps the reverse half; `account_packet` folds its count onto the
    /// forward copy; the restamp publishes the forward pair.
    fn serve_reverse(&mut self, w: usize, now_ns: u64, restamp: bool) {
        let reverse = crate::session::reverse_session_key(&self.row.key, self.row.decision.nat);
        self.serve_key(w, &reverse, now_ns, restamp);
    }

    fn serve_key(&mut self, w: usize, key: &SessionKey, now_ns: u64, restamp: bool) {
        let flags = self.row.tcp_flags;
        let table = &mut self.workers[w].table;
        assert!(
            table.lookup_with_origin(key, now_ns, flags).is_some(),
            "FIXTURE: worker {w} serves {key:?}"
        );
        table.account_packet(key, 64, flags, 0);
        if restamp {
            self.restamp(w);
        }
    }

    fn restamp(&self, w: usize) {
        let key = &self.row.key;
        let table = &self.workers[w].table;
        crate::afxdp::shared_ops::restamp_shared_packet_counts_batch(
            &self.shared_sessions,
            &self.shared_wire,
            table.session_id_namespace(),
            &[(
                key.clone(),
                crate::nat::NatDecision::default(),
                table.fwd_packets_for(key),
                table.rev_packets_for(key),
                table.packet_counts_and_last_packet_seen_for(key).2,
                // #19063: the source incarnation (identity-bound evidence).
                table.session_id_for(key),
            )],
        );
    }

    /// Every live worker runs its housekeeping in the same instant (each
    /// expiry pass reads shared state before any flush), then each worker's
    /// collected deltas go through the REAL flush, then queues apply.
    fn round(&mut self, now_ns: u64) {
        let ha = ha_at(now_ns);
        let queues = self.queues();
        let by_id: BTreeMap<u32, Arc<crate::afxdp::WorkerCommandQueue>> = queues
            .iter()
            .enumerate()
            .map(|(w, q)| (w as u32, q.clone()))
            .collect();
        let command_queues = crate::afxdp::types::WorkerCommandQueues::new(by_id.clone());
        let shared_runtime = self.runtime.reader();
        for w in 0..WORKERS {
            if !self.alive[w] {
                continue;
            }
            let peers: Vec<_> = queues
                .iter()
                .enumerate()
                .filter(|(p, _)| *p != w)
                .map(|(_, q)| q.clone())
                .collect();
            let worker = &mut self.workers[w];
            let collected = &mut worker.pending_flush;
            let mut collect =
                |_: &mut SessionTable, _: &mut [BindingWorker], _: &mut bool, deltas: &[SessionDelta]| {
                    collected.extend(deltas.iter().cloned());
                };
            let _ = run_session_housekeeping(
                &mut worker.table,
                &mut Vec::new(),
                &WorkerBindingLookup::default(),
                &self.forwarding,
                &ha,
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
                &self.shared_sessions,
                &self.shared_nat,
                &self.shared_wire,
                &self.indexes,
                &shared_runtime,
                &mut worker.wedged,
                &mut worker.recycles,
                &mut worker.overflow,
                &mut worker.barrier,
                &mut collect,
            );
        }
        for w in 0..WORKERS {
            if !self.alive[w] {
                continue;
            }
            let peers: Vec<_> = queues
                .iter()
                .enumerate()
                .filter(|(p, _)| *p != w)
                .map(|(_, q)| q.clone())
                .collect();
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
                &self.shared_sessions,
                &self.shared_nat,
                &self.shared_wire,
                &self.indexes,
                &self.recent,
                &peers,
                &by_id,
                &self.event_stream,
                &self.forwarding,
                &shared_runtime,
                &mut worker.wedged,
                // #18780: the per-drain-cycle bulk (LossResync) latch.
                &mut false,
                &mut None,
                now_ns,
                w as u32,
                &deltas,
            );
        }
        self.apply_commands(now_ns);
    }

    /// Pull every frame the flush has delivered so far.
    fn drain_frames(&mut self) {
        while let Ok(frame) = self.event_rx.try_recv() {
            self.frames.push(frame);
        }
    }

    /// HA session-sync CLOSE frames (type 2) DELIVERED for the session's
    /// tuple (protocol and ports at the payload's head).
    fn ha_closes(&mut self) -> usize {
        self.drain_frames();
        let key = self.row.key.clone();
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

    /// RT_FLOW SESSION_CLOSE frames (type 14) DELIVERED for `session_id`
    /// (the stable id at payload [152:160]).
    fn rt_flow_closes(&mut self, session_id: u64) -> usize {
        self.drain_frames();
        let at = crate::event_stream::codec::FRAME_HEADER_SIZE + 152;
        self.frames
            .iter()
            .map(|frame| frame.as_bytes())
            .filter(|bytes| {
                bytes.len() >= at + 8
                    && bytes[4] == crate::event_stream::codec::MSG_SESSION_CLOSE_RT_FLOW
                    && u64::from_le_bytes(bytes[at..at + 8].try_into().expect("8 bytes"))
                        == session_id
            })
            .count()
    }

    fn shared_present(&self) -> bool {
        (self.shared_sessions).lock_recover_for_test().contains_key(&self.row.key)
    }

    fn has_row(&self, w: usize) -> bool {
        self.workers[w].table.entry_with_origin(&self.row.key).is_some()
    }

    /// The copies' idle window, read from whichever workers hold one (a
    /// worker without a copy reads 0).
    fn window_ns(&self) -> u64 {
        let secs = self
            .workers
            .iter()
            .map(|worker| worker.table.timeout_secs_for(&self.row.key))
            .max()
            .unwrap_or(0);
        assert!(secs > 0, "FIXTURE: some worker holds a restored copy");
        u64::from(secs) * SEC
    }

    /// When a genuinely idle restored session has closed by. Not one window:
    /// at the first expiry pass the reverse replica's node-evidence arm
    /// (#16223/#18722, `opening_companion_keeps_alive`) sees the shared row's
    /// counters for the first time, counts that as a change, and re-stamps
    /// both halves once (`align_node_kept_companion`). The pair then ages one
    /// more window, the forward copy is held for the fence (cadence + GC),
    /// and only then claims. Three windows bound that with room to spare.
    fn idle_close_horizon(&self) -> u64 {
        self.t0 + 3 * self.window_ns() + 40 * SEC
    }

    /// RG activation at `now`: prewarm + every live worker applies it.
    fn activate(&mut self, now_ns: u64) {
        self.prewarm(now_ns);
        self.apply_commands(now_ns);
        for w in 0..WORKERS {
            if self.alive[w] {
                assert_eq!(
                    self.workers[w].table.entry_with_origin(&self.row.key).map(|(_, _, o)| o),
                    Some(SessionOrigin::SharedPromote),
                    "FIXTURE: worker {w} holds the restored copy"
                );
            }
        }
    }

    /// Run 1 s rounds from `from` (exclusive) to `to` (inclusive).
    fn rounds(&mut self, from: u64, to: u64) {
        let mut now = from;
        while now < to {
            now += SEC;
            self.round(now);
        }
    }
}

/// The split-RG forwarding fixture plus an IPv6 LAN route and the client's
/// IPv6 neighbour, so a v6 restored row resolves exactly like the v4 one.
fn fence_forwarding_state() -> ForwardingState {
    let mut forwarding = test_forwarding_state_split_rgs();
    forwarding.connected_v6.push(ConnectedRouteV6 {
        prefix: PrefixV6::from_net(
            Ipv6Net::new("2001:559:8585:bf01::".parse().expect("v6"), 64).expect("v6 net"),
        ),
        host: "2001:559:8585:bf01::".parse().expect("v6"),
        scope: 0,
        ifindex: 6,
        tunnel_endpoint_id: 0,
        table: "inet6.0".to_string(),
    });
    forwarding.neighbors.insert(
        (6, "2001:559:8585:bf01::102".parse().expect("v6")),
        NeighborEntry {
            mac: [0xde, 0xad, 0xbe, 0xef, 0x00, 0x01],
        },
    );
    forwarding
}

fn udp_v4_key() -> SessionKey {
    SessionKey {
        protocol: PROTO_UDP,
        ..test_key()
    }
}

fn udp_v6_key() -> SessionKey {
    SessionKey {
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_UDP,
        src_ip: "2001:559:8585:bf01::102".parse().expect("v6"),
        dst_ip: "2001:559:8585:80::200".parse().expect("v6"),
        ..test_key()
    }
}

fn icmp_v4_key() -> SessionKey {
    SessionKey {
        protocol: crate::ip_proto::PROTO_ICMP,
        ..test_key()
    }
}

/// HA map with every RG inactive: a whole-node standby.
fn ha_inactive(now_ns: u64) -> BTreeMap<i32, HAGroupRuntime> {
    let mut ha = ha_at(now_ns);
    for group in ha.values_mut() {
        group.active = false;
    }
    ha
}

impl Fixture {
    /// One round on a whole-node standby (no RG forwarded here): the same
    /// housekeeping and flush, with `ha_inactive`.
    fn standby_round(&mut self, now_ns: u64) {
        let ha = ha_inactive(now_ns);
        let queues = self.queues();
        let by_id: BTreeMap<u32, Arc<crate::afxdp::WorkerCommandQueue>> = queues
            .iter()
            .enumerate()
            .map(|(w, q)| (w as u32, q.clone()))
            .collect();
        let command_queues = crate::afxdp::types::WorkerCommandQueues::new(by_id);
        let shared_runtime = self.runtime.reader();
        for w in 0..WORKERS {
            let peers: Vec<_> = queues
                .iter()
                .enumerate()
                .filter(|(p, _)| *p != w)
                .map(|(_, q)| q.clone())
                .collect();
            let worker = &mut self.workers[w];
            let mut discard =
                |_: &mut SessionTable, _: &mut [BindingWorker], _: &mut bool, _: &[SessionDelta]| {};
            let _ = run_session_housekeeping(
                &mut worker.table,
                &mut Vec::new(),
                &WorkerBindingLookup::default(),
                &self.forwarding,
                &ha,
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
                &self.shared_sessions,
                &self.shared_nat,
                &self.shared_wire,
                &self.indexes,
                &shared_runtime,
                &mut worker.wedged,
                &mut worker.recycles,
                &mut worker.overflow,
                &mut worker.barrier,
                &mut discard,
            );
        }
    }

    /// Serve `w` forward every second from `from` (exclusive) to `to`
    /// (inclusive), restamping every 10 s of fixture time (the ct-slice
    /// cadence), asserting no Close of the session in any round.
    fn serve_without_close(&mut self, w: usize, reverse: bool, from: u64, to: u64, cell: &str) {
        let id = self.row.session_id;
        let mut now = from;
        while now < to {
            now += SEC;
            let restamp = ((now - self.t0) / SEC) % 10 == 0;
            if reverse {
                self.serve_reverse(w, now, restamp);
            } else {
                self.serve(w, now, restamp);
            }
            self.round(now);
            assert_eq!(
                (self.ha_closes(), self.rt_flow_closes(id)),
                (0, 0),
                "{cell}: a Close of the session worker {w} serves (t=t0+{}s)",
                (now - self.t0) / SEC
            );
        }
    }
}

// ---------------------------------------------------------------------------
// End-to-end cells
// ---------------------------------------------------------------------------

/// #19063 core: after an RG activation the prewarm restores the session on
/// every worker; one worker serves it, the others' copies cross their idle
/// deadline. No copy may close the live session: no HA Close, no RT_FLOW
/// Close, the shared row and every copy survive. On master (and Part 1) the
/// idle copies close at the first crossing and their key-keyed sibling
/// `DeleteSynced` removes the serving copy (the udp acceptance pair's live
/// closes). IPv4 and IPv6 UDP, and ICMP (the live pings of #19026).
fn served_elsewhere_never_closes(key: SessionKey) {
    let mut f = Fixture::with_key(0, key.clone());
    let t0 = f.t0;
    f.activate(t0);
    let end = t0 + 3 * f.window_ns();
    f.serve_without_close(1, false, t0, end, &format!("forward {key:?}"));
    assert!(f.shared_present(), "the live session's shared row survives ({key:?})");
    for w in 0..WORKERS {
        assert!(f.has_row(w), "worker {w}'s copy survives ({key:?})");
    }
}

#[test]
fn restored_copies_never_close_a_session_another_worker_serves_19063() {
    served_elsewhere_never_closes(udp_v4_key());
}

#[test]
fn restored_copies_never_close_a_v6_session_another_worker_serves_19063() {
    served_elsewhere_never_closes(udp_v6_key());
}

#[test]
fn restored_copies_never_close_an_icmp_session_another_worker_serves_19063() {
    served_elsewhere_never_closes(icmp_v4_key());
}

/// The same with only the REVERSE direction served, on a worker that did
/// not mint the row. Reverse service reaches the node evidence through the
/// restamp's either-direction packet TIME (the reverse half's
/// `last_packet_seen_ns`), not through `account_packet`'s counter fold.
#[test]
fn restored_copies_never_close_a_session_served_only_in_reverse_19063() {
    let mut f = Fixture::with_key(0, udp_v4_key());
    let t0 = f.t0;
    f.activate(t0);
    let end = t0 + 3 * f.window_ns();
    f.serve_without_close(2, true, t0, end, "reverse only");
    assert!(f.shared_present());
    for w in 0..WORKERS {
        assert!(f.has_row(w), "worker {w}'s copy survives");
    }
}

/// R14 F4 (restamp lag): the first post-restore packet arrives at +55 s on
/// worker 2, and its restamp lands only at +65 s, after the idle copies
/// cross at about +61 s. The hold covers that lag: no Close.
#[test]
fn restamp_lag_inside_the_hold_never_closes_19063() {
    let mut f = Fixture::with_key(0, udp_v4_key());
    let t0 = f.t0;
    f.activate(t0);
    let id = f.row.session_id;
    let server = 2usize;
    f.rounds(t0, t0 + 54 * SEC);
    f.serve(server, t0 + 55 * SEC, false);
    let mut now = t0 + 55 * SEC;
    let end = t0 + 55 * SEC + f.window_ns();
    while now < end {
        now += SEC;
        if now == t0 + 65 * SEC {
            f.restamp(server);
        }
        f.round(now);
        assert_eq!(
            (f.ha_closes(), f.rt_flow_closes(id)),
            (0, 0),
            "R14 F4: lagging evidence must not let an idle copy close (t=t0+{}s)",
            (now - t0) / SEC
        );
    }
    assert!(f.shared_present() && f.has_row(server));
}

/// The reverse twin of the restamp-lag cell: the only packet is a REPLY at
/// +55 s (worker 2), published at +65 s. The node evidence carries it only
/// through the restamp's either-direction packet TIME (the reverse half's
/// `last_packet_seen_ns`), so an idle copy that crosses at about +61 s must
/// keep the session until that packet's own window ends.
#[test]
fn restamp_lag_of_a_reply_inside_the_hold_never_closes_19063() {
    let mut f = Fixture::with_key(0, udp_v4_key());
    let t0 = f.t0;
    f.activate(t0);
    let id = f.row.session_id;
    let server = 2usize;
    f.rounds(t0, t0 + 54 * SEC);
    f.serve_reverse(server, t0 + 55 * SEC, false);
    let mut now = t0 + 55 * SEC;
    let end = t0 + 55 * SEC + f.window_ns();
    while now < end {
        now += SEC;
        if now == t0 + 65 * SEC {
            f.restamp(server);
        }
        f.round(now);
        assert_eq!(
            (f.ha_closes(), f.rt_flow_closes(id)),
            (0, 0),
            "a reply's lagging evidence must not let an idle copy close (t=t0+{}s)",
            (now - t0) / SEC
        );
    }
    assert!(f.shared_present() && f.has_row(server));
}

/// A genuinely idle restored session still closes, through master's
/// ordinary expiry Close, only after its window plus the hold, and leaves
/// nothing behind. #19068 makes the RT_FLOW SESSION_CLOSE strictly
/// exactly-once across all copies while leaving HA delete authority unchanged.
#[test]
fn an_idle_restored_session_closes_after_the_hold_and_leaves_nothing_19063() {
    let mut f = Fixture::with_key(0, udp_v4_key());
    let t0 = f.t0;
    f.activate(t0);
    let id = f.row.session_id;
    let window = f.window_ns();
    // The copies cross at about the window; the hold keeps them at least
    // one evidence cadence (12.8 s at the default slab) past it.
    f.rounds(t0, t0 + window + 10 * SEC);
    assert_eq!(
        (f.ha_closes(), f.rt_flow_closes(id)),
        (0, 0),
        "no Close inside the window plus the hold"
    );
    let horizon = f.idle_close_horizon();
    f.rounds(t0 + window + 10 * SEC, horizon);
    let (ha, rt) = (f.ha_closes(), f.rt_flow_closes(id));
    assert!((1..=WORKERS).contains(&ha), "HA Closes for the key: {ha}, want 1..={WORKERS}");
    assert_eq!(rt, 1, "#19068: RT_FLOW Closes of A must be exactly 1 (got {rt})");
    assert!(!f.shared_present(), "the shared row is retired");
    for w in 0..WORKERS {
        assert!(!f.has_row(w), "worker {w}'s copy is gone");
    }
}

/// Fence scope: on a whole-node standby (no RG forwarded here) the fence
/// does not run; the copy follows the standby arms (master behaviour until
/// #19065 routes them through the standby HOLD). The cell checks the fence's
/// scope only (no fence hold is ever armed), so it survives #19065.
#[test]
fn the_fence_does_not_run_on_a_whole_node_standby_19063() {
    let mut f = Fixture::with_key(0, udp_v4_key());
    let t0 = f.t0;
    f.activate(t0);
    let key = f.row.key.clone();
    let horizon = t0 + 2 * f.window_ns();
    let mut now = t0;
    while now < horizon {
        now += SEC;
        f.standby_round(now);
        for w in 0..WORKERS {
            assert!(
                f.workers[w].table.promote_fence_hold_for(&key).is_none(),
                "worker {w}: the fence armed a hold off-RG (t=t0+{}s)",
                (now - t0) / SEC
            );
        }
    }
}

/// #19046 (closed #19063 residual): packet admission on worker 2 updates the
/// per-incarnation live-served clock immediately, so even when worker 2's
/// ct-slice restamp does not land until after the idle copies' hold would have
/// ended (+85 s vs ~+75 s), the restore fence sees the admitted packet at +55 s
/// and keeps the live session with zero Closes.
#[test]
fn evidence_published_after_the_hold_still_keeps_the_session_19063() {
    let mut f = Fixture::with_key(0, udp_v4_key());
    let t0 = f.t0;
    f.activate(t0);
    let id = f.row.session_id;
    let server = 2usize;
    f.rounds(t0, t0 + 54 * SEC);
    f.serve(server, t0 + 55 * SEC, false);
    let mut now = t0 + 55 * SEC;
    while now < t0 + 100 * SEC {
        now += SEC;
        if now == t0 + 85 * SEC {
            f.restamp(server);
        }
        f.round(now);
    }
    assert_eq!((f.ha_closes(), f.rt_flow_closes(id)), (0, 0));
}

/// #19068 (G1-lite): a forward resume that installs B over a held single
/// `SharedPromote` copy emits A's `Close` delta before B's `Open`, so A's
/// RT_FLOW SESSION_CLOSE record is emitted exactly once while B stays live
/// and 0 HA Close is sent for superseded A.
#[test]
fn a_forward_resume_over_a_held_single_copy_keeps_the_old_record_19063() {
    let mut f = Fixture::with_key(0, udp_v4_key());
    let t0 = f.t0;
    f.activate(t0);
    let key = f.row.key.clone();
    let id = f.row.session_id;
    for w in 1..WORKERS {
        f.workers[w].table.delete(&key);
    }
    let window = f.window_ns();
    f.rounds(t0, t0 + window + 3 * SEC);
    assert!(
        f.workers[0].table.promote_fence_hold_for(&key).is_some(),
        "FIXTURE: the single copy is held"
    );
    let now = t0 + window + 4 * SEC;
    assert!(f.workers[0].table.install_with_protocol_with_origin(
        key.clone(),
        f.row.decision,
        f.row.metadata.clone(),
        SessionOrigin::ForwardFlow,
        now,
        PROTO_UDP,
        0,
    ));
    let fresh = f.workers[0].table.synced_entry_for(&key).expect("B");
    assert_ne!(fresh.session_id, id, "B must allocate a distinct session_id");
    crate::afxdp::shared_ops::publish_shared_session(
        &f.shared_sessions,
        &f.shared_nat,
        &f.shared_wire,
        &f.indexes,
        &fresh,
    );
    // Flush A's replacement Close + B's Open while B is still live.
    f.round(now + SEC);
    assert_eq!(f.rt_flow_closes(id), 1, "A's RT_FLOW record emitted immediately");
    assert_eq!(
        f.ha_closes(),
        0,
        "superseded A must send 0 HA Close so peer keeps B"
    );
    assert!(f.shared_present(), "B stays live in shared_sessions");
    assert_eq!(
        f.workers[0].table.session_id_for(&key),
        fresh.session_id,
        "B stays live on worker 0"
    );
    f.rounds(now + SEC, now + 3 * window);
    assert_eq!(f.rt_flow_closes(id), 1, "A's RT_FLOW record stays exactly 1");
    assert_eq!(
        f.rt_flow_closes(fresh.session_id),
        1,
        "B eventually closes with its own single RT_FLOW record"
    );
}

// ---------------------------------------------------------------------------
// Unit cells on the fence step and the identity-bound restamp
// ---------------------------------------------------------------------------

const CADENCE: u64 = 13 * SEC;
const SESSION_GC_INTERVAL_NS: u64 = crate::session::SESSION_GC_INTERVAL_NS;
const WINDOW: u64 = 60 * SEC;

fn fence_ctx<'a>(
    shared_row: &'a dyn Fn(&SessionKey) -> Option<crate::session::SharedRowIdentity>,
    forwards: &'a dyn Fn(i32) -> bool,
    epoch: &'a dyn Fn(i32) -> u32,
    node_served: &'a dyn Fn(&SessionKey) -> crate::session::NodeServedEvidence,
) -> crate::session::ExpireHaContext<'a> {
    crate::session::ExpireHaContext {
        node_active: true,
        forwards_rg: forwards,
        epoch_of: epoch,
        ceiling_mult: crate::session::STALE_SYNCED_CEILING_MULT,
        ceiling_abs_ns: crate::session::STALE_SYNCED_CEILING_ABS_NS,
        node_served,
        shared_row,
        fence_evidence_cadence_ns: CADENCE,
    }
}

fn identity(session_id: u64, packets: u64, last_served_ns: u64) -> crate::session::SharedRowIdentity {
    crate::session::SharedRowIdentity {
        session_id,
        packets,
        last_served_ns,
    }
}

/// Codex r2 P1 (reverse half): this copy's own either-direction service is
/// read FIRST, so a shared row that is absent or names another incarnation
/// cannot override it. With the copy idle, those rows close it (master's
/// path).
#[test]
fn own_service_keeps_a_copy_whatever_the_shared_row_says_19063() {
    let key = udp_v4_key();
    let (forwards, epoch) = (|_: i32| true, |_: i32| 0u32);
    let served = |_: &SessionKey| crate::session::NodeServedEvidence::default();
    let now = 1_000 * SEC;
    let own_recent = now - 5 * SEC;
    let own_stale = now - 2 * WINDOW;
    let absent = |_: &SessionKey| None;
    let replaced = |_: &SessionKey| Some(identity(99, 10, now));
    for (name, shared) in [
        ("absent", &absent as &dyn Fn(&SessionKey) -> Option<_>),
        ("replaced", &replaced as &dyn Fn(&SessionKey) -> Option<_>),
    ] {
        let ha = fence_ctx(shared, &forwards, &epoch, &served);
        let mut table = SessionTable::new();
        assert_eq!(
            table.promote_fence_step(&ha, &key, 7, own_stale, own_recent, WINDOW, now),
            crate::session::PromoteFence::KeepAlive {
                last_seen_ns: own_recent
            },
            "{name}: own service keeps the copy"
        );
        assert_eq!(
            table.promote_fence_step(&ha, &key, 7, own_stale, own_stale, WINDOW, now),
            crate::session::PromoteFence::Close,
            "{name}: an idle copy closes"
        );
    }
}

/// R14 r2 A, and the coordinator's "tie a hold to what it was armed under".
/// A hold closes only on the `last_seen_ns` AND the evidence it was armed
/// under. A re-stamped row (an HA-transition refresh, SELF-HEAL, a
/// keep-alive) gets a FULL fresh hold, and so does any change of
/// `last_served_ns`, even one still outside the window.
#[test]
fn a_hold_closes_only_on_its_own_anchor_and_evidence_19063() {
    let key = udp_v4_key();
    let (forwards, epoch) = (|_: i32| true, |_: i32| 0u32);
    let served = |_: &SessionKey| crate::session::NodeServedEvidence::default();
    let t = 1_000 * SEC;
    let idle_since = t - 2 * WINDOW;
    let armed = identity(7, 24, idle_since);
    let same = |_: &SessionKey| Some(armed);
    let restamped_stale = |_: &SessionKey| Some(identity(7, 24, idle_since + SEC));
    let ha = fence_ctx(&same, &forwards, &epoch, &served);
    let mut table = SessionTable::new();
    let until = match table.promote_fence_step(&ha, &key, 7, idle_since, 0, WINDOW, t) {
        crate::session::PromoteFence::Defer { until_ns } => until_ns,
        other => panic!("FIXTURE: an idle copy is held first, got {other:?}"),
    };
    assert_eq!(until, t + CADENCE + SESSION_GC_INTERVAL_NS);
    let after = until + SEC;

    // The row was re-stamped while held (anchor moved): a full fresh hold.
    let mut moved = SessionTable::new();
    let _ = moved.promote_fence_step(&ha, &key, 7, idle_since, 0, WINDOW, t);
    assert_eq!(
        moved.promote_fence_step(&ha, &key, 7, idle_since + 30 * SEC, 0, WINDOW, after),
        crate::session::PromoteFence::Defer {
            until_ns: after + CADENCE + SESSION_GC_INTERVAL_NS
        },
        "R14 A: a re-stamped row never inherits an expired hold"
    );

    // A restamp landed (last_served changed, still outside the window).
    let ha_restamped = fence_ctx(&restamped_stale, &forwards, &epoch, &served);
    let mut changed = SessionTable::new();
    let _ = changed.promote_fence_step(&ha, &key, 7, idle_since, 0, WINDOW, t);
    assert_eq!(
        changed.promote_fence_step(&ha_restamped, &key, 7, idle_since, 0, WINDOW, after),
        crate::session::PromoteFence::Defer {
            until_ns: after + CADENCE + SESSION_GC_INTERVAL_NS
        },
        "changed evidence arms a fresh hold"
    );

    // Control: the same anchor and the same evidence close.
    assert_eq!(
        table.promote_fence_step(&ha, &key, 7, idle_since, 0, WINDOW, after),
        crate::session::PromoteFence::Close
    );
    assert!(table.promote_fence_hold_for(&key).is_none(), "the hold is dropped");
}


/// Codex r2 P2#4: the restamp's serving evidence is bound to the source
/// incarnation. A delayed restamp of the old incarnation A (another
/// worker's copy) must not stamp A's service onto its replacement B under
/// the same key, in either restamp writer; B's own restamp does.
#[test]
fn a_delayed_old_incarnation_restamp_never_stamps_the_replacement_19063() {
    let f = Fixture::with_key(0, udp_v4_key());
    let key = f.row.key.clone();
    let a = f.row.session_id;
    let mut b_row = f.row.clone();
    b_row.session_id = a + 1;
    crate::afxdp::shared_ops::publish_shared_session(
        &f.shared_sessions,
        &f.shared_nat,
        &f.shared_wire,
        &f.indexes,
        &b_row,
    );
    let last_served = || {
        (f.shared_sessions).lock_recover_for_test()
            .get(&key)
            .map(|row| (row.session_id, row.last_served_ns))
    };
    assert_eq!(last_served(), Some((a + 1, 0)), "FIXTURE: B starts from its own value");
    let nat = crate::nat::NatDecision::default();
    crate::afxdp::shared_ops::restamp_shared_packet_counts_batch(
        &f.shared_sessions,
        &f.shared_wire,
        0,
        &[(key.clone(), nat, 50, 50, 777 * SEC, a)],
    );
    crate::afxdp::shared_ops::restamp_shared_packet_counts(
        &f.shared_sessions,
        &f.shared_wire,
        &key,
        nat,
        0,
        a,
        778 * SEC,
        51,
        51,
    );
    assert_eq!(last_served(), Some((a + 1, 0)), "A's restamps leave B's evidence alone");
    crate::afxdp::shared_ops::restamp_shared_packet_counts_batch(
        &f.shared_sessions,
        &f.shared_wire,
        0,
        &[(key.clone(), nat, 52, 52, 800 * SEC, a + 1)],
    );
    assert_eq!(last_served(), Some((a + 1, 800 * SEC)), "B's own restamp stamps it");
    crate::afxdp::shared_ops::restamp_shared_packet_counts(
        &f.shared_sessions,
        &f.shared_wire,
        &key,
        nat,
        0,
        a + 1,
        801 * SEC,
        53,
        53,
    );
    assert_eq!(last_served(), Some((a + 1, 801 * SEC)), "and so does the single-pair writer");
}

/// Publication keeps the serving evidence monotonic per incarnation: a
/// same-incarnation republication carrying a smaller `last_served_ns` keeps
/// the larger value, and a new incarnation starts from its own.
#[test]
fn republication_keeps_last_served_per_incarnation_19063() {
    let f = Fixture::with_key(0, udp_v4_key());
    let key = f.row.key.clone();
    let read = || {
        (f.shared_sessions).lock_recover_for_test()
            .get(&key)
            .map(|row| row.last_served_ns)
    };
    let publish = |row: &SyncedSessionEntry| {
        crate::afxdp::shared_ops::publish_shared_session(
            &f.shared_sessions,
            &f.shared_nat,
            &f.shared_wire,
            &f.indexes,
            row,
        )
    };
    let mut served = f.row.clone();
    served.last_served_ns = 65 * SEC;
    publish(&served);
    assert_eq!(read(), Some(65 * SEC));
    publish(&f.row);
    assert_eq!(read(), Some(65 * SEC), "same-incarnation republication keeps it");
    let mut next = f.row.clone();
    next.session_id += 1;
    publish(&next);
    assert_eq!(read(), Some(0), "a new incarnation starts from its own");
}

// ---------------------------------------------------------------------------
// Fold cycle 1 (reviews of 9a599d0900): the production evidence publisher
// ---------------------------------------------------------------------------

impl Fixture {
    /// Worker `w`'s production ct-slice (`run_ct_slice`, which runs at its
    /// own cadence and publishes the evidence), instead of `Fixture::restamp`.
    fn ct_slice(&mut self, w: usize, now_ns: u64) {
        let mut forwarding = Arc::new(self.forwarding.clone());
        let fabrics = Arc::new(EpochArcSwap::from_pointee(Vec::<FabricLink>::new()));
        let wg_queues = Arc::new(EpochArcSwap::from_pointee(std::collections::BTreeMap::new()));
        let mut wg_batch = crate::afxdp::wg_uncovered_forward::WgUncoveredInjectedBatch::new();
        let worker = &mut self.workers[w];
        let (cursor, cycle_start, last_slice, high_water, est_cursor) = &mut worker.ct;
        let mut refresh_errors = 0u64;
        super::ct_slice::run_ct_slice(
            &mut worker.table,
            &mut forwarding,
            now_ns,
            -1,
            -1,
            cursor,
            cycle_start,
            last_slice,
            high_water,
            &mut refresh_errors,
            &fabrics,
            &wg_queues,
            &mut wg_batch,
            w as u32,
            &self.shared_sessions,
            &self.shared_wire,
            &self.indexes,
            est_cursor,
            &mut worker.ct_pending,
        );
    }

    /// One round with every worker's production ct-slice first.
    fn round_with_ct_slice(&mut self, now_ns: u64) {
        for w in 0..WORKERS {
            self.ct_slice(w, now_ns);
        }
        self.round(now_ns);
    }
}

/// Codex review of 9a599d0900 (P1): a single-FIN half-close is live service:
/// the non-FINed direction keeps flowing. `ct_slice_forward_pairs` skips
/// CLOSING rows (their stage/count policy), so that service never reached
/// `last_served_ns`. The extras collector carries it, for `last_served_ns`
/// only, with the reply's packet time.
#[test]
fn half_close_service_is_collected_19063() {
    let mut f = Fixture::new(0);
    let t0 = f.t0;
    f.activate(t0);
    let key = f.row.key.clone();
    let fin = crate::tcp_flags::TCP_FIN | crate::tcp_flags::TCP_ACK;
    assert!(f.workers[2].table.lookup_with_origin(&key, t0 + SEC, fin).is_some());
    f.workers[2].table.account_packet_at(&key, 64, fin, 0, t0 + SEC);
    f.serve_reverse(2, t0 + 2 * SEC, false);
    let table = &f.workers[2].table;
    assert_eq!(
        table.packet_counts_and_last_packet_seen_for(&key).2,
        t0 + 2 * SEC,
        "FIXTURE: the reply is this pair's newest packet"
    );
    let mut pairs = Vec::new();
    table.ct_slice_forward_pairs(0, usize::MAX, &mut pairs);
    assert!(
        !pairs.iter().any(|p| p.0 == key),
        "FIXTURE: the closing forward is outside the stage/count publisher"
    );
    let mut extras = Vec::new();
    table.ct_slice_last_served_extras(0, usize::MAX, &mut extras);
    assert!(
        extras.iter().any(|e| e.0 == key && e.2 == t0 + 2 * SEC && e.3 == f.row.session_id),
        "Codex P1: admitted half-close service reaches the serving-evidence publisher"
    );
}

/// The end-to-end twin, through every worker's PRODUCTION ct-slice: worker 2
/// sees one FIN, then serves replies every second through the other copies'
/// window plus hold. No copy may close the live half-closed session.
#[test]
fn a_half_closed_session_served_on_another_worker_never_closes_19063() {
    let mut f = Fixture::new(0);
    let t0 = f.t0;
    f.activate(t0);
    let key = f.row.key.clone();
    let id = f.row.session_id;
    let fin = crate::tcp_flags::TCP_FIN | crate::tcp_flags::TCP_ACK;
    assert!(f.workers[2].table.lookup_with_origin(&key, t0 + SEC, fin).is_some());
    f.workers[2].table.account_packet_at(&key, 64, fin, 0, t0 + SEC);
    let end = t0 + 3 * f.window_ns();
    let mut now = t0 + SEC;
    while now < end {
        now += SEC;
        f.serve_reverse(2, now, false);
        f.round_with_ct_slice(now);
        assert_eq!(
            (f.ha_closes(), f.rt_flow_closes(id)),
            (0, 0),
            "Codex P1: a Close of the half-closed session worker 2 serves (t=t0+{}s)",
            (now - t0) / SEC
        );
    }
    assert!(f.shared_present(), "the live session's shared row survives");
}

/// R7 review of 9a599d0900 (F1): the serving worker holds only the REVERSE
/// half (its restored forward copy is gone: the prewarm missed it, or it was
/// evicted). Its reply service is published onto the shared FORWARD row
/// through the production ct-slice, so the idle copies keep the session.
#[test]
fn reverse_only_service_on_another_worker_keeps_the_session_19063() {
    let mut f = Fixture::with_key(0, udp_v4_key());
    let t0 = f.t0;
    f.activate(t0);
    let forward = f.row.key.clone();
    let reverse = crate::session::reverse_session_key(&forward, f.row.decision.nat);
    f.workers[2].table.delete(&forward);
    assert!(
        f.workers[2].table.entry_with_origin(&forward).is_none()
            && f.workers[2].table.entry_with_origin(&reverse).is_some(),
        "FIXTURE: worker 2 holds only the reverse half"
    );
    let id = f.row.session_id;
    let end = t0 + 3 * f.window_ns();
    let mut now = t0;
    while now < end {
        now += SEC;
        f.serve_reverse(2, now, false);
        f.round_with_ct_slice(now);
        assert_eq!(
            (f.ha_closes(), f.rt_flow_closes(id)),
            (0, 0),
            "R7 F1: a Close of the session worker 2 serves in reverse only (t=t0+{}s)",
            (now - t0) / SEC
        );
    }
    assert!(f.shared_present());
    assert!(f.workers[2].table.entry_with_origin(&reverse).is_some(), "the serving row survives");
}

/// Fold cycle 2 (R7's key-consistency rule on 695c270b4d). This replaces
/// the cycle-1 cell `old_reverse_service_is_not_new_forward_service_19063`,
/// which was built on the Codex P2a premise. Forward B replaced A on worker
/// 0, and A's reverse row survived at B's derived reverse key. That row's own
/// forward key IS B's key, so a reply it forwards is a reply to B's tuple.
/// The wire carries no session id. The reply counts as B's service in the
/// fence's own evidence and in the publisher, under B's id.
#[test]
fn a_reply_at_the_forwards_derived_reverse_key_is_its_service_19063() {
    let mut f = Fixture::with_key(0, udp_v4_key());
    let t0 = f.t0;
    f.activate(t0);
    let key = f.row.key.clone();
    let reverse = crate::session::reverse_session_key(&key, f.row.decision.nat);
    let a = f.row.session_id;
    let mut b = f.row.clone();
    b.session_id = a + 1;
    assert!(f.workers[0].table.upsert_synced_with_origin(
        b.clone().into_session_install(t0 + SEC),
        true
    ));
    assert_eq!(f.workers[0].table.session_id_for(&reverse), a, "FIXTURE: reverse A survives");
    assert_eq!(f.workers[0].table.session_id_for(&key), a + 1, "FIXTURE: forward B replaced A");
    crate::afxdp::shared_ops::publish_shared_session(
        &f.shared_sessions,
        &f.shared_nat,
        &f.shared_wire,
        &f.indexes,
        &b,
    );
    let reply = t0 + 2 * SEC;
    f.serve_reverse(0, reply, false);
    assert_eq!(
        f.workers[0].table.packet_counts_and_last_packet_seen_for(&key).2,
        reply,
        "the fence's own evidence for B counts the reply on B's tuple"
    );
    let mut pairs = Vec::new();
    f.workers[0].table.ct_slice_forward_pairs(0, usize::MAX, &mut pairs);
    assert!(
        pairs.iter().any(|p| p.0 == key && p.4 == reply && p.5 == a + 1),
        "the publisher carries the reply as B's service, under B's id"
    );
    crate::afxdp::shared_ops::restamp_shared_packet_counts_batch(
        &f.shared_sessions,
        &f.shared_wire,
        f.workers[0].table.session_id_namespace(),
        &pairs,
    );
    let rows = (f.shared_sessions).lock_recover_for_test();
    let row = rows.get(&key).expect("B");
    assert_eq!(row.session_id, a + 1);
    assert_eq!(row.last_served_ns, reply, "B's evidence includes the reply on its tuple");
}

/// Codex review of 9a599d0900 (P2b): an unknown id (0) is not "the same
/// incarnation" for `last_served_ns`. Publishing an id-0 row and then a
/// different B must not carry A's service into B.
#[test]
fn an_unknown_id_never_bridges_last_served_into_another_session_19063() {
    let f = Fixture::with_key(0, udp_v4_key());
    let key = f.row.key.clone();
    let read = || {
        (f.shared_sessions).lock_recover_for_test()
            .get(&key)
            .map(|row| row.last_served_ns)
    };
    let publish = |row: &SyncedSessionEntry| {
        crate::afxdp::shared_ops::publish_shared_session(
            &f.shared_sessions,
            &f.shared_nat,
            &f.shared_wire,
            &f.indexes,
            row,
        )
    };
    let mut served = f.row.clone();
    served.last_served_ns = 65 * SEC;
    publish(&served);
    assert_eq!(read(), Some(65 * SEC), "FIXTURE: A is served");
    let mut unknown = f.row.clone();
    unknown.session_id = 0;
    publish(&unknown);
    let mut b = f.row.clone();
    b.session_id += 1;
    publish(&b);
    assert_eq!(read(), Some(0), "an unknown identity must not bridge A's service into B");
}

/// Codex review of 9a599d0900 (P3): the scheduler, not just the helper. An
/// installed idle cohort is driven through housekeeping on EVERY GC tick
/// from before the crossing to past the hold. Each copy reads the shared row
/// at its crossing and at its hold end, and nowhere in between. A Defer that
/// revisited every GC interval would read about 14 times per copy.
#[test]
fn an_idle_cohort_reads_the_shared_row_only_at_crossing_and_hold_end_19063() {
    let mut f = Fixture::with_key(0, udp_v4_key());
    let t0 = f.t0;
    f.activate(t0);
    let id = f.row.session_id;
    let horizon = f.idle_close_horizon();
    let mut now = t0;
    while now < horizon && f.rt_flow_closes(id) == 0 {
        now += SEC;
        f.round(now);
    }
    let reads: u64 = (0..WORKERS)
        .map(|w| f.workers[w].table.promote_fence_shared_reads_for_test())
        .sum();
    eprintln!("#19063 cohort shared-row reads: {reads} for {WORKERS} copies, closed at t0+{}s", (now - t0) / SEC);
    assert_eq!(
        f.rt_flow_closes(id),
        1,
        "FIXTURE/#19068: the idle cohort closed with exactly 1 RT_FLOW Close"
    );
    assert!(
        reads <= 2 * WORKERS as u64,
        "Codex P3: {reads} shared-row reads for {WORKERS} copies; at most one at the crossing and one at hold end each"
    );
}


/// The extras publisher does NOT widen the RST/TIME_WAIT policy: a pair that
/// has seen both FINs, or an RST, publishes no service.
#[test]
fn time_wait_and_reset_pairs_publish_no_service_19063() {
    let fin = crate::tcp_flags::TCP_FIN | crate::tcp_flags::TCP_ACK;
    let rst = crate::tcp_flags::TCP_RST | crate::tcp_flags::TCP_ACK;
    for case in ["both FINs", "RST"] {
        let mut f = Fixture::new(0);
        let t0 = f.t0;
        f.activate(t0);
        let key = f.row.key.clone();
        let reverse = crate::session::reverse_session_key(&key, f.row.decision.nat);
        let table = &mut f.workers[2].table;
        match case {
            "both FINs" => {
                assert!(table.lookup_with_origin(&key, t0 + SEC, fin).is_some());
                table.account_packet_at(&key, 64, fin, 0, t0 + SEC);
                let _ = table.lookup_with_origin(&reverse, t0 + 2 * SEC, fin);
                table.account_packet_at(&reverse, 64, fin, 0, t0 + 2 * SEC);
            }
            _ => {
                let _ = table.lookup_with_origin(&key, t0 + SEC, rst);
                table.account_packet_at(&key, 64, rst, 0, t0 + SEC);
            }
        }
        assert!(
            table.entry_with_origin(&key).is_some(),
            "FIXTURE ({case}): the closing forward row is still in the table"
        );
        let mut extras = Vec::new();
        table.ct_slice_last_served_extras(0, usize::MAX, &mut extras);
        assert!(
            !extras.iter().any(|e| e.0 == key),
            "{case}: a terminal pair publishes no serving evidence"
        );
    }
}

/// Fold cycle 2: the reachable mixed pair on a non-minting worker. This
/// replaces the cycle-1 cell
/// `a_replaced_forward_keeps_publishing_its_own_service_beside_a_stale_reverse_19063`,
/// which was built on the Codex P2a premise. Forward B replaced A while A's
/// reverse stayed. What #18722/#18742 protect still holds for B: its own
/// forward packet is its service. The later reply through A's surviving
/// reverse row is also its service, because that row's own forward key is
/// B's key. The newer of the two is published as `last_served_ns` and as
/// the #18742 sibling recency, a real packet time from a non-minting worker.
/// Worker 1 holds the pair, so its namespace differs from B's minting
/// namespace.
#[test]
fn a_replaced_forward_publishes_its_own_and_its_tuples_reply_service_19063() {
    let mut f = Fixture::with_key(0, udp_v4_key());
    let t0 = f.t0;
    f.activate(t0);
    let key = f.row.key.clone();
    let reverse = crate::session::reverse_session_key(&key, f.row.decision.nat);
    let a = f.row.session_id;
    let mut b = f.row.clone();
    b.session_id = a + 1;
    let w = 1usize;
    assert!(f.workers[w].table.upsert_synced_with_origin(
        b.clone().into_session_install(t0 + SEC),
        true
    ));
    assert_eq!(f.workers[w].table.session_id_for(&reverse), a, "FIXTURE: reverse A survives");
    crate::afxdp::shared_ops::publish_shared_session(
        &f.shared_sessions,
        &f.shared_nat,
        &f.shared_wire,
        &f.indexes,
        &b,
    );
    let own = t0 + 2 * SEC;
    let reply = t0 + 3 * SEC;
    f.serve(w, own, false);
    assert_eq!(
        f.workers[w].table.packet_counts_and_last_packet_seen_for(&key).2,
        own,
        "B's own forward packet is its service"
    );
    f.serve_reverse(w, reply, false);
    assert_eq!(
        f.workers[w].table.packet_counts_and_last_packet_seen_for(&key).2,
        reply,
        "the later reply on B's tuple is its service too"
    );
    f.restamp(w);
    let rows = (f.shared_sessions).lock_recover_for_test();
    let row = rows.get(&key).expect("B");
    assert_eq!(row.session_id, a + 1);
    assert_eq!(row.last_served_ns, reply, "B's newest service is published as its evidence");
    assert_eq!(
        row.sibling_last_seen_ns, reply,
        "#18742: the sibling recency is a real packet time on B's tuple"
    );
}

/// The production pair whose halves have DIFFERENT ids: an import with a
/// wire id of 0 (a legacy peer, a tunnel replica) allocates a fresh id per
/// half. The reverse row's own forward key is the forward's key, so it is
/// the forward's companion, and its reply still counts as the pair's
/// service.
#[test]
fn a_fresh_id_import_companion_still_counts_its_reply_19063() {
    let f = Fixture::with_key(0, udp_v4_key());
    let t0 = f.t0;
    let key = f.row.key.clone();
    let reverse_key = crate::session::reverse_session_key(&key, f.row.decision.nat);
    let mut table = SessionTable::new();
    table.set_session_id_namespace(0, 2);
    let mut forward = f.row.clone();
    forward.session_id = 0;
    assert!(table.upsert_synced_with_origin(forward.into_session_install(t0), true));
    let mut reverse = f.row.clone();
    reverse.key = reverse_key.clone();
    reverse.metadata.is_reverse = true;
    reverse.session_id = 0;
    assert!(table.upsert_synced_with_origin(reverse.into_session_install(t0), true));
    let (fid, rid) = (table.session_id_for(&key), table.session_id_for(&reverse_key));
    assert!(fid != 0 && rid != 0 && fid != rid, "FIXTURE: fresh, different ids ({fid}, {rid})");
    assert!(table.lookup_with_origin(&reverse_key, t0 + 5 * SEC, 0).is_some());
    table.account_packet(&reverse_key, 64, 0, 0);
    assert_eq!(
        table.packet_counts_and_last_packet_seen_for(&key).2,
        t0 + 5 * SEC,
        "a companion whose own forward is this key counts, whatever its id"
    );
}

/// Fold cycle 2 (R7's caveat on 695c270b4d: no cell told key consistency
/// from "any reverse row counts"). Forward K is under SNAT, so its replies
/// arrive on `R = reverse_session_key(K, N)`. Two kinds of row can sit at R:
/// - K's companion, whose own forward key is K (its decision is N reversed).
///   It counts whatever its id and install order; here it is installed
///   BEFORE K, with a different id.
/// - another flow's reverse row after NAT tuple reuse, whose own forward key
///   is not K. It never counts, though it is installed after K.
#[test]
fn a_reverse_row_counts_only_when_its_own_forward_is_this_key_19063() {
    let f = Fixture::with_key(0, udp_v4_key());
    let t0 = f.t0;
    let key = f.row.key.clone();
    let nat = crate::nat::NatDecision {
        rewrite_src: Some("172.16.80.8".parse().expect("v4")),
        rewrite_src_port: Some(40_000),
        ..crate::nat::NatDecision::default()
    };
    let reverse_key = crate::session::reverse_session_key(&key, nat);
    let companion_nat = nat.reverse(key.src_ip, key.dst_ip, key.src_port, key.dst_port);
    let reused_nat = crate::nat::NatDecision::default();
    assert_eq!(
        crate::session::reverse_session_key(&reverse_key, companion_nat),
        key,
        "FIXTURE: the companion's own forward key is K"
    );
    assert_ne!(
        crate::session::reverse_session_key(&reverse_key, reused_nat),
        key,
        "FIXTURE: the reused tuple's own forward key is another session's"
    );
    let own = t0 + 2 * SEC;
    let reply = t0 + 4 * SEC;
    for (case, reverse_nat, reverse_first, want) in [
        ("companion", companion_nat, true, reply),
        ("reused tuple", reused_nat, false, own),
    ] {
        let mut table = SessionTable::new();
        table.set_session_id_namespace(0, 2);
        let mut forward = f.row.clone();
        forward.decision.nat = nat;
        let mut reverse = f.row.clone();
        reverse.key = reverse_key.clone();
        reverse.metadata.is_reverse = true;
        reverse.decision.nat = reverse_nat;
        reverse.session_id = forward.session_id + 1;
        let order = if reverse_first { [&reverse, &forward] } else { [&forward, &reverse] };
        for row in order {
            assert!(
                table.upsert_synced_with_origin(row.clone().into_session_install(t0), true),
                "FIXTURE ({case}): install {:?}",
                row.key
            );
        }
        assert!(table.lookup_with_origin(&key, own, 0).is_some(), "FIXTURE ({case}): K serves");
        table.account_packet(&key, 64, 0, 0);
        assert!(table.lookup_with_origin(&reverse_key, reply, 0).is_some(), "FIXTURE ({case}): R serves");
        table.account_packet(&reverse_key, 64, 0, 0);
        assert_eq!(
            table.packet_counts_and_last_packet_seen_for(&reverse_key).2,
            reply,
            "FIXTURE ({case}): the row at R recorded the reply"
        );
        assert_eq!(
            table.packet_counts_and_last_packet_seen_for(&key).2,
            want,
            "{case}: K's pair time counts the row at R only when R's own forward is K"
        );
        let mut pairs = Vec::new();
        table.ct_slice_forward_pairs(0, usize::MAX, &mut pairs);
        assert!(
            pairs.iter().any(|p| p.0 == key && p.4 == want),
            "{case}: the publisher carries the same pair time"
        );
    }
}

/// Fold cycle 2 (Codex F2 / R7-2 / R14 S1 on 695c270b4d): a reverse-only
/// row that saw a terminal event publishes no service, through the writer.
/// It covers the reverse's own RST and both FINs, each followed by a
/// straggler ACK the lookup may still admit inside the fixed fuse. The
/// single-FIN half-close is the control: its reverse-only service is
/// live and still published.
#[test]
fn a_terminal_reverse_only_row_publishes_no_service_19063() {
    let fin = crate::tcp_flags::TCP_FIN | crate::tcp_flags::TCP_ACK;
    let rst = crate::tcp_flags::TCP_RST | crate::tcp_flags::TCP_ACK;
    let ack = crate::tcp_flags::TCP_ACK;
    for case in ["reverse RST", "both FINs", "single FIN (control)"] {
        let mut f = Fixture::new(0);
        let t0 = f.t0;
        f.activate(t0);
        let key = f.row.key.clone();
        let reverse = crate::session::reverse_session_key(&key, f.row.decision.nat);
        let served = |f: &Fixture| {
            (f.shared_sessions).lock_recover_for_test()
                .get(&key)
                .map(|row| row.last_served_ns)
        };
        let base = served(&f);
        let table = &mut f.workers[2].table;
        let (class, straggler_at) = match case {
            "reverse RST" => {
                let _ = table.lookup_with_origin(&reverse, t0 + SEC, rst);
                table.account_packet_at(&reverse, 64, rst, 0, t0 + SEC);
                (crate::session::TcpCloseClass::Reset.to_wire(), t0 + 2 * SEC)
            }
            "both FINs" => {
                assert!(table.lookup_with_origin(&key, t0 + SEC, fin).is_some());
                table.account_packet_at(&key, 64, fin, 0, t0 + SEC);
                let _ = table.lookup_with_origin(&reverse, t0 + 2 * SEC, fin);
                table.account_packet_at(&reverse, 64, fin, 0, t0 + 2 * SEC);
                (crate::session::TcpCloseClass::TimeWait.to_wire(), t0 + 5 * SEC)
            }
            _ => {
                let _ = table.lookup_with_origin(&reverse, t0 + SEC, fin);
                table.account_packet_at(&reverse, 64, fin, 0, t0 + SEC);
                (crate::session::TcpCloseClass::Closing.to_wire(), t0 + 2 * SEC)
            }
        };
        let straggler = table.lookup_with_origin(&reverse, straggler_at, ack).is_some();
        if straggler {
            table.account_packet_at(&reverse, 64, ack, 0, straggler_at);
        }
        table.delete(&key);
        assert!(
            table.entry_with_origin(&key).is_none() && table.entry_with_origin(&reverse).is_some(),
            "FIXTURE ({case}): only the reverse half remains"
        );
        assert_eq!(table.close_class_wire_for(&reverse), class, "FIXTURE ({case}): the reverse's close class");
        let mut extras = Vec::new();
        table.ct_slice_last_served_extras(0, usize::MAX, &mut extras);
        crate::afxdp::shared_ops::restamp_shared_last_served_batch(&f.shared_sessions, &extras);
        let tuple = extras.iter().find(|e| e.0 == key).map(|e| e.2);
        eprintln!("#19063 terminal reverse-only {case}: straggler_admitted={straggler} tuple={tuple:?}");
        if case == "single FIN (control)" {
            assert!(tuple.is_some(), "control: a half-closed reverse-only row's service is published");
            assert_ne!(served(&f), base, "control: the writer raised last_served_ns");
        } else {
            assert_eq!(tuple, None, "{case}: a terminal reverse-only row publishes no tuple");
            assert_eq!(served(&f), base, "{case}: the shared last_served_ns does not move");
        }
    }
}

/// Fold cycle 2 (Codex F3 / R7-3 on 695c270b4d): the extras pass probes the
/// absent forward of a reverse-only row. That is not a packet-path lookup
/// miss, so the #7919 `lookup_miss_no_handle` counter must not move.
#[test]
fn the_extras_pass_moves_no_packet_lookup_miss_counter_19063() {
    let mut f = Fixture::with_key(0, udp_v4_key());
    let t0 = f.t0;
    f.activate(t0);
    let key = f.row.key.clone();
    f.serve_reverse(2, t0 + SEC, false);
    f.workers[2].table.delete(&key);
    let table = &f.workers[2].table;
    let before = table.lookup_miss_counts();
    let mut extras = Vec::new();
    for _ in 0..10 {
        extras.clear();
        table.ct_slice_last_served_extras(0, usize::MAX, &mut extras);
    }
    assert!(extras.iter().any(|e| e.0 == key), "FIXTURE: the reverse-only row was visited");
    assert_eq!(
        table.lookup_miss_counts(),
        before,
        "an evidence pass is not a packet-path lookup miss"
    );
}

/// Fold cycle 2 (R14 S2 on 695c270b4d): a restored copy that saw RST or both
/// FINs keeps the #10885/#14935 FIXED fuse. It observed the terminal event
/// itself, so its Close is the legitimate one and the fence does not hold
/// it. Each case runs with no packet after the terminal event and with a
/// stray reply every second. A stray never slides the fuse.
#[test]
fn a_terminal_restored_copy_closes_on_its_fixed_fuse_19063() {
    let fin = crate::tcp_flags::TCP_FIN | crate::tcp_flags::TCP_ACK;
    let rst = crate::tcp_flags::TCP_RST | crate::tcp_flags::TCP_ACK;
    let ack = crate::tcp_flags::TCP_ACK;
    let mut late = Vec::new();
    for case in ["RST", "both FINs"] {
        for stray in [false, true] {
            let mut f = Fixture::new(0);
            let t0 = f.t0;
            f.activate(t0);
            let key = f.row.key.clone();
            let reverse = crate::session::reverse_session_key(&key, f.row.decision.nat);
            let table = &mut f.workers[2].table;
            let t_term = match case {
                "RST" => {
                    assert!(table.lookup_with_origin(&key, t0 + SEC, rst).is_some());
                    table.account_packet_at(&key, 64, rst, 0, t0 + SEC);
                    t0 + SEC
                }
                _ => {
                    assert!(table.lookup_with_origin(&key, t0 + SEC, fin).is_some());
                    table.account_packet_at(&key, 64, fin, 0, t0 + SEC);
                    let _ = table.lookup_with_origin(&reverse, t0 + 2 * SEC, fin);
                    table.account_packet_at(&reverse, 64, fin, 0, t0 + 2 * SEC);
                    t0 + 2 * SEC
                }
            };
            let fuse_s = u64::from(table.timeout_secs_for(&key));
            assert!(fuse_s > 0, "FIXTURE ({case}): the copy is on its close fuse");
            let mut now = t_term;
            let mut gone = None;
            while now < t_term + (fuse_s + 60) * SEC {
                now += SEC;
                if stray && f.has_row(2) {
                    let _ = f.workers[2].table.lookup_with_origin(&reverse, now, ack);
                }
                f.round(now);
                if !f.has_row(2) {
                    gone = Some((now - t_term) / SEC);
                    break;
                }
            }
            eprintln!("#19063 terminal fuse: {case} stray={stray} fuse_s={fuse_s} removed_after_s={gone:?}");
            if !gone.is_some_and(|s| s <= fuse_s + 3) {
                late.push((case, stray, fuse_s, gone));
            }
        }
    }
    assert!(
        late.is_empty(),
        "R14 S2: a terminal restored copy closes on its fixed fuse (+GC), not after the fence's hold: {late:?}"
    );
}

/// The other side of the terminal exemption: a single-FIN half-close is NOT
/// terminal, so its copy stays fenced. Worker 2's copy sees one FIN and then
/// goes idle, while worker 1 serves the replies every second. Worker 1's
/// production ct-slice publishes that service, and worker 2's idle half-closed
/// copy must not close the live session when its closing window ends.
#[test]
fn a_half_closed_copy_idle_while_another_worker_serves_stays_fenced_19063() {
    let mut f = Fixture::new(0);
    let t0 = f.t0;
    f.activate(t0);
    let key = f.row.key.clone();
    let id = f.row.session_id;
    let fin = crate::tcp_flags::TCP_FIN | crate::tcp_flags::TCP_ACK;
    assert!(f.workers[2].table.lookup_with_origin(&key, t0 + SEC, fin).is_some());
    f.workers[2].table.account_packet_at(&key, 64, fin, 0, t0 + SEC);
    assert_eq!(
        f.workers[2].table.close_class_wire_for(&key),
        crate::session::TcpCloseClass::Closing.to_wire(),
        "FIXTURE: worker 2's copy is half-closed"
    );
    let closing_s = u64::from(f.workers[2].table.timeout_secs_for(&key));
    let end = t0 + SEC + (closing_s + 60) * SEC;
    let mut now = t0 + SEC;
    while now < end {
        now += SEC;
        f.serve_reverse(1, now, false);
        f.round_with_ct_slice(now);
        assert_eq!(
            (f.ha_closes(), f.rt_flow_closes(id)),
            (0, 0),
            "a Close of the session worker 1 serves, from worker 2's idle half-closed copy (t=t0+{}s)",
            (now - t0) / SEC
        );
    }
    assert!(f.has_row(2), "the half-closed copy stays fenced while the session is served");
}

/// #19086 (Codex R2 on #19063 cycle 2): a locally owned TIME_WAIT (both-FIN)
/// forward whose reverse half is absent, followed by a delayed pre-close
/// import supplying an ESTABLISHED pair. The incoming forward half is refused
/// (the local terminal forward is still owned), while the absent reverse half
/// installs as ESTABLISHED and non-closing. Even with fresh activity on the
/// imported ESTABLISHED reverse, `companion_keeps_alive` must honour the
/// expiring forward's both-FIN terminal state so the forward closes on its
/// fixed fuse without sliding `last_seen_ns`.
#[test]
fn a_time_wait_forward_with_mixed_imported_reverse_closes_on_its_fixed_fuse_19086() {
    let fin = crate::tcp_flags::TCP_FIN | crate::tcp_flags::TCP_ACK;
    let ack = crate::tcp_flags::TCP_ACK;
    let mut f = Fixture::new(0);
    let t0 = f.t0;
    f.activate(t0);
    let key = f.row.key.clone();
    let reverse = crate::session::reverse_session_key(&key, f.row.decision.nat);

    // 1. Locally owned forward sees both FINs (TIME_WAIT), then its reverse
    //    half is absent.
    let t_term = {
        let table = &mut f.workers[2].table;
        assert!(table.lookup_with_origin(&key, t0 + SEC, fin).is_some());
        table.account_packet_at(&key, 64, fin, 0, t0 + SEC);
        assert!(table.lookup_with_origin(&reverse, t0 + 2 * SEC, fin).is_some());
        table.account_packet_at(&reverse, 64, fin, 0, t0 + 2 * SEC);
        assert_eq!(
            table.close_class_wire_for(&key),
            crate::session::TcpCloseClass::TimeWait.to_wire(),
            "FIXTURE: forward is TIME_WAIT (both FINs)"
        );
        table.delete(&reverse);
        assert!(
            table.entry_with_origin(&reverse).is_none(),
            "FIXTURE: reverse half is absent before the delayed import"
        );
        t0 + 2 * SEC
    };
    let fuse_s = u64::from(f.workers[2].table.timeout_secs_for(&key));
    assert!(fuse_s > 0, "FIXTURE: forward has a fixed TIME_WAIT fuse");

    // 2. Delayed pre-close import supplies an ESTABLISHED forward + reverse
    //    pair to worker 2 through the production command queue.
    let mut delayed_fwd = f.row.clone();
    delayed_fwd.origin = SessionOrigin::SyncImport;
    delayed_fwd.tcp_close_class = 0;
    delayed_fwd.tcp_handshake_state = crate::session::TcpHandshakeState::Established.to_wire();
    delayed_fwd.tcp_flags = ack;
    delayed_fwd.metadata.is_reverse = false;
    delayed_fwd.metadata.inactivity_timeout_ns = Some(120 * SEC);

    let mut delayed_rev = delayed_fwd.clone();
    delayed_rev.key = reverse.clone();
    delayed_rev.metadata.is_reverse = true;
    delayed_rev.decision.resolution = test_resolution();

    {
        let mut q = f.workers[2].queue.lock().expect("worker 2 queue");
        q.push_back(WorkerCommand::UpsertSynced(delayed_fwd));
        q.push_back(WorkerCommand::UpsertSynced(delayed_rev));
    }
    f.apply_commands(t_term + SEC);

    // 3. Assert the mixed state: forward refused the import and stays
    //    TIME_WAIT (SharedPromote), while the absent reverse installed as
    //    ESTABLISHED non-closing (SyncImport).
    {
        let table = &f.workers[2].table;
        assert_eq!(
            table.entry_with_origin(&key).map(|(_, _, o)| o),
            Some(SessionOrigin::SharedPromote),
            "FIXTURE: locally owned terminal forward refused the delayed import"
        );
        assert_eq!(
            table.close_class_wire_for(&key),
            crate::session::TcpCloseClass::TimeWait.to_wire(),
            "FIXTURE: forward stayed TIME_WAIT"
        );
        assert_eq!(
            table
                .conntrack_refresh_info_for(&reverse)
                .map(|(origin, closing, _, _, _)| (origin, closing)),
            Some((SessionOrigin::SyncImport, false)),
            "FIXTURE: absent reverse installed as non-closing SyncImport"
        );
        assert_eq!(
            table.close_class_wire_for(&reverse),
            0,
            "FIXTURE: imported reverse is non-closing"
        );
        assert!(
            u64::from(table.timeout_secs_for(&reverse)) > fuse_s,
            "FIXTURE: imported reverse has a longer established timeout than the TIME_WAIT fuse"
        );
    }

    // 4. Advance time 1s at a time. Activity on the established reverse keeps
    //    the reverse's `last_seen_ns` fresh well past `t_term`; the TIME_WAIT
    //    forward must still close on its fixed fuse (and never slide).
    let mut now = t_term;
    let mut gone = None;
    while now < t_term + (fuse_s + 60) * SEC {
        now += SEC;
        if f.workers[2].table.entry_with_origin(&reverse).is_some() {
            let _ = f.workers[2].table.lookup_with_origin(&reverse, now, ack);
        }
        f.round(now);
        if !f.has_row(2) {
            gone = Some((now - t_term) / SEC);
            break;
        }
    }
    eprintln!(
        "#19086 mixed-state TIME_WAIT fuse: fuse_s={fuse_s} removed_after_s={gone:?}"
    );
    assert!(
        gone.is_some_and(|s| s <= fuse_s + 3),
        "#19086: TIME_WAIT forward with mixed-state imported ESTABLISHED reverse overran its fixed fuse {fuse_s}s (removed_after_s={gone:?})"
    );
}

// ---------------------------------------------------------------------------
// #19065: restored copies promoted from a fabric hit on a non-forwarding node
// must obey the standby hold and emit zero HA or RT_FLOW Closes.
// ---------------------------------------------------------------------------

/// HA map where RG 1 moved away to the peer while RG 2 stays active here
/// (split-RG active/active: `node_active = true`, `forwards_rg(1) = false`).
fn ha_rg1_moved_away(now_ns: u64) -> BTreeMap<i32, HAGroupRuntime> {
    let mut ha = ha_at(now_ns);
    if let Some(rg1) = ha.get_mut(&1) {
        rg1.active = false;
    }
    ha
}

impl Fixture {
    /// Like `round`, but drives housekeeping and the REAL flush with an
    /// explicit HA map (e.g. RG 1 moved away, or whole-node standby) so every
    /// Close emitted by a non-forwarding worker lands on the event stream.
    fn round_with_ha(&mut self, now_ns: u64, ha: &BTreeMap<i32, HAGroupRuntime>) {
        let queues = self.queues();
        let by_id: BTreeMap<u32, Arc<crate::afxdp::WorkerCommandQueue>> = queues
            .iter()
            .enumerate()
            .map(|(w, q)| (w as u32, q.clone()))
            .collect();
        let command_queues = crate::afxdp::types::WorkerCommandQueues::new(by_id.clone());
        let shared_runtime = self.runtime.reader();
        for w in 0..WORKERS {
            if !self.alive[w] {
                continue;
            }
            let peers: Vec<_> = queues
                .iter()
                .enumerate()
                .filter(|(p, _)| *p != w)
                .map(|(_, q)| q.clone())
                .collect();
            let worker = &mut self.workers[w];
            let collected = &mut worker.pending_flush;
            let mut collect =
                |_: &mut SessionTable, _: &mut [BindingWorker], _: &mut bool, deltas: &[SessionDelta]| {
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
                &self.shared_sessions,
                &self.shared_nat,
                &self.shared_wire,
                &self.indexes,
                &shared_runtime,
                &mut worker.wedged,
                &mut worker.recycles,
                &mut worker.overflow,
                &mut worker.barrier,
                &mut collect,
            );
        }
        for w in 0..WORKERS {
            if !self.alive[w] {
                continue;
            }
            let peers: Vec<_> = queues
                .iter()
                .enumerate()
                .filter(|(p, _)| *p != w)
                .map(|(_, q)| q.clone())
                .collect();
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
                &self.shared_sessions,
                &self.shared_nat,
                &self.shared_wire,
                &self.indexes,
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
        for (w, worker) in self.workers.iter_mut().enumerate() {
            if !self.alive[w] {
                continue;
            }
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
    }

    /// Promote a peer-synced (`SyncImport`) row via the REAL fabric-hit
    /// promotion path (`maybe_promote_synced_session` with
    /// `fabric_ingress = true`), then prewarm-restore the promoted
    /// `SharedPromote` copies across all workers.
    fn promote_via_fabric_hit_and_restore(&mut self, now_ns: u64) {
        let mut synced = self.row.clone();
        synced.origin = SessionOrigin::SyncImport;
        synced.metadata.fabric_ingress = false;
        crate::afxdp::shared_ops::publish_shared_session(
            &self.shared_sessions,
            &self.shared_nat,
            &self.shared_wire,
            &self.indexes,
            &synced,
        );
        assert!(
            self.workers[0]
                .table
                .upsert_synced_with_origin(synced.clone().into_session_install(now_ns), true),
            "FIXTURE: install SyncImport before fabric hit"
        );
        let queues = self.queues();
        let peers: Vec<_> = queues[1..].to_vec();
        let by_id: BTreeMap<u32, Arc<crate::afxdp::WorkerCommandQueue>> = queues
            .iter()
            .enumerate()
            .map(|(w, q)| (w as u32, q.clone()))
            .collect();
        let command_queues = crate::afxdp::types::WorkerCommandQueues::new(by_id);
        let shared_refs = crate::afxdp::session_glue::SharedSessionRefs {
            sessions: &self.shared_sessions,
            nat_sessions: &self.shared_nat,
            forward_wire_sessions: &self.shared_wire,
            owner_rg_indexes: &self.indexes,
            peer_worker_commands: &peers,
            worker_commands_by_id: &command_queues,
            conntrack: crate::afxdp::session_glue::ConntrackFds { v4: -1, v6: -1 },
            tick: crate::afxdp::session_glue::Tick::from_ns(now_ns),
        };
        let promoted_md = crate::afxdp::session_glue::maybe_promote_synced_session(
            &mut self.workers[0].table,
            SteeringMap::unshared_for_test(-1),
            shared_refs,
            &self.forwarding,
            &synced.key,
            synced.decision,
            synced.metadata.clone(),
            SessionOrigin::SyncImport,
            true, // fabric hit
            synced.key.protocol,
            synced.tcp_flags,
            crate::afxdp::session_glue::SessionHitVerdict::Owner,
        );
        assert!(
            promoted_md.fabric_ingress,
            "FIXTURE: fabric-hit promotion must stamp fabric_ingress = true"
        );
        self.row.metadata = promoted_md;
        self.row.origin = SessionOrigin::SharedPromote;
        // Restore copies onto every worker (same prewarm path as RG activation).
        self.prewarm(now_ns);
        self.apply_commands(now_ns);
        for w in 0..WORKERS {
            let (_, md, origin) = self.workers[w]
                .table
                .entry_with_origin(&self.row.key)
                .expect("FIXTURE: worker holds restored fabric-promoted copy");
            assert_eq!(origin, SessionOrigin::SharedPromote);
            assert!(
                md.fabric_ingress,
                "FIXTURE: worker {w} restored copy carries fabric_ingress = true"
            );
        }
    }
}

/// #19065 Acceptance #1: RG 1 moved away to the peer (this node still forwards
/// RG 2, so `node_active = true`, `forwards_rg(1) = false`); a fabric hit
/// promoted a restored copy on this old owner (`SharedPromote` +
/// `fabric_ingress = true`) while the session is still live on the new owner.
/// The old owner MUST obey the standby hold and emit ZERO Closes (neither HA
/// nor RT_FLOW) — both across the idle window and even past the stale ceiling.
#[test]
fn fabric_promoted_restored_copy_on_non_forwarding_node_emits_no_close_19065() {
    let mut f = Fixture::with_key(0, udp_v4_key());
    let t0 = f.t0;
    f.promote_via_fabric_hit_and_restore(t0);
    let id = f.row.session_id;
    let window = f.window_ns();

    // Advance past the idle window with RG 1 moved away (split-RG standby).
    let hold_check = t0 + window + 15 * SEC;
    let mut now = t0;
    while now < hold_check {
        now += SEC;
        let ha = ha_rg1_moved_away(now);
        f.round_with_ha(now, &ha);
        assert_eq!(
            (f.ha_closes(), f.rt_flow_closes(id)),
            (0, 0),
            "#19065: old owner emitted Close for fabric-promoted copy while RG 1 is owned by peer (t=t0+{}s)",
            (now - t0) / SEC
        );
    }
    for w in 0..WORKERS {
        assert!(
            f.has_row(w),
            "#19065: worker {w}'s copy must be HELD on standby, not aged out"
        );
        assert!(
            f.workers[w].table.cumulative_pop_stats().held_standby >= 1,
            "#19065: worker {w} must have recorded standby hold"
        );
    }

    // Even past the 3x stale-synced ceiling (local leak reaper), a
    // non-forwarding node must emit ZERO HA or RT_FLOW Closes.
    let past_ceiling = t0 + 4 * window + 30 * SEC;
    now = hold_check;
    while now < past_ceiling {
        now += 15 * SEC;
        let ha = ha_rg1_moved_away(now);
        f.round_with_ha(now, &ha);
        assert_eq!(
            (f.ha_closes(), f.rt_flow_closes(id)),
            (0, 0),
            "#19065: ReapStaleSynced on non-forwarding node must emit zero Closes (t=t0+{}s)",
            (now - t0) / SEC
        );
    }
    for w in 0..WORKERS {
        assert!(
            !f.has_row(w),
            "#19065: worker {w}'s stale held copy must be locally reaped past ceiling"
        );
        assert_eq!(
            f.workers[w].table.cumulative_pop_stats().reaped_stale_synced,
            1,
            "#19065: worker {w} must have reclaimed its held copy via ReapStaleSynced"
        );
    }
}

/// #19065 whole-node standby twin: ALL RGs moved away (`node_active = false`),
/// for both `fabric_ingress = true` and `fabric_ingress = false` restored
/// `SharedPromote` copies. Both must obey the standby hold and emit ZERO HA or
/// RT_FLOW Closes.
#[test]
fn restored_copy_on_whole_node_standby_emits_no_close_19065() {
    for fabric_hit in [true, false] {
        let mut f = Fixture::with_key(0, udp_v4_key());
        let t0 = f.t0;
        if fabric_hit {
            f.promote_via_fabric_hit_and_restore(t0);
        } else {
            f.activate(t0);
        }
        let id = f.row.session_id;
        let window = f.window_ns();

        let hold_check = t0 + window + 15 * SEC;
        let mut now = t0;
        while now < hold_check {
            now += SEC;
            let ha = ha_inactive(now);
            f.round_with_ha(now, &ha);
            assert_eq!(
                (f.ha_closes(), f.rt_flow_closes(id)),
                (0, 0),
                "#19065 (fabric_hit={fabric_hit}): whole-node standby emitted Close (t=t0+{}s)",
                (now - t0) / SEC
            );
        }
        for w in 0..WORKERS {
            assert!(
                f.has_row(w),
                "#19065 (fabric_hit={fabric_hit}): worker {w} must hold copy on whole-node standby"
            );
            assert!(
                f.workers[w].table.cumulative_pop_stats().held_standby >= 1,
                "#19065 (fabric_hit={fabric_hit}): worker {w} must record held_standby"
            );
        }

        // Past the 3x stale-synced ceiling: still zero HA or RT_FLOW Closes.
        let past_ceiling = t0 + 4 * window + 30 * SEC;
        now = hold_check;
        while now < past_ceiling {
            now += 15 * SEC;
            let ha = ha_inactive(now);
            f.round_with_ha(now, &ha);
            assert_eq!(
                (f.ha_closes(), f.rt_flow_closes(id)),
                (0, 0),
                "#19065 (fabric_hit={fabric_hit}): whole-node standby stale reap emitted Close (t=t0+{}s)",
                (now - t0) / SEC
            );
        }
        // When `fabric_hit == true`, the peer-synced reverse companion ages
        // via `fabric_ingress && peer_synced`, so only the forward
        // `SharedPromote` row hits `ReapStaleSynced` (1). When
        // `fabric_hit == false`, both forward and synthesized reverse hit
        // `ReapStaleSynced` (2).
        let expected_reaped = if fabric_hit { 1 } else { 2 };
        for w in 0..WORKERS {
            assert!(
                !f.has_row(w),
                "#19065 (fabric_hit={fabric_hit}): worker {w}'s stale held copy must be locally reaped past ceiling"
            );
            assert_eq!(
                f.workers[w].table.cumulative_pop_stats().reaped_stale_synced,
                expected_reaped,
                "#19065 (fabric_hit={fabric_hit}): worker {w} ReapStaleSynced count"
            );
        }
    }
}

/// #19065 positive twin: when THIS node IS the active owner of RG 1, an idle
/// fabric-promoted restored copy still expires cleanly (after its window + the
/// #19063 restore fence hold), emits its HA and RT_FLOW Close, and leaves no
/// state behind. While another worker serves it on the active owner, the
/// #19063 fence still keeps it alive with zero Closes.
#[test]
fn fabric_promoted_restored_copy_on_active_owner_closes_cleanly_when_idle_19065() {
    // Part A: genuinely idle on active owner -> closes cleanly.
    // Bump RG 1's epoch to 1 (non-zero, simulating post-activation steady state)
    // to pin that an UNHELD `SharedPromote` copy (`first_held_ns == 0`) never
    // self-heals on initial activation (kills `first_held_ns != 0` mutant).
    let mut f = Fixture::with_key(0, udp_v4_key());
    let t0 = f.t0;
    f.promote_via_fabric_hit_and_restore(t0);
    f.rg_epochs[1].store(1, std::sync::atomic::Ordering::Relaxed);
    let id = f.row.session_id;
    let window = f.window_ns();
    f.rounds(t0, t0 + window + 10 * SEC);
    assert_eq!(
        (f.ha_closes(), f.rt_flow_closes(id)),
        (0, 0),
        "no Close inside window + restore-fence hold"
    );
    let horizon = f.idle_close_horizon();
    f.rounds(t0 + window + 10 * SEC, horizon);
    let (ha, rt) = (f.ha_closes(), f.rt_flow_closes(id));
    assert!(
        (1..=WORKERS).contains(&ha),
        "#19065 positive twin: active owner idle fabric-promoted copy must emit HA Close (got {ha})"
    );
    assert_eq!(
        rt, 1,
        "#19065/#19068 positive twin: active owner idle fabric-promoted copy must emit exactly 1 RT_FLOW Close (got {rt})"
    );
    assert!(!f.shared_present(), "shared row retired on active owner");
    for w in 0..WORKERS {
        assert!(!f.has_row(w), "worker {w}'s copy retired on active owner");
        assert_eq!(
            f.workers[w].table.cumulative_pop_stats().healed_on_promote,
            0,
            "#19065: unheld active-owner SharedPromote copy must never self-heal on initial activation (worker {w})"
        );
    }

    // Part B: live service on active owner -> #19063 restore fence keeps it alive.
    let mut live = Fixture::with_key(0, udp_v4_key());
    let lt0 = live.t0;
    live.promote_via_fabric_hit_and_restore(lt0);
    let end = lt0 + 3 * live.window_ns();
    live.serve_without_close(1, false, lt0, end, "#19065 active owner live fabric-promoted");
    assert!(live.shared_present());
    for w in 0..WORKERS {
        assert!(live.has_row(w), "worker {w} survives while active owner serves");
    }
}

/// #19065 failback twin: a fabric-promoted restored copy held while RG 1 was
/// on the peer self-heals ONCE when RG 1 fails back (epoch bumped) before
/// RefreshOwnerRGS lands, then expires cleanly after one idle window on the
/// same epoch.
#[test]
fn held_fabric_promoted_copy_self_heals_on_rg_failback_then_ages_19065() {
    let mut f = Fixture::with_key(0, udp_v4_key());
    let t0 = f.t0;
    f.promote_via_fabric_hit_and_restore(t0);
    let id = f.row.session_id;
    let window = f.window_ns();

    // Hold on standby after RG 1 moves away.
    let hold_at = t0 + window + 5 * SEC;
    let mut now = t0;
    while now < hold_at {
        now += SEC;
        let ha = ha_rg1_moved_away(now);
        f.round_with_ha(now, &ha);
    }
    assert_eq!((f.ha_closes(), f.rt_flow_closes(id)), (0, 0));
    for w in 0..WORKERS {
        assert!(f.has_row(w), "FIXTURE: worker {w} held on standby");
        assert!(
            f.workers[w]
                .table
                .first_held_ns_for(&f.row.key)
                .is_some_and(|ns| ns != 0),
            "FIXTURE: worker {w} armed non-zero first_held_ns"
        );
    }

    // RG 1 fails back (epoch bumped to 1) without RefreshOwnerRGS: held copies
    // self-heal once when their held horizon tick fires.
    f.rg_epochs[1].store(1, std::sync::atomic::Ordering::Relaxed);
    let failback_at = hold_at + 256 * SEC;
    f.round(failback_at);
    assert_eq!(
        (f.ha_closes(), f.rt_flow_closes(id)),
        (0, 0),
        "#19065 failback: self-heal must keep held copy alive on RG failback"
    );
    for w in 0..WORKERS {
        assert!(f.has_row(w), "worker {w} survived failback via SelfHeal");
        assert_eq!(
            f.workers[w].table.cumulative_pop_stats().healed_on_promote,
            1,
            "worker {w} self-healed once on failback"
        );
    }

    // With no traffic after failback on the same epoch, it expires cleanly.
    let end = failback_at + 2 * window + 30 * SEC;
    f.rounds(failback_at, end);
    let (ha, rt) = (f.ha_closes(), f.rt_flow_closes(id));
    assert!((1..=WORKERS).contains(&ha), "idle post-failback copy emits HA Close: {ha}");
    assert_eq!(rt, 1, "#19068: idle post-failback copy emits exactly 1 RT_FLOW Close: {rt}");
    assert!(!f.shared_present());
}

// ---------------------------------------------------------------------------
// #19321: same-node sibling close fan-out must use LocalSiblingFanout origin
// ---------------------------------------------------------------------------

impl Fixture {
    /// Build a 3-worker fixture with a one-port SNAT pool and a SharedPromote
    /// forward+reverse session whose NAT decision reserves that single port on
    /// every worker during activation prewarm.
    fn with_snat_shared_promote_19321(
        src_port: u16,
    ) -> (Self, crate::nat::NatDecision, SessionKey) {
        let mut key = udp_v4_key();
        key.src_port = src_port;
        let mut f = Self::with_key(0, key.clone());
        let snat_ip: std::net::IpAddr = "203.0.113.1".parse().expect("snat ip");
        let snat_port: u16 = 20_000;
        f.forwarding.source_nat_rules =
            crate::nat::parse_source_nat_rules(&[crate::SourceNATRuleSnapshot {
                name: "snat-19321".to_string(),
                from_zone: "lan".to_string(),
                to_zone: "wan".to_string(),
                source_addresses: vec!["0.0.0.0/0".to_string()],
                pool_name: "pool-19321".to_string(),
                pool_addresses: vec!["203.0.113.1/32".to_string()],
                port_low: snat_port,
                port_high: snat_port,
                ..crate::SourceNATRuleSnapshot::default()
            }]);
        let nat = crate::nat::NatDecision {
            rewrite_src: Some(snat_ip),
            rewrite_src_port: Some(snat_port),
            ..crate::nat::NatDecision::default()
        };
        f.row.decision.nat = nat;
        // Re-publish the forward row with its SNAT decision (and publish its
        // matching reverse companion so stale conditional closes capture the
        // companion incarnation too).
        let reverse_key = crate::session::reverse_session_key(&key, nat);
        crate::afxdp::shared_ops::publish_shared_session(
            &f.shared_sessions,
            &f.shared_nat,
            &f.shared_wire,
            &f.indexes,
            &f.row,
        );
        let mut rev_row = f.row.clone();
        rev_row.key = reverse_key.clone();
        rev_row.metadata.is_reverse = true;
        crate::afxdp::shared_ops::publish_shared_session(
            &f.shared_sessions,
            &f.shared_nat,
            &f.shared_wire,
            &f.indexes,
            &rev_row,
        );
        (f, nat, reverse_key)
    }

    fn flush_worker_deltas_19321(&mut self, w: usize, deltas: &[SessionDelta]) {
        let queues = self.queues();
        let by_id: BTreeMap<u32, Arc<crate::afxdp::WorkerCommandQueue>> = queues
            .iter()
            .enumerate()
            .map(|(idx, q)| (idx as u32, q.clone()))
            .collect();
        let peers: Vec<_> = queues
            .iter()
            .enumerate()
            .filter(|(p, _)| *p != w)
            .map(|(_, q)| q.clone())
            .collect();
        let shared_runtime = self.runtime.reader();
        let worker = &mut self.workers[w];
        super::flush_session_deltas_loop(
            &mut worker.table,
            &mut [],
            SteeringMap::unshared_for_test(-1),
            -1,
            -1,
            &self.shared_sessions,
            &self.shared_nat,
            &self.shared_wire,
            &self.indexes,
            &self.recent,
            &peers,
            &by_id,
            &self.event_stream,
            &self.forwarding,
            &shared_runtime,
            &mut worker.wedged,
            &mut false,
            &mut None,
            0,
            w as u32,
            deltas,
        );
    }
}

/// #19321 RED->GREEN (non-stale local close + stale conditional local close):
/// Prewarm a `SharedPromote` forward+reverse pair with a SNAT reservation
/// across 3 workers while owner RG 1 is locally active. Locally close on
/// worker 0 and flush deltas (both non-stale `replicate_session_delete_repairing`
/// and stale conditional `replicate_session_delete_conditional`), then drain
/// sibling queues.
///
/// Assert:
/// 1. ALL sibling forward+reverse `SharedPromote` rows are deleted,
/// 2. ALL SNAT worker holder bits are released (one-port pool becomes free),
/// 3. A replacement `WorkerLocalImport` for the same 5-tuple is accepted on
///    every sibling worker,
/// 4. Siblings emit zero extra Close deltas, and
/// 5. `PEER_DELETE_REFUSED_LOCAL_OWNED` delta == 0.
#[test]
fn local_sibling_close_deletes_prewarmed_shared_promote_and_releases_snat_19321() {
    for stale_conditional in [false, true] {
        let mode = if stale_conditional {
            "stale-conditional"
        } else {
            "non-stale"
        };
        let src_port = if stale_conditional { 41_932 } else { 41_931 };
        let (mut f, nat, rev_key) = Fixture::with_snat_shared_promote_19321(src_port);
        let fwd_key = f.row.key.clone();
        let old_id = f.row.session_id;
        let t0 = f.t0;

        // Prewarm across all 3 workers under active RG 1 so every worker holds
        // a SharedPromote forward+reverse pair and a SNAT worker holder bit.
        f.activate(t0);
        for w in 0..WORKERS {
            assert_eq!(
                f.workers[w]
                    .table
                    .entry_with_origin(&fwd_key)
                    .map(|(_, _, o)| o),
                Some(SessionOrigin::SharedPromote),
                "{mode}: FIXTURE worker {w} forward must be SharedPromote"
            );
            assert!(
                f.workers[w].table.entry_with_origin(&rev_key).is_some(),
                "{mode}: FIXTURE worker {w} reverse must be installed by prewarm"
            );
            let _ = f.workers[w].table.drain_deltas(64);
        }
        assert!(
            f.forwarding.source_nat_rules[0]
                .pool_allocator
                .debug_is_port_occupied(0, 20_000),
            "{mode}: FIXTURE SNAT port must be occupied after 3-worker prewarm"
        );

        // Locally close the session on worker 0 and release worker 0's own SNAT
        // holder bit (mirroring worker 0's local teardown before delta flush).
        let now_ns = t0 + 2 * SEC;
        f.workers[0].table.delete(&fwd_key);
        f.workers[0].table.delete(&rev_key);
        f.workers[0].table.emit_close_delta_with_origin(
            fwd_key.clone(),
            f.row.decision,
            f.row.metadata.clone(),
            SessionOrigin::SharedPromote,
            false,
            old_id,
        );
        let deltas = f.workers[0].table.drain_deltas(64);
        assert_eq!(deltas.len(), 1, "{mode}: FIXTURE expected one Close delta");
        crate::nat::release_source_nat_allocation_for_worker_with_hold(
            &f.forwarding.iface_nat_allocators,
            &f.forwarding.source_nat_rules,
            &fwd_key,
            nat,
            false,
            now_ns,
            0,
            None,
        );
        // Siblings 1 and 2 still hold SNAT worker bits, so the port is still
        // occupied until their sibling delete commands execute.
        assert!(
            f.forwarding.source_nat_rules[0]
                .pool_allocator
                .debug_is_port_occupied(0, 20_000),
            "{mode}: FIXTURE siblings 1 and 2 must still hold SNAT port before draining queues"
        );

        let replacement_id = old_id + 1;
        if stale_conditional {
            // Simulate a replacement incarnation installed on worker 0 before
            // the old Close delta flushes: `close_delta_is_stale_incarnation`
            // sees the new id on worker 0 and routes sibling fan-out through
            // `replicate_session_delete_conditional` (scoped on `old_id`).
            let mut local_replacement = f.row.clone();
            local_replacement.origin = SessionOrigin::ForwardFlow;
            local_replacement.session_id = replacement_id;
            local_replacement.decision.nat = crate::nat::NatDecision::default();
            assert!(
                f.workers[0].table.upsert_synced_with_origin(
                    local_replacement.into_session_install(now_ns),
                    true
                ),
                "{mode}: FIXTURE worker 0 replacement install"
            );
            let _ = f.workers[0].table.drain_deltas(64);
        }

        let refused_before =
            crate::afxdp::session_glue::current_thread_peer_delete_refused_local_owned_for_test();
        f.flush_worker_deltas_19321(0, &deltas);
        // Drain sibling command queues under active RG 1.
        f.apply_commands(now_ns);
        let refused_after =
            crate::afxdp::session_glue::current_thread_peer_delete_refused_local_owned_for_test();

        assert_eq!(
            refused_after, refused_before,
            "{mode}: #19321 same-node sibling close must NOT increment PEER_DELETE_REFUSED_LOCAL_OWNED"
        );
        if stale_conditional {
            assert_eq!(
                f.workers[0].table.session_id_for(&fwd_key),
                replacement_id,
                "{mode}: worker 0 replacement incarnation must survive stale close flush"
            );
        } else {
            assert!(
                f.workers[0].table.entry_with_origin(&fwd_key).is_none(),
                "{mode}: worker 0 forward row deleted"
            );
        }
        for w in 1..WORKERS {
            assert!(
                f.workers[w].table.entry_with_origin(&fwd_key).is_none(),
                "{mode}: #19321 worker {w} forward SharedPromote row must be deleted by sibling fan-out"
            );
            assert!(
                f.workers[w].table.entry_with_origin(&rev_key).is_none(),
                "{mode}: #19321 worker {w} reverse SharedPromote row must be deleted by sibling fan-out"
            );
            assert_eq!(
                f.workers[w].table.pending_delta_count(),
                0,
                "{mode}: #19321 sibling delete must stay silent (zero extra Close deltas on worker {w})"
            );
        }
        assert!(
            !f.forwarding.source_nat_rules[0]
                .pool_allocator
                .debug_is_port_occupied(0, 20_000),
            "{mode}: #19321 SNAT pool port must be freed once all sibling holder bits release"
        );

        // Replacement WorkerLocalImport for the same 5-tuple must now be
        // accepted on every sibling worker under active RG 1 (would be refused
        // if a stale SharedPromote row survived).
        let mut replacement = f.row.clone();
        replacement.origin = SessionOrigin::WorkerLocalImport;
        replacement.session_id = replacement_id;
        replacement.decision.nat = crate::nat::NatDecision::default();
        for w in 1..WORKERS {
            f.workers[w]
                .queue
                .lock()
                .expect("queue")
                .push_back(WorkerCommand::UpsertSynced(replacement.clone()));
        }
        f.apply_commands(now_ns + SEC);
        for w in 1..WORKERS {
            assert_eq!(
                f.workers[w].table.session_id_for(&fwd_key),
                replacement_id,
                "{mode}: #19321 worker {w} must accept replacement WorkerLocalImport after sibling close"
            );
            assert_eq!(
                f.workers[w]
                    .table
                    .entry_with_origin(&fwd_key)
                    .map(|(_, _, o)| o),
                Some(SessionOrigin::WorkerLocalImport),
                "{mode}: #19321 worker {w} replacement origin must be WorkerLocalImport"
            );
        }

        // Identity-conditional mismatch guard: a late `DeleteLocalSiblingConditional`
        // naming `old_id` must leave each sibling's live `replacement_id` row
        // untouched without triggering #9048.
        for w in 1..WORKERS {
            f.workers[w].queue.lock().expect("queue").push_back(
                WorkerCommand::DeleteLocalSiblingConditional {
                    key: fwd_key.clone(),
                    expected_id: old_id,
                    companion: Some(rev_key.clone()),
                    companion_expected_id: old_id,
                },
            );
        }
        let mismatch_refused_before =
            crate::afxdp::session_glue::current_thread_peer_delete_refused_local_owned_for_test();
        f.apply_commands(now_ns + 2 * SEC);
        assert_eq!(
            crate::afxdp::session_glue::current_thread_peer_delete_refused_local_owned_for_test(),
            mismatch_refused_before,
            "{mode}: mismatched DeleteLocalSiblingConditional must not bump PEER_DELETE_REFUSED_LOCAL_OWNED"
        );
        for w in 1..WORKERS {
            assert_eq!(
                f.workers[w].table.session_id_for(&fwd_key),
                replacement_id,
                "{mode}: worker {w} replacement incarnation must survive mismatched DeleteLocalSiblingConditional"
            );
        }
    }
}

/// #19321 positive #9048 control: true peer-sync `WorkerCommand::DeleteSynced`
/// and `WorkerCommand::DeleteSyncedConditional` against an active
/// `SharedPromote` row MUST still refuse and increment
/// `PEER_DELETE_REFUSED_LOCAL_OWNED`.
#[test]
fn peer_sync_delete_still_refuses_active_shared_promote_9048_control_19321() {
    let (mut f, _nat, rev_key) = Fixture::with_snat_shared_promote_19321(41_933);
    let fwd_key = f.row.key.clone();
    let old_id = f.row.session_id;
    let t0 = f.t0;
    f.activate(t0);

    // Worker 1 receives unconditional peer-sync DeleteSynced;
    // Worker 2 receives conditional peer-sync DeleteSyncedConditional.
    f.workers[1]
        .queue
        .lock()
        .expect("w1 queue")
        .push_back(WorkerCommand::DeleteSynced(fwd_key.clone()));
    f.workers[2].queue.lock().expect("w2 queue").push_back(
        WorkerCommand::DeleteSyncedConditional {
            key: fwd_key.clone(),
            expected_id: old_id,
            companion: Some(rev_key.clone()),
            companion_expected_id: old_id,
        },
    );

    let refused_before =
        crate::afxdp::session_glue::current_thread_peer_delete_refused_local_owned_for_test();
    let global_before =
        crate::afxdp::PEER_DELETE_REFUSED_LOCAL_OWNED.load(std::sync::atomic::Ordering::Relaxed);
    f.apply_commands(t0 + 2 * SEC);
    let refused_after =
        crate::afxdp::session_glue::current_thread_peer_delete_refused_local_owned_for_test();
    let global_after =
        crate::afxdp::PEER_DELETE_REFUSED_LOCAL_OWNED.load(std::sync::atomic::Ordering::Relaxed);

    assert_eq!(
        refused_after,
        refused_before + 2,
        "#9048 control: both peer-sync deletes must increment PEER_DELETE_REFUSED_LOCAL_OWNED \
         (thread before={refused_before}, after={refused_after})"
    );
    assert!(
        global_after >= global_before + 2,
        "#9048 control: global PEER_DELETE_REFUSED_LOCAL_OWNED must advance by at least 2 \
         (before={global_before}, after={global_after})"
    );
    for w in [1usize, 2usize] {
        assert_eq!(
            f.workers[w].table.session_id_for(&fwd_key),
            old_id,
            "#9048 control: worker {w} active SharedPromote forward row must survive peer-sync delete"
        );
        assert_eq!(
            f.workers[w].table.session_id_for(&rev_key),
            old_id,
            "#9048 control: worker {w} active SharedPromote reverse row must survive peer-sync delete"
        );
    }
    assert!(
        f.forwarding.source_nat_rules[0]
            .pool_allocator
            .debug_is_port_occupied(0, 20_000),
        "#9048 control: refused peer-sync deletes must not release SNAT pool port"
    );
}

/// #19321: `DeleteSyncedIfTableUnknown` (same-node install-table purge sibling
/// fan-out) must also use `DeleteOrigin::LocalSiblingFanout` so an active
/// `SharedPromote` row whose install table disappeared is purged rather than
/// refused by #9048.
#[test]
fn delete_synced_if_table_unknown_purges_active_shared_promote_19321() {
    let (mut f, _nat, _rev_key) = Fixture::with_snat_shared_promote_19321(41_934);
    let fwd_key = f.row.key.clone();
    let t0 = f.t0;
    // Stamp the forward row with an unknown install-table domain/check pair so
    // `install_table_purge_predicate` marks it purgeable.
    let unknown_domain = 0x1932_1001;
    let unknown_check = 0x1932_1002;
    f.row.decision.install_table_domain = unknown_domain;
    f.row.decision.install_table_check = unknown_check;
    let mut sessions = SessionTable::new();
    assert!(sessions.upsert_synced_with_origin(f.row.clone().into_session_install(t0), true));
    assert_eq!(
        sessions.entry_with_origin(&fwd_key).map(|(_, _, o)| o),
        Some(SessionOrigin::SharedPromote)
    );
    let queue = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    queue
        .lock()
        .expect("queue")
        .push_back(WorkerCommand::DeleteSyncedIfTableUnknown {
            key: fwd_key.clone(),
            domain: unknown_domain,
            check: unknown_check,
        });
    let ha = ha_at(t0 + 2 * SEC);
    let refused_before =
        crate::afxdp::session_glue::current_thread_peer_delete_refused_local_owned_for_test();
    let results = crate::afxdp::session_glue::apply_worker_commands(
        &queue,
        &mut sessions,
        SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        &f.forwarding,
        &ha,
        &f.neighbors,
        1,
        &mut VecDeque::new(),
    );
    let refused_after =
        crate::afxdp::session_glue::current_thread_peer_delete_refused_local_owned_for_test();
    assert_eq!(
        refused_after, refused_before,
        "#19321: DeleteSyncedIfTableUnknown must not trigger #9048 refusal"
    );
    assert!(
        sessions.entry_with_origin(&fwd_key).is_none(),
        "#19321: DeleteSyncedIfTableUnknown must purge active SharedPromote row"
    );
    assert!(
        results.deleted_synced_keys.contains(&fwd_key),
        "#19321: DeleteSyncedIfTableUnknown must record deleted key for flow-cache invalidation"
    );
}
