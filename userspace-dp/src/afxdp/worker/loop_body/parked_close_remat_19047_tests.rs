// #19047: retiring a Close that waited across an RX poll (parked behind a held
// tuple permit, left in the ring by a parking-budget exit, or in a deferred
// #10309 overflow suffix) must synchronously retire any same-`session_id`
// local row (forward, reverse, or both — including `SharedPromote`) that
// re-materialized on THIS worker from the still-published shared copy, while
// leaving any replacement incarnation (`new_id != old_id`) untouched and never
// deleting prematurely when the flush loses the permit race.

use super::*;
use crate::afxdp::testfx::{test_forwarding_state_split_rgs, test_metadata, test_resolution};
use crate::nat::NatDecision;
use crate::protocol::SessionDeltaInfo;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::AtomicU32;

const SEC: u64 = 1_000_000_000;

fn key_19047(src_port: u16) -> SessionKey {
    SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_UDP,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 64, 10)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(172, 16, 81, 20)),
        src_port,
        dst_port: 5201,
        discriminator: Default::default(),
        routing_domain: 0,
    }
}

fn decision_19047(nat: NatDecision) -> SessionDecision {
    SessionDecision {
        resolution: test_resolution(),
        nat,
        install_table_domain: 0,
        install_table_check: 0,
    }
}

fn metadata_19047(is_reverse: bool) -> SessionMetadata {
    let mut metadata = test_metadata();
    metadata.is_reverse = is_reverse;
    metadata.inactivity_timeout_ns = Some(60 * SEC);
    metadata
}

fn ha_at_19047(now_ns: u64) -> BTreeMap<i32, HAGroupRuntime> {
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

/// Real-flush single-worker harness mirroring `F1Worker` plus a sibling command
/// queue so sibling replication and local retirement can be observed together.
struct RematWorker19047 {
    table: SessionTable,
    own_queue: Arc<crate::afxdp::WorkerCommandQueue>,
    peer_queue: Arc<crate::afxdp::WorkerCommandQueue>,
    barrier: super::close_barrier::ClosePermitBarrier,
    overflow: Vec<SessionDelta>,
    recycles: Vec<(u32, u64)>,
    wedged: bool,
    shared_sessions: Arc<crate::afxdp::ShardedSharedSessions>,
    shared_nat: Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_wire: Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    indexes: SharedSessionOwnerRgIndexes,
    recent: Arc<Mutex<VecDeque<SessionDeltaInfo>>>,
    event_stream: Option<crate::event_stream::EventStreamWorkerHandle>,
    event_rx: std::sync::mpsc::Receiver<crate::event_stream::codec::EventFrame>,
    frames: Vec<crate::event_stream::codec::EventFrame>,
    runtime: RuntimeViewChannel,
    rg_epochs: [AtomicU32; crate::afxdp::flow_cache::MAX_RG_EPOCHS],
    pptp: crate::session::pptp_control::PptpControlInbox,
    forwarding: ForwardingState,
}

impl RematWorker19047 {
    fn new() -> Self {
        let mut table = SessionTable::new();
        table.set_session_id_namespace(0, 0);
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
            table,
            own_queue: Arc::new(crate::afxdp::WorkerCommandQueue::new()),
            peer_queue: Arc::new(crate::afxdp::WorkerCommandQueue::new()),
            barrier: Default::default(),
            overflow: Vec::new(),
            recycles: Vec::new(),
            wedged: false,
            shared_sessions: std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new()),
            shared_nat: Arc::new(Mutex::new(FastMap::default())),
            shared_wire: Arc::new(Mutex::new(FastMap::default())),
            indexes: SharedSessionOwnerRgIndexes::default(),
            recent: Arc::new(Mutex::new(VecDeque::new())),
            event_stream: Some(event_handle),
            event_rx,
            frames: Vec::new(),
            runtime: RuntimeViewChannel::default(),
            rg_epochs: std::array::from_fn(|_| AtomicU32::new(0)),
            pptp: crate::session::pptp_control::PptpControlInbox::default(),
            forwarding: test_forwarding_state_split_rgs(),
        }
    }

    fn publish(&self, entry: &SyncedSessionEntry) {
        crate::afxdp::shared_ops::publish_shared_session(
            &self.shared_sessions,
            &self.shared_nat,
            &self.shared_wire,
            &self.indexes,
            entry,
        );
    }

    /// Install both forward and reverse halves on this worker and publish both
    /// to the shared maps (matching production install). Returns `(fwd_id, rev_key)`.
    fn install_pair(
        &mut self,
        fwd_key: &SessionKey,
        nat: NatDecision,
        now_ns: u64,
    ) -> (u64, SessionKey) {
        assert!(
            self.table.install_with_protocol_with_origin(
                fwd_key.clone(),
                decision_19047(nat),
                metadata_19047(false),
                SessionOrigin::ForwardFlow,
                now_ns,
                PROTO_UDP,
                0,
            ),
            "FIXTURE: forward installs"
        );
        let fwd_entry = self
            .table
            .synced_entry_for(fwd_key)
            .expect("FIXTURE: forward entry");
        let id = fwd_entry.session_id;
        let rev_key = crate::session::reverse_session_key(fwd_key, nat);
        assert!(
            self.table
                .install_with_protocol_with_origin_and_source_nat_with_session_id(
                    rev_key.clone(),
                    decision_19047(nat),
                    metadata_19047(true),
                    SessionOrigin::ReverseFlow,
                    now_ns,
                    PROTO_UDP,
                    0,
                    None,
                    id,
                ),
            "FIXTURE: reverse installs"
        );
        let rev_entry = self
            .table
            .synced_entry_for(&rev_key)
            .expect("FIXTURE: reverse entry");
        self.publish(&fwd_entry);
        self.publish(&rev_entry);
        (id, rev_key)
    }

    /// Re-materialize a single half into this worker's local table under `origin`
    /// with `session_id` (modeling an RX packet hitting the still-published shared copy).
    fn rematerialize_half(
        &mut self,
        key: &SessionKey,
        nat: NatDecision,
        is_reverse: bool,
        origin: SessionOrigin,
        session_id: u64,
        now_ns: u64,
    ) {
        assert!(
            self.table.upsert_synced_with_origin(
                crate::session::SessionInstall {
                    key: key.clone(),
                    decision: decision_19047(nat),
                    metadata: metadata_19047(is_reverse),
                    source_nat_static: None,
                    origin,
                    now_ns,
                    protocol: PROTO_UDP,
                    tcp_flags: 0,
                    session_id,
                    generation: 0,
                    tcp_close_class: 0,
                    tcp_handshake_state: 0,
                    persistent_lease_hold: None,
                    fwd_packets: 1,
                    rev_packets: 0,
                },
                true,
            ),
            "FIXTURE: re-materialized half installs"
        );
    }

    fn export_ring(&mut self) {
        let deltas = self.table.drain_deltas(256);
        let by_id: BTreeMap<u32, Arc<crate::afxdp::WorkerCommandQueue>> = [
            (0u32, self.own_queue.clone()),
            (1u32, self.peer_queue.clone()),
        ]
        .into_iter()
        .collect();
        let peers = vec![self.peer_queue.clone()];
        let runtime = self.runtime.reader();
        super::flush_session_deltas_loop(
            &mut self.table,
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
            &runtime,
            &mut self.wedged,
            &mut false,
            &mut None,
            0,
            0,
            &deltas,
        );
    }

    fn tick_inner(&mut self, now_ns: u64, inject_flush_race: bool) -> bool {
        let Self {
            table,
            own_queue,
            peer_queue,
            barrier,
            overflow,
            recycles,
            wedged,
            shared_sessions,
            shared_nat,
            shared_wire,
            indexes,
            recent,
            event_stream,
            runtime,
            rg_epochs,
            pptp,
            forwarding,
            ..
        } = self;
        let ha = ha_at_19047(now_ns);
        let by_id: BTreeMap<u32, Arc<crate::afxdp::WorkerCommandQueue>> =
            [(0u32, own_queue.clone()), (1u32, peer_queue.clone())]
                .into_iter()
                .collect();
        let command_queues = crate::afxdp::types::WorkerCommandQueues::new(by_id.clone());
        let shared_runtime = runtime.reader();
        let peers = vec![peer_queue.clone()];
        let mut race_remaining = usize::from(inject_flush_race) * 2;
        let mut flush_deltas = |sessions: &mut SessionTable,
                                bindings: &mut [BindingWorker],
                                wedged: &mut bool,
                                deltas: &[SessionDelta]| {
            let hold = if race_remaining > 0
                && deltas
                    .first()
                    .is_some_and(|d| d.kind == SessionDeltaKind::Close)
            {
                race_remaining -= 1;
                Some(
                    crate::afxdp::bpf_map::global_tuple_gate()
                        .try_acquire_installs(crate::afxdp::session_delta::close_install_keys(
                            &deltas[0],
                        ))
                        .expect("inject permit race between purge and real flush"),
                )
            } else {
                None
            };
            super::flush_session_deltas_loop(
                sessions,
                bindings,
                SteeringMap::unshared_for_test(-1),
                -1,
                -1,
                shared_sessions,
                shared_nat,
                shared_wire,
                indexes,
                recent,
                &peers,
                &by_id,
                event_stream,
                forwarding,
                &shared_runtime,
                wedged,
                &mut false,
                &mut None,
                now_ns,
                0,
                deltas,
            );
            drop(hold);
        };
        run_session_housekeeping(
            table,
            &mut Vec::new(),
            &WorkerBindingLookup::default(),
            forwarding,
            &ha,
            now_ns,
            now_ns / SEC,
            rg_epochs,
            SteeringMap::unshared_for_test(-1),
            -1,
            -1,
            0,
            &command_queues,
            pptp,
            Some(&*own_queue),
            &peers,
            shared_sessions,
            shared_nat,
            shared_wire,
            indexes,
            &shared_runtime,
            wedged,
            recycles,
            overflow,
            barrier,
            &mut flush_deltas,
        )
    }

    fn tick(&mut self, now_ns: u64) -> bool {
        self.tick_inner(now_ns, false)
    }

    fn tick_with_flush_race(&mut self, now_ns: u64) -> bool {
        self.tick_inner(now_ns, true)
    }

    /// Park `fwd_key`'s Close past the 1 ms RX bound while holding its permit.
    /// Returns the held permit guard and the timestamp at which the Close parked.
    fn expire_and_park_close(
        &mut self,
        fwd_key: &SessionKey,
        old_id: u64,
        t0: u64,
    ) -> (Vec<crate::afxdp::bpf_map::InstallPermit>, u64) {
        let held = crate::afxdp::bpf_map::global_tuple_gate()
            .try_acquire_installs([fwd_key.clone()])
            .expect("FIXTURE: hold tuple permit");
        let mut now = t0;
        while self.barrier.parked.is_empty() {
            now += SEC;
            assert!(now < t0 + 200 * SEC, "FIXTURE: Close never parked");
            self.tick(now);
        }
        assert!(
            self.barrier
                .parked
                .iter()
                .any(|d| d.kind == SessionDeltaKind::Close && d.session_id == old_id),
            "FIXTURE: Close({old_id}) parked"
        );
        assert_eq!(
            self.table.session_id_for(fwd_key),
            0,
            "FIXTURE: local forward row expired before parking"
        );
        self.drain_frames();
        self.frames.clear();
        self.peer_queue.lock().expect("peer queue").clear();
        (held, now)
    }

    fn drain_frames(&mut self) {
        while let Ok(frame) = self.event_rx.try_recv() {
            self.frames.push(frame);
        }
    }

    fn ha_frames(&mut self, key: &SessionKey) -> Vec<u8> {
        self.drain_frames();
        let header = crate::event_stream::codec::FRAME_HEADER_SIZE;
        self.frames
            .iter()
            .map(|frame| frame.as_bytes())
            .filter(|bytes| {
                (bytes[4] == crate::event_stream::codec::MSG_SESSION_OPEN
                    || bytes[4] == crate::event_stream::codec::MSG_SESSION_CLOSE)
                    && bytes.len() >= header + 6
                    && bytes[header + 1] == key.protocol
                    && u16::from_le_bytes([bytes[header + 2], bytes[header + 3]]) == key.src_port
                    && u16::from_le_bytes([bytes[header + 4], bytes[header + 5]]) == key.dst_port
            })
            .map(|bytes| bytes[4])
            .collect()
    }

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

    fn shared_id(&self, key: &SessionKey) -> Option<u64> {
        (self.shared_sessions).lock_recover_for_test()
            .get(key)
            .map(|entry| entry.session_id)
    }
}

/// #19047 core: while a Close is parked, RX re-materializes BOTH forward and
/// reverse halves with the same `session_id` from the still-published shared
/// copy. Once the parked Close retires & flushes, BOTH halves are immediately
/// removed from worker W (and shared maps + sibling fan-out), with ZERO extra
/// Close deltas and exactly 1 HA Close + 1 RT_FLOW Close.
#[test]
fn parked_close_retires_rematerialized_same_id_forward_and_reverse_19047() {
    let mut w = RematWorker19047::new();
    let fwd = key_19047(19_470);
    let t0 = crate::afxdp::neighbor::monotonic_nanos();
    let (old_id, rev) = w.install_pair(&fwd, NatDecision::default(), t0);
    w.export_ring();

    let (held, now) = w.expire_and_park_close(&fwd, old_id, t0);
    assert_eq!(
        w.table.session_id_for(&rev),
        0,
        "FIXTURE: reverse expired too"
    );

    // RX polls while Close is parked and re-materializes both halves from shared.
    w.rematerialize_half(
        &fwd,
        NatDecision::default(),
        false,
        SessionOrigin::SharedMaterialize,
        old_id,
        now,
    );
    w.rematerialize_half(
        &rev,
        NatDecision::default(),
        true,
        SessionOrigin::SharedMaterialize,
        old_id,
        now,
    );
    assert_eq!(w.table.session_id_for(&fwd), old_id);
    assert_eq!(w.table.session_id_for(&rev), old_id);
    // #18792 Phase 2: model sibling worker 1 as having materialized the session
    // so targeted `DeleteLocalSibling` fan-out reaches `peer_queue`.
    w.shared_sessions.mark_materialized_worker(&fwd, 1);

    drop(held);
    assert!(
        !w.tick(now + SEC),
        "permit freed: Close retires and RX polls"
    );

    assert!(w.barrier.parked.is_empty(), "parked Close retired");
    assert_eq!(
        w.table.session_id_for(&fwd),
        0,
        "#19047: re-materialized same-id forward half must be removed on Close retirement"
    );
    assert_eq!(
        w.table.session_id_for(&rev),
        0,
        "#19047: re-materialized same-id reverse half must be removed on Close retirement"
    );
    assert_eq!(w.shared_id(&fwd), None, "shared forward removed");
    assert_eq!(w.shared_id(&rev), None, "shared reverse removed");
    assert_eq!(
        w.table.pending_delta_count(),
        0,
        "#19047: local close retirement must emit ZERO extra Close deltas"
    );
    assert_eq!(
        w.ha_frames(&fwd),
        vec![crate::event_stream::codec::MSG_SESSION_CLOSE],
        "exactly one HA Close"
    );
    assert_eq!(w.rt_flow_closes(old_id), 1, "exactly one RT_FLOW Close");

    let peer_cmds: Vec<_> = w.peer_queue.lock().expect("peer queue").drain(..).collect();
    assert!(
        peer_cmds
            .iter()
            .any(|c| matches!(c, WorkerCommand::DeleteLocalSibling(k) if k == &fwd)),
        "sibling worker still receives forward DeleteLocalSibling: {peer_cmds:?}"
    );
    assert!(
        peer_cmds
            .iter()
            .any(|c| matches!(c, WorkerCommand::DeleteLocalSibling(k) if k == &rev)),
        "sibling worker still receives reverse DeleteLocalSibling: {peer_cmds:?}"
    );
}

/// #19047 (`SharedPromote` + `ha=[2,1]`): if RX re-materializes AND promotes
/// the same-id row to `SharedPromote` (locally owned!) and queues a same-id
/// `Open(fwd, old_id)` into the ring while the Close is parked, retiring the
/// parked Close must:
/// 1. remove BOTH `SharedPromote` halves (NOT refused by the #9048 peer-owner guard),
/// 2. cancel the queued zombie same-id `Open(fwd, old_id)` so HA sees `[Close]`
///    rather than `[Close, Open]` (`ha=[2,1]`), and
/// 3. emit ZERO duplicate Close deltas.
#[test]
fn parked_close_retires_promoted_same_id_row_and_cancels_zombie_open_19047() {
    let mut w = RematWorker19047::new();
    let fwd = key_19047(19_471);
    let t0 = crate::afxdp::neighbor::monotonic_nanos();
    let (old_id, rev) = w.install_pair(&fwd, NatDecision::default(), t0);
    w.export_ring();

    let (held, now) = w.expire_and_park_close(&fwd, old_id, t0);

    // Simulate RX re-materializing + promoting to SharedPromote + emitting same-id Open.
    w.rematerialize_half(
        &fwd,
        NatDecision::default(),
        false,
        SessionOrigin::SharedPromote,
        old_id,
        now,
    );
    w.rematerialize_half(
        &rev,
        NatDecision::default(),
        true,
        SessionOrigin::SharedPromote,
        old_id,
        now,
    );
    w.table.emit_open_delta_with_origin(
        fwd.clone(),
        decision_19047(NatDecision::default()),
        metadata_19047(false),
        SessionOrigin::SharedPromote,
        false,
    );
    assert_eq!(
        w.table.pending_delta_count(),
        1,
        "FIXTURE: zombie Open queued in ring"
    );

    drop(held);
    assert!(!w.tick(now + SEC));

    assert!(w.barrier.parked.is_empty());
    assert_eq!(
        w.table.session_id_for(&fwd),
        0,
        "#19047: SharedPromote re-materialized forward half must not be refused by #9048 guard"
    );
    assert_eq!(
        w.table.session_id_for(&rev),
        0,
        "#19047: SharedPromote re-materialized reverse half must be removed"
    );
    assert_eq!(
        w.table.pending_delta_count(),
        0,
        "zombie same-id Open cancelled and zero extra Closes emitted"
    );
    assert_eq!(
        w.ha_frames(&fwd),
        vec![crate::event_stream::codec::MSG_SESSION_CLOSE],
        "#19047: HA stream must NOT deliver [Close, Open] (ha=[2,1]) for the retired id"
    );
    assert_eq!(w.rt_flow_closes(old_id), 1);
}

/// #19047 reverse-only re-materialization: if ONLY a reply packet arrived while
/// the Close was parked (so `fwd` is absent from worker W's table and ONLY `rev`
/// with `old_id` was re-materialized), retiring the parked Close must still
/// remove `rev`.
#[test]
fn parked_close_retires_reverse_only_rematerialization_19047() {
    let mut w = RematWorker19047::new();
    let fwd = key_19047(19_472);
    let t0 = crate::afxdp::neighbor::monotonic_nanos();
    let (old_id, rev) = w.install_pair(&fwd, NatDecision::default(), t0);
    w.export_ring();

    let (held, now) = w.expire_and_park_close(&fwd, old_id, t0);
    assert_eq!(w.table.session_id_for(&fwd), 0);

    // Only the reverse half re-materializes.
    w.rematerialize_half(
        &rev,
        NatDecision::default(),
        true,
        SessionOrigin::SharedMaterialize,
        old_id,
        now,
    );
    assert_eq!(w.table.session_id_for(&rev), old_id);

    drop(held);
    assert!(!w.tick(now + SEC));

    assert!(w.barrier.parked.is_empty());
    assert_eq!(w.table.session_id_for(&fwd), 0);
    assert_eq!(
        w.table.session_id_for(&rev),
        0,
        "#19047: reverse-only same-id re-materialization must be retired even when forward is absent"
    );
    assert_eq!(w.table.pending_delta_count(), 0);
    assert_eq!(w.rt_flow_closes(old_id), 1);
}

/// #19047 replacement incarnation safety: a replacement (`new_id != old_id`,
/// both forward and reverse halves) installed on worker W while the old Close
/// is parked must survive 100% untouched when the old Close retires, and its
/// queued `Open(new_id)` must NOT be cancelled.
#[test]
fn parked_close_preserves_replacement_incarnation_forward_and_reverse_19047() {
    let mut w = RematWorker19047::new();
    let fwd = key_19047(19_473);
    let t0 = crate::afxdp::neighbor::monotonic_nanos();
    let (old_id, rev) = w.install_pair(&fwd, NatDecision::default(), t0);
    w.export_ring();

    let (held, now) = w.expire_and_park_close(&fwd, old_id, t0);

    // Replacement incarnation B installs on worker W (new_id != old_id) with Open(B) queued.
    let (new_id, rev_b) = w.install_pair(&fwd, NatDecision::default(), now);
    assert_ne!(new_id, old_id, "FIXTURE: fresh incarnation id");
    assert_eq!(rev_b, rev, "FIXTURE: same reverse tuple");

    drop(held);
    assert!(!w.tick(now + SEC));

    assert!(w.barrier.parked.is_empty(), "old Close retired");
    assert_eq!(
        w.table.session_id_for(&fwd),
        new_id,
        "#19047: replacement forward half must remain 100% alive"
    );
    assert_eq!(
        w.table.session_id_for(&rev),
        new_id,
        "#19047: replacement reverse half must remain 100% alive"
    );
    assert_eq!(
        w.shared_id(&fwd),
        Some(new_id),
        "shared forward keeps replacement"
    );
    assert_eq!(
        w.shared_id(&rev),
        Some(new_id),
        "shared reverse keeps replacement"
    );
    assert_eq!(
        w.ha_frames(&fwd),
        vec![crate::event_stream::codec::MSG_SESSION_OPEN],
        "replacement's Open(B) flushes and superseded old HA Close is skipped"
    );
    assert_eq!(
        w.rt_flow_closes(old_id),
        1,
        "old RT_FLOW Close still delivered"
    );

    let peer_cmds: Vec<_> = w.peer_queue.lock().expect("peer queue").drain(..).collect();
    assert!(
        peer_cmds.iter().any(|c| matches!(
            c,
            WorkerCommand::DeleteLocalSiblingConditional { key, expected_id, companion, .. }
                if key == &fwd && *expected_id == old_id && companion.as_ref() == Some(&rev)
        )),
        "sibling fan-out stays identity-conditional on old_id: {peer_cmds:?}"
    );
}

/// #19047 permit-race safety: if the parked Close's flush loses the permit race
/// and is requeued back to `barrier.parked`, the local re-materialized row must
/// NOT be prematurely deleted. Once the race is won on the next tick, both
/// halves are cleanly retired.
#[test]
fn parked_close_lost_flush_permit_race_does_not_delete_local_row_prematurely_19047() {
    let mut w = RematWorker19047::new();
    let fwd = key_19047(19_474);
    let t0 = crate::afxdp::neighbor::monotonic_nanos();
    let (old_id, rev) = w.install_pair(&fwd, NatDecision::default(), t0);
    w.export_ring();

    let (held, now) = w.expire_and_park_close(&fwd, old_id, t0);
    w.rematerialize_half(
        &fwd,
        NatDecision::default(),
        false,
        SessionOrigin::SharedMaterialize,
        old_id,
        now,
    );
    w.rematerialize_half(
        &rev,
        NatDecision::default(),
        true,
        SessionOrigin::SharedMaterialize,
        old_id,
        now,
    );

    drop(held);
    // Both before-drain and after-drain parked retries lose the flush-side permit race.
    assert!(!w.tick_with_flush_race(now + SEC));

    assert_eq!(
        w.barrier.parked.len(),
        1,
        "FIXTURE: Close requeued back into parked slot after losing permit race"
    );
    assert_eq!(
        w.table.session_id_for(&fwd),
        old_id,
        "#19047: lost flush permit race must NOT prematurely delete local forward row"
    );
    assert_eq!(
        w.table.session_id_for(&rev),
        old_id,
        "#19047: lost flush permit race must NOT prematurely delete local reverse row"
    );
    assert_eq!(w.shared_id(&fwd), Some(old_id), "shared row still present");
    assert_eq!(w.rt_flow_closes(old_id), 0, "Close has not retired yet");

    // Next tick wins the permit race: both halves retire cleanly.
    assert!(!w.tick(now + 2 * SEC));
    assert!(w.barrier.parked.is_empty());
    assert_eq!(
        w.table.session_id_for(&fwd),
        0,
        "forward retired once flush succeeded"
    );
    assert_eq!(
        w.table.session_id_for(&rev),
        0,
        "reverse retired once flush succeeded"
    );
    assert_eq!(w.shared_id(&fwd), None);
    assert_eq!(w.shared_id(&rev), None);
    assert_eq!(w.rt_flow_closes(old_id), 1);
}

/// #19047 other two waiting-Close classes (issue comment 1):
/// - Part A: a Close left in the ring (e.g. by a `CLOSE_PARK_PASS_BUDGET` exit)
///   with a same-id re-materialization AND an intra-batch zombie `Open(fwd, id)`
///   queued behind it in the SAME ring batch -> both halves retired and the
///   intra-batch zombie Open skipped (`ha=[Close]`, not `[Close, Open]`).
/// - Part B: a Close waiting in the deferred `#10309` overflow suffix -> both
///   re-materialized halves retired when the overflow chunk flushes.
#[test]
fn ring_and_overflow_waiting_closes_retire_rematerialized_rows_and_intrabatch_open_19047() {
    let mut w = RematWorker19047::new();
    let t0 = crate::afxdp::neighbor::monotonic_nanos();

    // Install and publish both sessions first so neither setup flushes the other.
    let fwd_a = key_19047(19_475);
    let (id_a, rev_a) = w.install_pair(&fwd_a, NatDecision::default(), t0);
    let fwd_b = key_19047(19_476);
    let (id_b, rev_b) = w.install_pair(&fwd_b, NatDecision::default(), t0);
    w.export_ring();

    // Part A: Close in ring + re-materialized pair + trailing same-id Open in same batch.
    w.table.delete_with_control_close(&fwd_a, 0);
    w.table.delete(&rev_a);
    w.rematerialize_half(
        &fwd_a,
        NatDecision::default(),
        false,
        SessionOrigin::SharedPromote,
        id_a,
        t0 + 1,
    );
    w.rematerialize_half(
        &rev_a,
        NatDecision::default(),
        true,
        SessionOrigin::SharedPromote,
        id_a,
        t0 + 1,
    );
    // Trailing zombie same-id Open queued right behind Close(A) in the same batch.
    w.table.emit_open_delta_with_origin(
        fwd_a.clone(),
        decision_19047(NatDecision::default()),
        metadata_19047(false),
        SessionOrigin::SharedPromote,
        false,
    );

    // Part B: Close in deferred #10309 overflow suffix + re-materialized pair.
    w.table.delete_with_control_close(&fwd_b, 0);
    w.table.delete(&rev_b);
    let close_b = {
        let mut drained = w.table.drain_deltas(256);
        let pos = drained
            .iter()
            .position(|d| d.kind == SessionDeltaKind::Close && d.key == fwd_b)
            .expect("FIXTURE: close_b in ring");
        let close = drained.remove(pos);
        w.table.requeue_deltas_front(&drained);
        close
    };
    w.overflow.push(close_b);
    w.rematerialize_half(
        &fwd_b,
        NatDecision::default(),
        false,
        SessionOrigin::SharedMaterialize,
        id_b,
        t0 + 1,
    );
    w.rematerialize_half(
        &rev_b,
        NatDecision::default(),
        true,
        SessionOrigin::SharedMaterialize,
        id_b,
        t0 + 1,
    );

    assert_eq!(
        w.table.pending_delta_count(),
        2,
        "FIXTURE: [Close(A), Open(A)] queued in ring"
    );
    assert_eq!(
        w.overflow.len(),
        1,
        "FIXTURE: [Close(B)] queued in overflow"
    );
    w.drain_frames();
    w.frames.clear();
    assert!(!w.tick(t0 + SEC));

    // Part A assertions
    assert_eq!(
        w.table.session_id_for(&fwd_a),
        0,
        "ring Close retired forward A"
    );
    assert_eq!(
        w.table.session_id_for(&rev_a),
        0,
        "ring Close retired reverse A"
    );
    assert_eq!(
        w.ha_frames(&fwd_a),
        vec![crate::event_stream::codec::MSG_SESSION_CLOSE],
        "intra-batch zombie Open(A) suppressed behind Close(A)"
    );
    assert_eq!(w.rt_flow_closes(id_a), 1);

    // Part B assertions
    assert!(w.overflow.is_empty(), "overflow suffix retired");
    assert_eq!(
        w.table.session_id_for(&fwd_b),
        0,
        "overflow Close retired forward B"
    );
    assert_eq!(
        w.table.session_id_for(&rev_b),
        0,
        "overflow Close retired reverse B"
    );
    assert_eq!(w.shared_id(&fwd_b), None);
    assert_eq!(w.shared_id(&rev_b), None);
    assert_eq!(w.rt_flow_closes(id_b), 1);
    assert_eq!(w.table.pending_delta_count(), 0);
}

/// #19047 two-id companion (e.g. pmech / distinct reverse `session_id`):
/// - When `shared_sessions` confirms the distinct reverse id belongs to the
///   closing forward (`fwd_id`), both halves are retired on Close flush.
/// - When `fwd` has been replaced by `B`, `B`'s distinct reverse id is NOT touched.
#[test]
fn distinct_id_companion_retires_only_when_shared_confirms_pairing_19047() {
    let mut w = RematWorker19047::new();
    let t0 = crate::afxdp::neighbor::monotonic_nanos();

    // Case A: distinct reverse id belonging to the closing forward.
    let fwd_a = key_19047(19_477);
    let rev_a = crate::session::reverse_session_key(&fwd_a, NatDecision::default());
    let fwd_id_a = 0x1904_7001;
    let rev_id_a = 0x1904_7002;
    w.rematerialize_half(
        &fwd_a,
        NatDecision::default(),
        false,
        SessionOrigin::SharedMaterialize,
        fwd_id_a,
        t0,
    );
    w.rematerialize_half(
        &rev_a,
        NatDecision::default(),
        true,
        SessionOrigin::SharedMaterialize,
        rev_id_a,
        t0,
    );
    w.publish(&w.table.synced_entry_for(&fwd_a).expect("fwd_a"));
    w.publish(&w.table.synced_entry_for(&rev_a).expect("rev_a"));
    w.table.emit_close_delta_with_origin(
        fwd_a.clone(),
        decision_19047(NatDecision::default()),
        metadata_19047(false),
        SessionOrigin::ForwardFlow,
        false,
        fwd_id_a,
    );
    assert!(!w.tick(t0 + SEC));
    assert_eq!(w.table.session_id_for(&fwd_a), 0, "two-id forward retired");
    assert_eq!(
        w.table.session_id_for(&rev_a),
        0,
        "verified two-id reverse companion retired"
    );

    // Case B: replacement B owns both halves with distinct ids while old Close(old_fwd_id) retires.
    let fwd_b = key_19047(19_478);
    let rev_b = crate::session::reverse_session_key(&fwd_b, NatDecision::default());
    let old_fwd_id = 0x1904_7101;
    let new_fwd_id = 0x1904_7201;
    let new_rev_id = 0x1904_7202;
    w.rematerialize_half(
        &fwd_b,
        NatDecision::default(),
        false,
        SessionOrigin::ForwardFlow,
        new_fwd_id,
        t0,
    );
    w.rematerialize_half(
        &rev_b,
        NatDecision::default(),
        true,
        SessionOrigin::ReverseFlow,
        new_rev_id,
        t0,
    );
    w.publish(&w.table.synced_entry_for(&fwd_b).expect("fwd_b"));
    w.publish(&w.table.synced_entry_for(&rev_b).expect("rev_b"));
    let old_close_b = {
        let mut producer = SessionTable::new();
        producer.emit_close_delta_with_origin(
            fwd_b.clone(),
            decision_19047(NatDecision::default()),
            metadata_19047(false),
            SessionOrigin::ForwardFlow,
            false,
            old_fwd_id,
        );
        producer.drain_deltas(1).pop().expect("FIXTURE: old close")
    };
    assert_eq!(
        old_close_b.session_id, old_fwd_id,
        "FIXTURE: carries old_fwd_id"
    );
    assert!(w.table.requeue_deltas_front(&[old_close_b]));
    assert!(!w.tick(t0 + 2 * SEC));
    assert_eq!(
        w.table.session_id_for(&fwd_b),
        new_fwd_id,
        "replacement forward survives"
    );
    assert_eq!(
        w.table.session_id_for(&rev_b),
        new_rev_id,
        "replacement distinct-id reverse survives"
    );
}

/// #19047 flow-cache invalidation + forward-wire alias (#6457, #18656):
/// retiring a re-materialized translating forward+reverse pair via
/// `flush_session_deltas_with_local_invalidations` records `fwd`,
/// `forward_wire_key(&fwd, nat)`, and `rev` in `deleted_local_keys`, removes
/// both rows from `table`, and emits ZERO extra Close deltas.
#[test]
fn local_close_retirement_records_forward_wire_and_reverse_invalidations_19047() {
    let mut w = RematWorker19047::new();
    let fwd = key_19047(19_479);
    let nat = NatDecision {
        rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77))),
        rewrite_src_port: Some(41_079),
        ..NatDecision::default()
    };
    let wire = crate::session::forward_wire_key(&fwd, nat);
    assert_ne!(
        wire, fwd,
        "FIXTURE: translating forward has distinct forward-wire key"
    );

    let t0 = crate::afxdp::neighbor::monotonic_nanos();
    let (old_id, rev) = w.install_pair(&fwd, nat, t0);
    w.export_ring();

    let close = {
        let mut producer = SessionTable::new();
        producer.emit_close_delta_with_origin(
            fwd.clone(),
            decision_19047(nat),
            metadata_19047(false),
            SessionOrigin::ForwardFlow,
            false,
            old_id,
        );
        producer.drain_deltas(1).pop().expect("close")
    };

    let ident = BindingIdentity {
        slot: 0,
        queue_id: 0,
        worker_id: 0,
        interface: Arc::<str>::from(""),
        ifindex: -1,
    };
    let by_id: BTreeMap<u32, Arc<crate::afxdp::WorkerCommandQueue>> =
        [(0u32, w.own_queue.clone()), (1u32, w.peer_queue.clone())]
            .into_iter()
            .collect();
    let peers = vec![w.peer_queue.clone()];
    let runtime = w.runtime.reader();
    let mut deleted_local_keys = Vec::new();
    let _ = crate::afxdp::session_delta::flush_session_deltas_with_local_invalidations(
        &ident,
        None,
        SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        &[close],
        &w.shared_sessions,
        &w.shared_nat,
        &w.shared_wire,
        &w.indexes,
        &w.recent,
        &peers,
        &by_id,
        &w.event_stream,
        &w.forwarding,
        &runtime,
        &mut w.wedged,
        &mut false,
        &mut None,
        None,
        Some(&mut w.table),
        &mut deleted_local_keys,
    );

    assert_eq!(
        w.table.session_id_for(&fwd),
        0,
        "translating forward removed"
    );
    assert_eq!(w.table.session_id_for(&rev), 0, "NAT reverse removed");
    assert_eq!(w.table.pending_delta_count(), 0, "zero extra Close deltas");
    assert!(
        deleted_local_keys.contains(&fwd),
        "forward key recorded for flow-cache invalidation: {deleted_local_keys:?}"
    );
    assert!(
        deleted_local_keys.contains(&wire),
        "forward-wire alias (#18656) recorded for flow-cache invalidation: {deleted_local_keys:?}"
    );
    assert!(
        deleted_local_keys.contains(&rev),
        "reverse key recorded for flow-cache invalidation: {deleted_local_keys:?}"
    );
}

/// #19047 (Seat 1 P0 + Seat 3): `SessionTable::cancel_pending_non_close_deltas`
/// must filter `deltas` and `delta_seqs` in strict 1:1 lockstep, remove BOTH
/// `Open` and `Update` matching `(key, session_id)`, preserve `Close`,
/// replacement incarnations (`new_id != old_id`), and unrelated keys in FIFO
/// order, increment `cancelled_non_close_deltas`, and short-circuit in O(1)
/// when `pending_non_close_deltas == 0`.
#[test]
fn cancel_pending_non_close_deltas_keeps_delta_seqs_in_lockstep_and_covers_update_19047() {
    let mut table = SessionTable::new();
    let key_a = key_19047(19_480);
    let key_other = key_19047(19_481);
    let id_a = 0x1904_7801;
    let id_b = 0x1904_7802;
    let id_c = 0x1904_7803;

    let make_delta = |kind: SessionDeltaKind, key: &SessionKey, session_id: u64| SessionDelta {
            app_id: 0,
        provenance: crate::session::ExportProvenance::Incremental,
        kind,
        key: key.clone(),
        decision: decision_19047(NatDecision::default()),
        metadata: metadata_19047(false),
        policy_generation: 0,
        origin: SessionOrigin::SharedPromote,
        fabric_redirect_sync: false,
        created_ns: 0,
        last_seen_ns: 0,
        counters: crate::session::SessionCounters::default(),
        observed_tos: 0,
        observed_tcp_flags: 0,
        session_id,
        bulk_resync: false,
        is_admission: false,
        tcp_close_class: 0,
        tcp_handshake_state: 0,
        pptp_call_ids: 0,
        purge_retirement: false,
        source_nat_static: None,
    };

    // Enqueue 5 deltas with strictly increasing seqs [10, 20, 30, 40, 50]:
    //   [Open(A, id_a), Update(A, id_a), Close(A, id_a), Open(A, id_b), Open(other, id_c)]
    let batch = [
        make_delta(SessionDeltaKind::Open, &key_a, id_a),
        make_delta(SessionDeltaKind::Update, &key_a, id_a),
        make_delta(SessionDeltaKind::Close, &key_a, id_a),
        make_delta(SessionDeltaKind::Open, &key_a, id_b),
        make_delta(SessionDeltaKind::Open, &key_other, id_c),
    ];
    assert!(table.requeue_deltas_front_with_seqs(&batch, &[10, 20, 30, 40, 50]));
    assert_eq!(table.delta_seqs_for_test(), vec![10, 20, 30, 40, 50]);

    let removed = table.cancel_pending_non_close_deltas(&key_a, id_a);
    assert_eq!(
        removed, 2,
        "must remove both Open(A, id_a) and Update(A, id_a)"
    );
    assert_eq!(table.cancelled_non_close_deltas(), 2);
    assert_eq!(
        table.delta_seqs_for_test(),
        vec![30, 40, 50],
        "#19047/#19064: delta_seqs must stay in strict 1:1 lockstep with surviving deltas"
    );

    // Repeating for the same id is a no-op; draining verifies exact FIFO survivors.
    assert_eq!(table.cancel_pending_non_close_deltas(&key_a, id_a), 0);
    let survivors = table.drain_deltas(16);
    let summary: Vec<_> = survivors
        .iter()
        .map(|d| (d.kind, d.key.src_port, d.session_id))
        .collect();
    assert_eq!(
        summary,
        vec![
            (SessionDeltaKind::Close, key_a.src_port, id_a),
            (SessionDeltaKind::Open, key_a.src_port, id_b),
            (SessionDeltaKind::Open, key_other.src_port, id_c),
        ],
        "Close(A, id_a), replacement Open(A, id_b), and unrelated Open(other, id_c) survive in FIFO order"
    );
    assert!(table.delta_seqs_for_test().is_empty());

    // After draining all non-Close entries, only Close remains -> O(1) short-circuit returns 0.
    assert!(table.requeue_deltas_front_with_seqs(&[batch[2].clone()], &[99]));
    assert_eq!(table.cancel_pending_non_close_deltas(&key_a, id_a), 0);
    assert_eq!(table.delta_seqs_for_test(), vec![99]);
}

/// #19047 (Seat 1 P0): on a non-empty ring (`[Open(A), Open(C)]`), an overflow
/// slice `[Close(A), Close(B), Close(D)]` where `Close(A)` cancels ring
/// `Open(A)` and `Close(B)` loses the flush permit race must STILL count
/// `requeued == 2` (`Close(B)` and `Close(D)`) and stamp BOTH requeued entries
/// with `seq = 0` at the ring front (preserving `front_delta_seq == Some(0)`
/// and strict ordering ahead of `Open(C)`).
#[test]
fn overflow_chunk_requeue_accounts_for_cancelled_ring_open_19047() {
    let mut w = RematWorker19047::new();
    let t0 = crate::afxdp::neighbor::monotonic_nanos();
    let fwd_a = key_19047(19_482);
    let fwd_b = key_19047(19_483);
    let fwd_c = key_19047(19_484);
    let fwd_d = key_19047(19_485);
    let (id_a, rev_a) = w.install_pair(&fwd_a, NatDecision::default(), t0);
    let (id_b, rev_b) = w.install_pair(&fwd_b, NatDecision::default(), t0);
    let (id_d, rev_d) = w.install_pair(&fwd_d, NatDecision::default(), t0);
    w.export_ring();

    // Prepare overflow suffix [Close(A), Close(B), Close(D)] with watermark 0
    // (older than any ring delta queued below).
    let make_close = |w: &mut RematWorker19047, fwd: &SessionKey, rev: &SessionKey| {
        w.table.delete_with_control_close(fwd, 0);
        w.table.delete(rev);
        w.table.drain_deltas(1).pop().expect("FIXTURE: close")
    };
    let close_a = make_close(&mut w, &fwd_a, &rev_a);
    let close_b = make_close(&mut w, &fwd_b, &rev_b);
    let close_d = make_close(&mut w, &fwd_d, &rev_d);
    assert_eq!(close_a.session_id, id_a);
    assert_eq!(close_b.session_id, id_b);
    assert_eq!(close_d.session_id, id_d);
    let overflow = vec![close_a, close_b, close_d];

    // Ring holds [Open(A, id_a), Open(C, id_c)] with seqs [seq_a, seq_c] > 0.
    w.rematerialize_half(
        &fwd_a,
        NatDecision::default(),
        false,
        SessionOrigin::SharedPromote,
        id_a,
        t0 + 1,
    );
    w.table.emit_open_delta_with_origin(
        fwd_a.clone(),
        decision_19047(NatDecision::default()),
        metadata_19047(false),
        SessionOrigin::SharedPromote,
        false,
    );
    w.table.emit_open_delta_with_origin(
        fwd_c.clone(),
        decision_19047(NatDecision::default()),
        metadata_19047(false),
        SessionOrigin::ForwardFlow,
        false,
    );
    let seqs_before = w.table.delta_seqs_for_test();
    assert_eq!(seqs_before.len(), 2, "FIXTURE: [Open(A), Open(C)] in ring");
    let seq_c = seqs_before[1];
    assert!(seq_c > 0);

    w.drain_frames();
    w.frames.clear();

    // Drive `flush_overflow_chunks` directly via a flush closure that holds B's
    // tuple permit during the real flush (modeling a lost flush-side permit race
    // on the 2nd delta of the chunk while Close(A) succeeds and cancels Open(A)).
    let mut bindings: Vec<BindingWorker> = Vec::new();
    let binding_lookup = WorkerBindingLookup::default();
    let shared_runtime = w.runtime.reader();
    let by_id: BTreeMap<u32, Arc<crate::afxdp::WorkerCommandQueue>> =
        [(0u32, w.own_queue.clone()), (1u32, w.peer_queue.clone())]
            .into_iter()
            .collect();
    let peers = vec![w.peer_queue.clone()];
    let mut flush_deltas = |sessions: &mut SessionTable,
                            bindings: &mut [BindingWorker],
                            wedged: &mut bool,
                            deltas: &[SessionDelta]| {
        let hold_b = crate::afxdp::bpf_map::global_tuple_gate()
            .try_acquire_installs([fwd_b.clone()])
            .expect("hold B's permit during flush to trigger mid-chunk requeue");
        super::flush_session_deltas_loop(
            sessions,
            bindings,
            SteeringMap::unshared_for_test(-1),
            -1,
            -1,
            &w.shared_sessions,
            &w.shared_nat,
            &w.shared_wire,
            &w.indexes,
            &w.recent,
            &peers,
            &by_id,
            &w.event_stream,
            &w.forwarding,
            &shared_runtime,
            wedged,
            &mut false,
            &mut None,
            0,
            0,
            deltas,
        );
        drop(hold_b);
    };

    let rest = super::housekeeping::flush_overflow_chunks(
        &mut w.table,
        &mut bindings,
        &binding_lookup,
        &mut w.recycles,
        &shared_runtime,
        &w.shared_sessions,
        &w.indexes,
        &mut w.wedged,
        &mut flush_deltas,
        &overflow,
    );

    assert!(
        rest.is_some(),
        "#19047: requeued chunk must stop suffix behind it (requeued > 0 even after cancellation)"
    );
    assert_eq!(
        w.table.session_id_for(&fwd_a),
        0,
        "Close(A) retired local A"
    );
    assert_eq!(
        w.table.front_delta_seq(),
        Some(0),
        "#19047/#19064: requeued Close(B) at ring front must be stamped seq=0"
    );
    assert_eq!(
        w.table.delta_seqs_for_test(),
        vec![0, 0, seq_c],
        "#19047/#19064: BOTH requeued Close(B) and Close(D) must be stamped seq=0 ahead of Open(C) ({seq_c})"
    );
    let remaining: Vec<_> = w
        .table
        .drain_deltas(16)
        .into_iter()
        .map(|d| (d.kind, d.key.src_port))
        .collect();
    assert_eq!(
        remaining,
        vec![
            (SessionDeltaKind::Close, fwd_b.src_port),
            (SessionDeltaKind::Close, fwd_d.src_port),
            (SessionDeltaKind::Open, fwd_c.src_port),
        ],
        "Open(A) was cancelled; Close(B) and Close(D) stay ordered ahead of Open(C)"
    );
    assert_eq!(
        w.ha_frames(&fwd_a),
        vec![crate::event_stream::codec::MSG_SESSION_CLOSE],
        "only Close(A) reached HA"
    );
}

/// #19047 (Seat 1 P1 + Seat 1 P2 + Seat 2 P1-2): a drained batch
/// `[Close(A, 100), Close(B_permit_race, 200), Open(A, 100)]` where `Close(B)`
/// loses the mid-batch flush permit race must replay `cancelled_same_id_opens`
/// AFTER `requeue_deltas_front`, cancelling `Open(A, 100)` out of the requeued
/// suffix (even when local `A` was already gone before the flush!) so `Open(A)`
/// NEVER flushes after `Close(A)` (`ha=[2]` only, never `[2, 1]`).
#[test]
fn mid_batch_permit_race_requeue_cancels_trailing_same_id_open_19047() {
    let mut w = RematWorker19047::new();
    let t0 = crate::afxdp::neighbor::monotonic_nanos();
    let fwd_a = key_19047(19_486);
    let fwd_b = key_19047(19_487);
    let (id_a, rev_a) = w.install_pair(&fwd_a, NatDecision::default(), t0);
    let (id_b, rev_b) = w.install_pair(&fwd_b, NatDecision::default(), t0);
    w.export_ring();

    // Remove local A and B and produce Close(A), Close(B), plus a trailing
    // zombie Open(A, id_a) while local A is ALREADY absent (pins Seat 1 P2 too).
    w.table.delete_with_control_close(&fwd_a, 0);
    w.table.delete(&rev_a);
    w.table.delete_with_control_close(&fwd_b, 0);
    w.table.delete(&rev_b);
    let mut open_a = {
        let mut p = SessionTable::new();
        p.emit_open_delta_with_origin(
            fwd_a.clone(),
            decision_19047(NatDecision::default()),
            metadata_19047(false),
            SessionOrigin::SharedPromote,
            false,
        );
        p.drain_deltas(1).pop().expect("FIXTURE: open_a")
    };
    open_a.session_id = id_a;
    // Push Open(A, id_a) at the tail of the ring behind [Close(A), Close(B)].
    let prefix = w.table.drain_deltas(16);
    assert_eq!(prefix.len(), 2, "FIXTURE: [Close(A), Close(B)]");
    let seq_open_a = 999u64;
    assert!(w.table.requeue_deltas_front_with_seqs(
        &[prefix[0].clone(), prefix[1].clone(), open_a],
        &[101, 102, seq_open_a],
    ));
    assert_eq!(
        w.table.session_id_for(&fwd_a),
        0,
        "FIXTURE: local A already absent"
    );
    assert_eq!(w.table.delta_seqs_for_test(), vec![101, 102, seq_open_a]);

    w.drain_frames();
    w.frames.clear();

    // Drain the 3-delta batch and flush with B's permit held (mid-batch permit race).
    let batch = w.table.drain_deltas(256);
    assert_eq!(batch.len(), 3, "FIXTURE: [Close(A), Close(B), Open(A)]");
    let hold_b = crate::afxdp::bpf_map::global_tuple_gate()
        .try_acquire_installs([fwd_b.clone()])
        .expect("hold B's permit to force mid-batch requeue");
    let by_id: BTreeMap<u32, Arc<crate::afxdp::WorkerCommandQueue>> =
        [(0u32, w.own_queue.clone()), (1u32, w.peer_queue.clone())]
            .into_iter()
            .collect();
    let peers = vec![w.peer_queue.clone()];
    let runtime = w.runtime.reader();
    super::flush_session_deltas_loop(
        &mut w.table,
        &mut [],
        SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        &w.shared_sessions,
        &w.shared_nat,
        &w.shared_wire,
        &w.indexes,
        &w.recent,
        &peers,
        &by_id,
        &w.event_stream,
        &w.forwarding,
        &runtime,
        &mut w.wedged,
        &mut false,
        &mut None,
        0,
        0,
        &batch,
    );
    drop(hold_b);

    // Close(A) retired; Close(B) requeued with its exact seq (102); Open(A) was
    // cancelled out of the requeued suffix!
    assert_eq!(
        w.table.pending_delta_count(),
        1,
        "#19047: only Close(B) may remain in the ring (trailing Open(A) must be cancelled on requeue)"
    );
    assert_eq!(
        w.table.delta_seqs_for_test(),
        vec![102],
        "#19047/#19064: Close(B) must keep its exact saved seq 102 after Open(A) is cancelled"
    );
    assert_eq!(
        w.table
            .front_pending_delta()
            .map(|d| (d.kind, d.key.src_port)),
        Some((SessionDeltaKind::Close, fwd_b.src_port))
    );

    // Flush the remaining ring (Close(B)): Open(A) must never appear!
    w.export_ring();
    assert_eq!(w.table.pending_delta_count(), 0);
    assert_eq!(
        w.ha_frames(&fwd_a),
        vec![crate::event_stream::codec::MSG_SESSION_CLOSE],
        "#19047: HA stream for A must be [Close] only — never [Close, Open] after mid-batch requeue"
    );
    assert_eq!(w.rt_flow_closes(id_a), 1);
    assert_eq!(w.rt_flow_closes(id_b), 1);
}

/// #19047 (Seat 2 P1-1): when a stale Close (`teardown_ok == false`, because a
/// replacement incarnation `S2` already owns `shared_sessions` and its
/// `UpsertSynced(S2)` is still queued to worker W0) retires `S1`'s stale local
/// row on W0 via `LocalCloseRetirement`, it MUST NOT release `S2`'s live
/// `Untracked` (`holders == 0`) SNAT or NAT64 pool reservation on the same
/// `(flow, translated)`!
#[test]
fn stale_close_local_retirement_preserves_replacement_untracked_snat_and_nat64_19047() {
    let mut w = RematWorker19047::new();
    w.forwarding.source_nat_rules =
        crate::nat::parse_source_nat_rules(&[crate::SourceNATRuleSnapshot {
            name: "pool-snat-19047".to_string(),
            from_zone: "lan".to_string(),
            to_zone: "wan".to_string(),
            source_addresses: vec!["0.0.0.0/0".to_string()],
            pool_name: "p-19047".to_string(),
            pool_addresses: vec!["203.0.113.2/32".to_string()],
            port_low: 1024,
            port_high: 65535,
            ..crate::SourceNATRuleSnapshot::default()
        }]);
    w.forwarding.nat64 = crate::nat64::Nat64State::from_snapshots(&[crate::NAT64RuleSnapshot {
        name: "nat64-wkp-19047".to_string(),
        prefix: "64:ff9b::/96".to_string(),
        pool_addresses: vec!["203.0.113.2".to_string()],
        ..Default::default()
    }]);
    w.forwarding.zone_name_to_id.insert("lan".to_string(), 1);
    w.forwarding.zone_name_to_id.insert("wan".to_string(), 2);

    let t0 = crate::afxdp::neighbor::monotonic_nanos();

    // ---- Part A: SNAT Untracked replacement S2 ----
    let snat_key = key_19047(19_488);
    let snat_nat = NatDecision {
        rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2))),
        rewrite_src_port: Some(42_088),
        ..NatDecision::default()
    };
    let old_snat_id = 0x1904_7a01;
    let new_snat_id = 0x1904_7a02;
    // W0 still has stale local S1; shared_sessions ALREADY holds replacement S2
    // (coordinator HA import reserved S2 as `Untracked` / `holders == 0`, while
    // `UpsertSynced(S2)` is still queued to W0).
    w.rematerialize_half(
        &snat_key,
        snat_nat,
        false,
        SessionOrigin::SharedMaterialize,
        old_snat_id,
        t0,
    );
    let mut s2_snat = w.table.synced_entry_for(&snat_key).expect("s2 template");
    s2_snat.session_id = new_snat_id;
    s2_snat.origin = SessionOrigin::SyncImport;
    w.publish(&s2_snat);
    assert!(
        crate::nat::reserve_synced_source_nat_allocation_untracked(
            &w.forwarding.iface_nat_allocators,
            &w.forwarding.source_nat_rules,
            &snat_key,
            snat_nat,
            false,
            None,
            t0,
            crate::nat::SyncedSourceNatDomains::default(),
        ),
        "FIXTURE: coordinator reserves S2's Untracked SNAT port"
    );
    assert_eq!(
        crate::nat::source_nat_pool_statuses(&w.forwarding.source_nat_rules)[0].used_ports,
        1,
        "FIXTURE: S2 holds 1 SNAT pool port"
    );

    let stale_close_snat = {
        let mut p = SessionTable::new();
        p.emit_close_delta_with_origin(
            snat_key.clone(),
            decision_19047(snat_nat),
            metadata_19047(false),
            SessionOrigin::ForwardFlow,
            false,
            old_snat_id,
        );
        p.drain_deltas(1).pop().expect("stale snat close")
    };
    assert!(w.table.requeue_deltas_front(&[stale_close_snat]));
    w.export_ring();

    assert_eq!(
        w.table.session_id_for(&snat_key),
        0,
        "stale local S1 row is retired on W0"
    );
    assert_eq!(
        w.shared_id(&snat_key),
        Some(new_snat_id),
        "replacement S2 stays in shared_sessions"
    );
    assert_eq!(
        crate::nat::source_nat_pool_statuses(&w.forwarding.source_nat_rules)[0].used_ports,
        1,
        "#19047 (Seat 2 P1-1): stale Close LocalCloseRetirement (teardown_ok=false) MUST NOT drop S2's Untracked SNAT reservation"
    );

    // ---- Part B: NAT64 Untracked replacement S2 ----
    let nat64_key = SessionKey {
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V6("2001:db8::1904:7".parse().expect("v6 src")),
        dst_ip: IpAddr::V6("64:ff9b::c633:6401".parse().expect("v6 dst")),
        src_port: 41_489,
        dst_port: 443,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let nat64_nat = NatDecision {
        rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2))),
        rewrite_dst: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))),
        rewrite_src_port: Some(51_489),
        nat64: true,
        ..NatDecision::default()
    };
    let old_nat64_id = 0x1904_7b01;
    let new_nat64_id = 0x1904_7b02;
    assert!(
        w.table.upsert_synced_with_origin(
            crate::session::SessionInstall {
                key: nat64_key.clone(),
                decision: decision_19047(nat64_nat),
                metadata: metadata_19047(false),
                source_nat_static: None,
                origin: SessionOrigin::SharedMaterialize,
                now_ns: t0,
                protocol: PROTO_TCP,
                tcp_flags: 0x10,
                session_id: old_nat64_id,
                generation: 0,
                tcp_close_class: 0,
                tcp_handshake_state: 0,
                persistent_lease_hold: None,
                fwd_packets: 1,
                rev_packets: 0,
            },
            true,
        ),
        "FIXTURE: stale local NAT64 S1 installed"
    );
    let mut s2_nat64 = w.table.synced_entry_for(&nat64_key).expect("s2 nat64");
    s2_nat64.session_id = new_nat64_id;
    s2_nat64.origin = SessionOrigin::SyncImport;
    w.publish(&s2_nat64);
    assert!(
        crate::nat64::reserve_synced_nat64_allocation(
            &w.forwarding.nat64,
            &nat64_key,
            nat64_nat,
            false,
            t0,
        ),
        "FIXTURE: coordinator reserves S2's Untracked NAT64 port"
    );
    assert_eq!(
        w.forwarding.nat64.prefixes[0]
            .port_allocator
            .snapshot()
            .live_flows,
        1,
        "FIXTURE: S2 holds 1 active NAT64 flow"
    );

    let stale_close_nat64 = {
        let mut p = SessionTable::new();
        p.emit_close_delta_with_origin(
            nat64_key.clone(),
            decision_19047(nat64_nat),
            metadata_19047(false),
            SessionOrigin::ForwardFlow,
            false,
            old_nat64_id,
        );
        p.drain_deltas(1).pop().expect("stale nat64 close")
    };
    assert!(w.table.requeue_deltas_front(&[stale_close_nat64]));
    w.export_ring();

    assert_eq!(
        w.table.session_id_for(&nat64_key),
        0,
        "stale local NAT64 S1 retired on W0"
    );
    assert_eq!(
        w.shared_id(&nat64_key),
        Some(new_nat64_id),
        "replacement S2 stays in shared_sessions"
    );
    assert_eq!(
        w.forwarding.nat64.prefixes[0]
            .port_allocator
            .snapshot()
            .live_flows,
        1,
        "#19047 (Seat 2 P1-1): stale Close LocalCloseRetirement (teardown_ok=false) MUST NOT drop S2's Untracked NAT64 reservation"
    );
}

/// #19047 (Seat 3 F2): drive `flush_session_deltas_loop` with a real
/// `BindingWorker::new_for_mirror_test(...)` whose `flow_cache` is pre-seeded
/// with `fwd`, `wire = forward_wire_key(&fwd, nat)`, `rev`, and an unrelated
/// live control flow. Retiring `Close(fwd, old_id)` evicts `fwd`, `wire`, and
/// `rev` from `binding.flow.flow_cache` while leaving the unrelated control
/// flow hitting!
#[test]
fn flush_session_deltas_loop_evicts_rematerialized_flow_cache_slots_and_preserves_unrelated_19047()
{
    const INGRESS_IF: i32 = 17;
    let mut w = RematWorker19047::new();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, INGRESS_IF, 0);
    let fwd = key_19047(19_490);
    let nat = NatDecision {
        rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 90))),
        rewrite_src_port: Some(41_090),
        ..NatDecision::default()
    };
    let wire = crate::session::forward_wire_key(&fwd, nat);
    assert_ne!(wire, fwd, "FIXTURE: distinct forward-wire key");
    let control = key_19047(19_491);

    let t0 = crate::afxdp::neighbor::monotonic_nanos();
    let (old_id, rev) = w.install_pair(&fwd, nat, t0);
    w.export_ring();

    let seed_cache = |binding: &mut BindingWorker, key: &SessionKey, dec: SessionDecision| {
        binding.flow.flow_cache.insert(FlowCacheEntry {
            key: key.clone(),
            ingress_ifindex: INGRESS_IF,
            logical_ingress_ifindex: INGRESS_IF,
            descriptor: RewriteDescriptor {
                last_queue_id: None,
                dst_mac: [0; 6],
                src_mac: [0; 6],
                fabric_redirect: false,
                tx_vlan_id: 0,
                ether_type: 0x0800,
                eth_header: [0; 18],
                eth_len: 0,
                rewrite_src_ip: dec.nat.rewrite_src,
                rewrite_dst_ip: None,
                rewrite_src_port: dec.nat.rewrite_src_port,
                rewrite_dst_port: None,
                ip_csum_delta: 0,
                l4_csum_delta: 0,
                egress_ifindex: 12,
                tx_ifindex: 12,
                target_binding_index: None,
                input_filter_log: None,
                input_filter_counters: crate::filter::CachedFilterCounters::default(),
                tx_selection: CachedTxSelectionDescriptor::default(),
                nat64: false,
                nptv6: false,
                apply_nat_on_fabric: false,
            },
            decision: dec,
            metadata: metadata_19047(false),
            stamp: FlowCacheStamp {
                config_generation: 1,
                fib_generation: 1,
                owner_rg_id: 1,
                owner_rg_epoch: 0,
                owner_rg_lease_until: 0,
            },
            policy_deny: None,
            deny_expires_at_secs: 0,
            cluster_terminal_source_ifindex: 0,
            cluster_terminal_stamp_owner_rg: 0,
            observed_bytes: 0,
            last_used_epoch: 0,
            fwd_group_decision: 0,
            neighbor_mac_epoch: 0,
            neighbor_shard: crate::afxdp::flow_cache::NEIGHBOR_SHARD_NONE,
            fabric_established: false,
            dest_owner_memo: Default::default(),
            backing_install_epoch: crate::session::PROBE_ANY_INCARNATION,
            backing_handle_hint: std::cell::Cell::new(u32::MAX),
            backing_fwd_handle_hint: std::cell::Cell::new(u32::MAX),
        });
    };
    let hits = |binding: &mut BindingWorker,
                key: &SessionKey,
                rg_epochs: &[AtomicU32; crate::afxdp::flow_cache::MAX_RG_EPOCHS]| {
        binding
            .flow
            .flow_cache
            .lookup(
                key,
                FlowCacheLookup {
                    ingress_ifindex: INGRESS_IF,
                    logical_ingress_ifindex: INGRESS_IF,
                    config_generation: 1,
                    fib_generation: 1,
                },
                0,
                rg_epochs,
            )
            .is_some()
    };

    seed_cache(&mut binding, &fwd, decision_19047(nat));
    seed_cache(&mut binding, &wire, decision_19047(nat));
    seed_cache(&mut binding, &rev, decision_19047(nat));
    seed_cache(
        &mut binding,
        &control,
        decision_19047(NatDecision::default()),
    );
    assert!(hits(&mut binding, &fwd, &w.rg_epochs), "FIXTURE: fwd hits");
    assert!(
        hits(&mut binding, &wire, &w.rg_epochs),
        "FIXTURE: wire hits"
    );
    assert!(hits(&mut binding, &rev, &w.rg_epochs), "FIXTURE: rev hits");
    assert!(
        hits(&mut binding, &control, &w.rg_epochs),
        "FIXTURE: control hits"
    );

    let close = {
        let mut producer = SessionTable::new();
        producer.emit_close_delta_with_origin(
            fwd.clone(),
            decision_19047(nat),
            metadata_19047(false),
            SessionOrigin::ForwardFlow,
            false,
            old_id,
        );
        producer.drain_deltas(1).pop().expect("FIXTURE: close")
    };

    let by_id: BTreeMap<u32, Arc<crate::afxdp::WorkerCommandQueue>> =
        [(0u32, w.own_queue.clone()), (1u32, w.peer_queue.clone())]
            .into_iter()
            .collect();
    let peers = vec![w.peer_queue.clone()];
    let runtime = w.runtime.reader();
    super::flush_session_deltas_loop(
        &mut w.table,
        std::slice::from_mut(&mut binding),
        SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        &w.shared_sessions,
        &w.shared_nat,
        &w.shared_wire,
        &w.indexes,
        &w.recent,
        &peers,
        &by_id,
        &w.event_stream,
        &w.forwarding,
        &runtime,
        &mut w.wedged,
        &mut false,
        &mut None,
        0,
        0,
        &[close],
    );

    assert_eq!(w.table.session_id_for(&fwd), 0, "local fwd retired");
    assert_eq!(w.table.session_id_for(&rev), 0, "local rev retired");
    assert!(
        !hits(&mut binding, &fwd, &w.rg_epochs),
        "#19047 (Seat 3 F2): fwd flow-cache slot must be evicted by flush_session_deltas_loop"
    );
    assert!(
        !hits(&mut binding, &wire, &w.rg_epochs),
        "#19047 (Seat 3 F2): forward-wire flow-cache slot must be evicted by flush_session_deltas_loop"
    );
    assert!(
        !hits(&mut binding, &rev, &w.rg_epochs),
        "#19047 (Seat 3 F2): rev flow-cache slot must be evicted by flush_session_deltas_loop"
    );
    assert!(
        hits(&mut binding, &control, &w.rg_epochs),
        "#19047 (Seat 3 F2): unrelated control flow-cache slot must stay live"
    );
}
