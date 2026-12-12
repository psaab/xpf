// #19026 (Part 1): a requeued Close whose tuple install permit is not
// available must not starve the worker's RX poll.
//
// `run_session_housekeeping` returns `true` ("skip the rest of this tick")
// when a Close delta cannot take its tuple install permits; the worker loop
// then `continue`s BEFORE `poll_binding` (worker/loop_body/mod.rs). The
// heartbeat is stored before housekeeping, so a worker whose requeued Close
// never gets its permit stays "healthy" to the liveness watchdog while it
// polls no RX at all and black-holes every flow it serves. These cells drive
// the production housekeeping fn tick by tick with the permit held by
// another holder and assert forward progress (some ticks poll RX), that the
// Close is retained while it waits, and that it completes exactly once once
// the permit returns.

use super::*;
use crate::nat::NatDecision;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::AtomicU32;

fn key_19026(src_port: u16) -> SessionKey {
    SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 63, 106)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(172, 16, 80, 211)),
        src_port,
        dst_port: 443,
        discriminator: Default::default(),
        routing_domain: 0,
    }
}

fn decision_19026() -> SessionDecision {
    SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 12,
            tx_ifindex: 12,
            tunnel_endpoint_id: 0,
            next_hop: Some(IpAddr::V4(Ipv4Addr::new(172, 16, 80, 1))),
            neighbor_mac: Some([0, 1, 2, 3, 4, 5]),
            src_mac: Some([6, 7, 8, 9, 10, 11]),
            tx_vlan_id: 0,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 0,
            outer_egress_ifindex: 0,
        },
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    }
}

fn metadata_19026() -> SessionMetadata {
    SessionMetadata {
        peer_egress_ifindex: None,
        forward_wire_alias_origin: false,
        ingress_zone: 1,
        egress_zone: 2,
        ingress_zone_check: 0,
        egress_zone_check: 0,
        ingress_ifindex: 0,
        ingress_vlan_id: 0,
        forward_ingress_vlan_id: None,
        owner_rg_id: 1,
        fabric_ingress: false,
        is_reverse: false,
        nat64_reverse: None,
        log_session_init: false,
        log_session_close: false,
        policy_id: 0,
        inactivity_timeout_ns: None,
        policy_counter_idx: 0,
        policy_counter: None,
        nat_scope_ifindex: None,
    }
}

/// The production housekeeping fn with the smallest worker around it: no
/// bindings, no HA groups, no BPF maps (`-1` fds). `flushed` records every
/// delta the loop's flush closure is handed, in order.
struct Harness19026 {
    sessions: SessionTable,
    shared_sessions: Arc<crate::afxdp::ShardedSharedSessions>,
    shared_nat_sessions: Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_forward_wire_sessions: Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_owner_rg_indexes: SharedSessionOwnerRgIndexes,
    runtime: RuntimeViewChannel,
    rg_epochs: [AtomicU32; crate::afxdp::flow_cache::MAX_RG_EPOCHS],
    worker_command_queues: crate::afxdp::types::WorkerCommandQueues,
    pptp_control: crate::session::pptp_control::PptpControlInbox,
    shared_recycles: Vec<(u32, u64)>,
    deferred_expiry_overflow_deltas: Vec<SessionDelta>,
    wedged: bool,
    close_barrier: super::close_barrier::ClosePermitBarrier,
    flushed: Vec<SessionDelta>,
    /// When `Some(n)`, the flush closure models `flush_session_deltas`
    /// losing the close permit race: it requeues what it was handed (as the
    /// production flush does on a busy permit) for its first `n` calls.
    flush_requeues_remaining: Option<u64>,
    flush_calls: u64,
    /// This worker's own command queue (`worker_commands_by_id`).
    own_queue: Arc<crate::afxdp::WorkerCommandQueue>,
}

impl Harness19026 {
    fn new() -> Self {
        Self {
            sessions: SessionTable::new(),
            shared_sessions: std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new()),
            shared_nat_sessions: Arc::new(Mutex::new(FastMap::default())),
            shared_forward_wire_sessions: Arc::new(Mutex::new(FastMap::default())),
            shared_owner_rg_indexes: SharedSessionOwnerRgIndexes::default(),
            runtime: RuntimeViewChannel::default(),
            rg_epochs: std::array::from_fn(|_| AtomicU32::new(0)),
            worker_command_queues: crate::afxdp::types::WorkerCommandQueues::new(
                BTreeMap::new(),
            ),
            pptp_control: crate::session::pptp_control::PptpControlInbox::default(),
            shared_recycles: Vec::new(),
            deferred_expiry_overflow_deltas: Vec::new(),
            wedged: false,
            close_barrier: Default::default(),
            flushed: Vec::new(),
            flush_requeues_remaining: None,
            flush_calls: 0,
            own_queue: Arc::new(crate::afxdp::WorkerCommandQueue::new()),
        }
    }

    fn queue_close(&mut self, key: SessionKey, session_id: u64) {
        self.sessions.emit_close_delta_with_origin(
            key,
            decision_19026(),
            metadata_19026(),
            SessionOrigin::ForwardFlow,
            false,
            session_id,
        );
    }

    /// One worker tick's housekeeping. Returns `true` when the loop would
    /// `continue` BEFORE polling RX (the production skip-tick contract).
    fn tick(&mut self, now_ns: u64) -> bool {
        let flushed = &mut self.flushed;
        let requeues = &mut self.flush_requeues_remaining;
        let calls = &mut self.flush_calls;
        let mut flush_deltas =
            |sessions: &mut SessionTable, _: &mut [BindingWorker], _: &mut bool, deltas: &[SessionDelta]| {
                *calls += 1;
                if let Some(remaining) = requeues.as_mut()
                    && *remaining > 0
                {
                    *remaining -= 1;
                    sessions.requeue_deltas_front(deltas);
                    return;
                }
                flushed.extend(deltas.iter().cloned());
            };
        let mut bindings: Vec<BindingWorker> = Vec::new();
        let binding_lookup = WorkerBindingLookup::default();
        let forwarding = ForwardingState::default();
        let ha_runtime: BTreeMap<i32, HAGroupRuntime> = BTreeMap::new();
        let shared_runtime = self.runtime.reader();
        let peer_worker_commands: Vec<Arc<crate::afxdp::WorkerCommandQueue>> = Vec::new();
        run_session_housekeeping(
            &mut self.sessions,
            &mut bindings,
            &binding_lookup,
            &forwarding,
            &ha_runtime,
            now_ns,
            now_ns / 1_000_000_000,
            &self.rg_epochs,
            SteeringMap::unshared_for_test(-1),
            -1,
            -1,
            0,
            &self.worker_command_queues,
            &self.pptp_control,
            Some(&self.own_queue),
            &peer_worker_commands,
            &self.shared_sessions,
            &self.shared_nat_sessions,
            &self.shared_forward_wire_sessions,
            &self.shared_owner_rg_indexes,
            &shared_runtime,
            &mut self.wedged,
            &mut self.shared_recycles,
            &mut self.deferred_expiry_overflow_deltas,
            &mut self.close_barrier,
            &mut flush_deltas,
        )
    }

    fn tick_with_flush(
        &mut self,
        now_ns: u64,
        flush_deltas: &mut dyn FnMut(
            &mut SessionTable,
            &mut [BindingWorker],
            &mut bool,
            &[SessionDelta],
        ),
    ) -> bool {
        let mut bindings: Vec<BindingWorker> = Vec::new();
        let binding_lookup = WorkerBindingLookup::default();
        let forwarding = ForwardingState::default();
        let ha_runtime: BTreeMap<i32, HAGroupRuntime> = BTreeMap::new();
        let shared_runtime = self.runtime.reader();
        let peer_worker_commands: Vec<Arc<crate::afxdp::WorkerCommandQueue>> = Vec::new();
        run_session_housekeeping(
            &mut self.sessions,
            &mut bindings,
            &binding_lookup,
            &forwarding,
            &ha_runtime,
            now_ns,
            now_ns / 1_000_000_000,
            &self.rg_epochs,
            SteeringMap::unshared_for_test(-1),
            -1,
            -1,
            0,
            &self.worker_command_queues,
            &self.pptp_control,
            Some(&self.own_queue),
            &peer_worker_commands,
            &self.shared_sessions,
            &self.shared_nat_sessions,
            &self.shared_forward_wire_sessions,
            &self.shared_owner_rg_indexes,
            &shared_runtime,
            &mut self.wedged,
            &mut self.shared_recycles,
            &mut self.deferred_expiry_overflow_deltas,
            &mut self.close_barrier,
            flush_deltas,
        )
    }

    fn pending_closes_for(&mut self, key: &SessionKey) -> usize {
        let drained = self.sessions.drain_deltas(4096);
        let count = drained
            .iter()
            .filter(|delta| delta.kind == SessionDeltaKind::Close && delta.key == *key)
            .count();
        self.sessions.requeue_deltas_front(&drained);
        count
    }

    /// Retained anywhere the worker keeps a Close it still owes: the ring,
    /// the deferred overflow suffix, or the parked side slot.
    fn retained_closes_for(&mut self, key: &SessionKey) -> usize {
        let in_ring = self.pending_closes_for(key);
        let elsewhere = self
            .deferred_expiry_overflow_deltas
            .iter()
            .chain(self.close_barrier.parked.iter())
            .filter(|delta| delta.kind == SessionDeltaKind::Close && delta.key == *key)
            .count();
        in_ring + elsewhere
    }

    fn queue_open(&mut self, key: SessionKey) {
        self.sessions.emit_open_delta_with_origin(
            key,
            decision_19026(),
            metadata_19026(),
            SessionOrigin::ForwardFlow,
            false,
        );
    }

    fn flushed_opens(&self) -> usize {
        self.flushed
            .iter()
            .filter(|delta| delta.kind == SessionDeltaKind::Open)
            .count()
    }

    fn flushed_closes_for(&self, key: &SessionKey) -> usize {
        self.flushed
            .iter()
            .filter(|delta| delta.kind == SessionDeltaKind::Close && delta.key == *key)
            .count()
    }
}

/// 100 us per worker tick: ten ticks span one `CLOSE_PERMIT_BARRIER_NS`.
/// The busiest real loop ticks far faster, so this under-counts the ticks a
/// stuck close would starve.
const TICK_NS: u64 = 100_000;
const BASE_NS: u64 = 10_000_000_000;
const BARRIER_TICKS: u64 = super::close_barrier::CLOSE_PERMIT_BARRIER_NS / TICK_NS;
/// Ticks past which every head that has blocked since the run began is
/// parked on any head (cycle 2 parks at the RX bound; 2e7dfd349b parked at
/// 10 ms). A literal so these cells compile unchanged against both heads.
const PARKED_BY_TICKS: u64 = 105;

/// #19026 Part 1: while a requeued Close cannot take its tuple install
/// permit, the worker must keep polling RX. Master returned "skip the tick"
/// on every pass (measured on b57a950e21: 2000 of 2000 ticks skipped), so a
/// permit that never returns starved RX forever while the heartbeat — stored
/// before housekeeping — stayed fresh.
#[test]
fn requeued_close_without_permit_keeps_polling_rx_19026() {
    let mut h = Harness19026::new();
    let stuck = key_19026(19_026);
    h.queue_close(stuck.clone(), 0x1902_6001);

    // Another holder owns the tuple and does not give it back.
    let held = crate::afxdp::bpf_map::global_tuple_gate()
        .try_acquire_installs([stuck.clone()])
        .expect("test holds the stuck tuple's install permit");

    // Two simulated seconds of worker ticks.
    let ticks = 20_000u64;
    let mut rx_polled = 0u64;
    let mut longest_skip_run = 0u64;
    let mut skip_run = 0u64;
    for tick in 0..ticks {
        if h.tick(BASE_NS + tick * TICK_NS) {
            skip_run += 1;
            longest_skip_run = longest_skip_run.max(skip_run);
        } else {
            rx_polled += 1;
            skip_run = 0;
        }
    }
    let still_pending = h.retained_closes_for(&stuck);
    let flushed_while_held = h.flushed_closes_for(&stuck);
    let parked = h.close_barrier.parked.len();
    drop(held);

    assert!(
        rx_polled > 0,
        "#19026: a Close waiting on a tuple permit must not starve RX: \
         {ticks} ticks, {rx_polled} polled RX (longest skip run {longest_skip_run})"
    );
    assert!(
        longest_skip_run <= BARRIER_TICKS,
        "#19026: the RX barrier for one stuck Close is bounded by \
         CLOSE_PERMIT_BARRIER_NS ({BARRIER_TICKS} ticks); the longest run of \
         RX-skipping ticks was {longest_skip_run}"
    );
    assert_eq!(
        rx_polled,
        ticks - longest_skip_run,
        "after the bound every tick polls RX (the barrier does not re-arm \
         while the same episode lasts)"
    );
    assert_eq!(
        flushed_while_held, 0,
        "the Close must not be flushed (its teardown run) without its permit"
    );
    assert_eq!(
        still_pending, 1,
        "the Close must be retained exactly once while its permit is unavailable"
    );
    assert_eq!(parked, 1, "R13 F1: past the bound the Close sits in the side slot");
}

/// #19026 (guard against over-correction): ordinary permit contention that
/// clears inside the bound keeps the #10419/#10512 teardown-before-poll
/// ordering — no RX tick runs before the blocked Close is retired.
#[test]
fn transient_close_contention_keeps_teardown_before_poll_19026() {
    let mut h = Harness19026::new();
    let busy = key_19026(19_029);
    h.queue_close(busy.clone(), 0x1902_6004);
    let held = crate::afxdp::bpf_map::global_tuple_gate()
        .try_acquire_installs([busy.clone()])
        .expect("test holds the tuple's install permit");
    let mut now = BASE_NS;
    // Five ticks = 500 us of contention, inside the 1 ms bound.
    let short = 5u64;
    assert!(
        short * TICK_NS < super::close_barrier::CLOSE_PERMIT_BARRIER_NS,
        "FIXTURE: the contention must clear inside the bound"
    );
    for _ in 0..short {
        assert!(
            h.tick(now),
            "inside the bound a blocked Close still withholds RX (teardown first)"
        );
        now += TICK_NS;
    }
    drop(held);
    assert!(
        !h.tick(now),
        "the permit returned: the Close retires and this same tick polls RX"
    );
    assert_eq!(h.flushed_closes_for(&busy), 1, "retired exactly once");
    assert!(!h.sessions.has_pending_deltas());
    assert!(h.close_barrier.parked.is_empty(), "nothing parked inside the bound");
}

/// #19026 Part 1 (companion): once the permit returns, the retained Close
/// completes exactly once and the queue drains; the bound never drops it.
#[test]
fn requeued_close_completes_once_after_permit_returns_19026() {
    let mut h = Harness19026::new();
    let stuck = key_19026(19_027);
    let unrelated = key_19026(19_028);
    h.queue_close(stuck.clone(), 0x1902_6002);
    h.queue_close(unrelated.clone(), 0x1902_6003);

    let held = crate::afxdp::bpf_map::global_tuple_gate()
        .try_acquire_installs([stuck.clone()])
        .expect("test holds the stuck tuple's install permit");
    let mut now = BASE_NS;
    // Fixed tick counts (never scaled by the bound) so a mutated bound
    // fails an assertion instead of hanging the cell.
    for _ in 0..500 {
        h.tick(now);
        now += TICK_NS;
    }
    assert_eq!(h.flushed_closes_for(&stuck), 0, "no flush without the permit");
    assert_eq!(
        h.flushed_closes_for(&unrelated),
        1,
        "R13 F1: once the stuck Close is parked the Close queued behind it flows"
    );
    drop(held);

    for _ in 0..500 {
        if !h.tick(now) && !h.sessions.has_pending_deltas() {
            break;
        }
        now += TICK_NS;
    }
    assert!(
        !h.sessions.has_pending_deltas(),
        "the retained Close must drain once its permit returns"
    );
    assert_eq!(
        h.flushed_closes_for(&stuck),
        1,
        "#19026: the stuck Close completes exactly once"
    );
    assert_eq!(
        h.flushed_closes_for(&unrelated),
        1,
        "a Close queued behind the stuck one completes exactly once"
    );
}

/// #19026: the second retry site. `drain_and_flush_all_impl` drains, purges
/// (permits free), then flushes; `flush_session_deltas` takes the permits
/// AGAIN and requeues the suffix when one is busy. Master's drain loop then
/// re-drained the same Close immediately, inside ONE housekeeping call — a
/// spin with neither RX nor a heartbeat for as long as the race kept losing.
/// The flush closure here models that losing race for its first 1000 calls.
#[test]
fn flush_side_permit_loss_yields_instead_of_spinning_19026() {
    let mut h = Harness19026::new();
    let key = key_19026(19_030);
    h.queue_close(key.clone(), 0x1902_6005);
    h.flush_requeues_remaining = Some(1_000);

    let skipped = h.tick(BASE_NS);
    assert_eq!(
        h.flush_calls, 1,
        "#19026: one housekeeping call must try the losing flush once and \
         yield, not re-drain it in a loop (calls in one tick: {})",
        h.flush_calls
    );
    assert!(skipped, "a requeued close inside the bound withholds RX");
    assert_eq!(h.pending_closes_for(&key), 1, "the Close is retained");

    // Past the bound the tick polls RX while the flush keeps losing.
    let mut now = BASE_NS;
    let mut rx_polled = 0;
    for _ in 0..40 {
        now += TICK_NS;
        if !h.tick(now) {
            rx_polled += 1;
        }
    }
    assert!(rx_polled > 0, "#19026: a flush-side permit loss must not starve RX");
    h.flush_requeues_remaining = Some(0);
    now += TICK_NS;
    assert!(!h.tick(now), "the race is won: retire and poll RX");
    assert_eq!(h.flushed_closes_for(&key), 1, "retired exactly once");
    assert!(!h.sessions.has_pending_deltas());
}

/// #19026: the bound is per blocked EPISODE. Once a blocked Close retires,
/// the next Close that blocks gets the full teardown-before-poll window
/// again; a barrier that never re-armed would silently drop the #10419
/// ordering for every later contention on this worker.
#[test]
fn barrier_rearms_for_each_blocked_episode_19026() {
    let mut h = Harness19026::new();
    let first = key_19026(19_031);
    let second = key_19026(19_032);
    let gate = crate::afxdp::bpf_map::global_tuple_gate();

    h.queue_close(first.clone(), 0x1902_6006);
    let held = gate.try_acquire_installs([first.clone()]).expect("hold first");
    let mut now = BASE_NS;
    for _ in 0..30 {
        h.tick(now);
        now += TICK_NS;
    }
    drop(held);
    assert!(!h.tick(now), "first episode retires");
    assert_eq!(h.flushed_closes_for(&first), 1);

    now += 10 * super::close_barrier::CLOSE_PERMIT_BARRIER_NS;
    h.queue_close(second.clone(), 0x1902_6007);
    let held = gate.try_acquire_installs([second.clone()]).expect("hold second");
    let held_first_tick = h.tick(now);
    drop(held);
    assert!(
        held_first_tick,
        "#19026: a new blocked episode re-arms the barrier (teardown first)"
    );
}

// ---- #19026 R13 fold cells (F1-F5) and Codex P2 #5 ----

/// R13 F1: a Close stuck past the park bound leaves the FIFO, so every other
/// delta this worker produces keeps flowing (HA sync, RT_FLOW) instead of
/// filling the 4096 ring and latching delta-loss. On b57a950e21..bb9608f1a6 the
/// opens queued behind the stuck Close never flushed and the ring overflowed.
#[test]
fn stuck_close_is_parked_and_later_deltas_flow_19026() {
    let mut h = Harness19026::new();
    let stuck = key_19026(19_040);
    h.queue_close(stuck.clone(), 0x1902_6010);
    let held = crate::afxdp::bpf_map::global_tuple_gate()
        .try_acquire_installs([stuck.clone()])
        .expect("hold the stuck tuple");
    let mut now = BASE_NS;
    for _ in 0..PARKED_BY_TICKS {
        h.tick(now);
        now += TICK_NS;
    }
    assert_eq!(h.close_barrier.parked.len(), 1, "parked past the bound");
    // "RX" now produces 5000 opens across 100 ticks.
    for tick in 0..100u16 {
        for i in 0..50u16 {
            h.queue_open(key_19026(20_000 + tick * 50 + i));
        }
        h.tick(now);
        now += TICK_NS;
    }
    assert_eq!(h.flushed_opens(), 5000, "R13 F1: deltas behind a parked Close flow");
    assert_eq!(h.sessions.delta_drops(), 0, "R13 F1: the ring never overflows");
    assert_eq!(h.flushed_closes_for(&stuck), 0, "the stuck Close waits for its permit");
    assert_eq!(h.retained_closes_for(&stuck), 1, "and is retained exactly once");
    drop(held);
    h.tick(now);
    assert_eq!(h.flushed_closes_for(&stuck), 1, "it retires once the permit returns");
    assert!(h.close_barrier.parked.is_empty());
}

/// A parked Close whose retry loses the FLUSH-side permit race goes back to
/// the side slot. That flush takes the permits again and, finding one busy,
/// requeues the Close at the ring head. Left there, the Close would block the
/// next ring drain and hold RX for a fresh bound on every lost race. The
/// flush closure here loses its first two calls: the parked retries before
/// and after the drains.
#[test]
fn parked_close_that_loses_the_flush_race_is_parked_again_19026() {
    let mut h = Harness19026::new();
    let stuck = key_19026(19_050);
    h.queue_close(stuck.clone(), 0x1902_6050);
    let held = crate::afxdp::bpf_map::global_tuple_gate()
        .try_acquire_installs([stuck.clone()])
        .expect("hold the stuck tuple");
    let mut now = BASE_NS;
    for _ in 0..PARKED_BY_TICKS {
        h.tick(now);
        now += TICK_NS;
    }
    assert_eq!(h.close_barrier.parked.len(), 1, "FIXTURE: parked past the bound");
    drop(held);
    h.flush_requeues_remaining = Some(2);
    let calls_before = h.flush_calls;
    let skipped = h.tick(now);
    // Two attempts, both from the parked slot: the retry before the drains
    // and, since the Codex review of af0ea8415c, the retry after them. Both
    // lose the race and the Close goes back to the slot each time. It is
    // never left in the ring to be re-drained (that would hold RX: below).
    assert_eq!(
        h.flush_calls - calls_before,
        2,
        "two parked retries this tick (before and after the drains), no ring re-drain"
    );
    assert!(!skipped, "a parked Close that lost the flush race does not hold RX");
    assert_eq!(h.close_barrier.parked.len(), 1, "it is back in the side slot");
    assert_eq!(h.pending_closes_for(&stuck), 0, "and not left at the ring head");
    h.flush_requeues_remaining = Some(0);
    now += TICK_NS;
    assert!(!h.tick(now), "the race is won: retire and poll RX");
    assert_eq!(h.flushed_closes_for(&stuck), 1, "retired exactly once");
    assert!(h.close_barrier.parked.is_empty());
}

/// R13 F3: a blocked head is re-tested with one permit try per tick; a
/// blocked tick moves no delta (master drained 256 and requeued them, twice
/// per tick, while the permit was held).
#[test]
fn blocked_tick_moves_no_delta_19026() {
    let mut h = Harness19026::new();
    let stuck = key_19026(19_041);
    h.queue_close(stuck.clone(), 0x1902_6011);
    for i in 0..4000u16 {
        h.queue_open(key_19026(30_000 + i));
    }
    let held = crate::afxdp::bpf_map::global_tuple_gate()
        .try_acquire_installs([stuck.clone()])
        .expect("hold the stuck tuple");
    let mut now = BASE_NS;
    h.tick(now); // discovers the block
    let drained_before = h.sessions.delta_drained_for_test();
    for _ in 0..5 {
        now += TICK_NS;
        assert!(h.tick(now), "inside the RX bound");
    }
    let drained = h.sessions.delta_drained_for_test() - drained_before;
    drop(held);
    assert_eq!(drained, 0, "R13 F3: blocked ticks drained {drained} deltas");
}

/// R13 F2: the post-RX export slice leaves a blocked head to housekeeping
/// instead of re-draining it and `continue`ing past the loop bottom.
#[test]
fn export_slice_leaves_a_blocked_head_to_housekeeping_19026() {
    let mut h = Harness19026::new();
    let stuck = key_19026(19_042);
    h.queue_close(stuck.clone(), 0x1902_6012);
    let held = crate::afxdp::bpf_map::global_tuple_gate()
        .try_acquire_installs([stuck.clone()])
        .expect("hold the stuck tuple");
    let mut now = BASE_NS;
    // Inside the RX bound (past it, cycle 2 parks the head and clears the
    // bit; the export slice then drains freely behind the parked Close).
    for _ in 0..2 {
        h.tick(now);
        now += TICK_NS;
    }
    assert!(h.sessions.close_head_blocked(), "housekeeping marked the head");
    let drained_before = h.sessions.delta_drained_for_test();
    let shared_runtime = h.runtime.reader();
    let export_buffer = ExportBufferState::new();
    let session_export_ack = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let mut worker_export: Option<WorkerExportState> = None;
    let mut echo: Vec<(SessionKey, SessionDecision, SessionMetadata, SessionOrigin)> = Vec::new();
    let mut flushes = 0;
    let mut flush =
        |_: &mut SessionTable, _: &mut [BindingWorker], _: &mut bool, _: &[SessionDelta]| {
            flushes += 1;
        };
    let (skip_tick, _) = run_export_slice(
        &mut h.sessions,
        &mut Vec::new(),
        &WorkerBindingLookup::default(),
        &ForwardingState::default(),
        &mut worker_export,
        Vec::new(),
        Vec::new(),
        None,
        &export_buffer,
        &mut echo,
        &mut h.shared_recycles,
        &shared_runtime,
        &h.shared_sessions,
        &h.shared_owner_rg_indexes,
        &session_export_ack,
        0,
        &mut flush,
        &mut h.wedged,
    );
    drop(held);
    assert!(!skip_tick, "R13 F2: the export slice must not skip the rest of the tick");
    assert_eq!(flushes, 0);
    assert_eq!(h.sessions.delta_drained_for_test(), drained_before, "no re-drain");
}

/// R13 F2, the loss-resync twin of the cell above. While housekeeping holds a
/// blocked head, `run_delta_recovery` leaves an armed delta-loss latch for a
/// later tick. Without the peek it consumed the latch, re-drained the blocked
/// ring, failed, re-armed the latch and skipped the rest of the tick, on every
/// tick of the block.
///
/// This pins the gate's CODE, not a loop property (#19063, R21 F1): the loop
/// never runs delta recovery after a held tick, and a tick that polls RX
/// clears the head bit, so in production the gate is defensive only. The
/// production order is pinned by
/// `blocked_drain_first_keeps_the_owed_resume_slot_19063` (loop_body/tests.rs).
#[test]
fn delta_recovery_leaves_a_blocked_head_to_housekeeping_19026() {
    let mut h = Harness19026::new();
    let stuck = key_19026(19_051);
    h.queue_close(stuck.clone(), 0x1902_6051);
    let held = crate::afxdp::bpf_map::global_tuple_gate()
        .try_acquire_installs([stuck.clone()])
        .expect("hold the stuck tuple");
    let mut now = BASE_NS;
    // Inside the RX bound, as in the export-slice cell.
    for _ in 0..2 {
        h.tick(now);
        now += TICK_NS;
    }
    assert!(h.sessions.close_head_blocked(), "housekeeping marked the head");
    h.sessions.set_delta_loss();
    let drained_before = h.sessions.delta_drained_for_test();
    let shared_runtime = h.runtime.reader();
    let mut flushes = 0;
    let mut flush =
        |_: &mut SessionTable, _: &mut [BindingWorker], _: &mut bool, _: &[SessionDelta]| {
            flushes += 1;
        };
    let mut last_delete_drop_epoch = 0u64;
    let mut delete_drop_sweep = crate::afxdp::session_glue::DeleteDropSweep::default();
    let mut install_table_purge = crate::afxdp::session_glue::InstallTablePurge::default();
    let skip_tick = run_delta_recovery(
        &mut h.sessions,
        &mut Vec::new(),
        &WorkerBindingLookup::default(),
        &ForwardingState::default(),
        0,
        0,
        now,
        -1,
        -1,
        &[],
        true,
        SteeringMap::unshared_for_test(-1),
        &h.shared_sessions,
        &h.shared_nat_sessions,
        &h.shared_forward_wire_sessions,
        &h.shared_owner_rg_indexes,
        &mut last_delete_drop_epoch,
        &mut delete_drop_sweep,
        &mut install_table_purge,
        &mut h.shared_recycles,
        &shared_runtime,
        &mut h.wedged,
        &mut flush,
    );
    let drained = h.sessions.delta_drained_for_test() - drained_before;
    let latch_still_armed = h.sessions.take_delta_loss();
    drop(held);
    assert!(!skip_tick, "R13 F2: the loss-resync slice must not skip the rest of the tick");
    assert_eq!(flushes, 0);
    assert_eq!(drained, 0, "no re-drain of the blocked ring");
    assert!(
        latch_still_armed,
        "the resync stays armed for the tick after housekeeping parks or retires the head"
    );
}

/// Codex R15 P1#4 (cycle 2): while RX polled with the Close blocked, a
/// packet re-materialized a same-id local row, and an `UpsertSynced` of a
/// REPLACEMENT incarnation is queued for this worker. When the old Close
/// retires, the replacement must survive the command drain. 2e7dfd349b's
/// zombie retirement appended a bare `DeleteSynced(key)` behind the queued
/// upsert, so the drain installed the replacement and then deleted it.
#[test]
fn close_drain_preserves_a_queued_replacement_19026() {
    let mut h = Harness19026::new();
    let key = key_19026(19_043);
    let old_id = 0x1902_6013;
    let new_id = 0x1902_6913;
    h.queue_close(key.clone(), old_id);
    let held = crate::afxdp::bpf_map::global_tuple_gate()
        .try_acquire_installs([key.clone()])
        .expect("hold the tuple");
    let mut now = BASE_NS;
    for _ in 0..PARKED_BY_TICKS {
        h.tick(now);
        now += TICK_NS;
    }
    let install = |id: u64, origin: SessionOrigin, at: u64| crate::session::SessionInstall {
        key: key.clone(),
        decision: decision_19026(),
        metadata: metadata_19026(),
        source_nat_static: None,
        origin,
        now_ns: at,
        protocol: PROTO_TCP,
        tcp_flags: crate::tcp_flags::TCP_ACK,
        generation: 0,
        session_id: id,
        tcp_close_class: 0,
        tcp_handshake_state: 0,
        persistent_lease_hold: None,
        fwd_packets: 0,
        rev_packets: 0,
    };
    // The re-materialized replica of the closing session (same id) ...
    assert!(h.sessions.upsert_synced_with_origin(
        install(old_id, SessionOrigin::SharedMaterialize, now),
        true
    ));
    // ... and a replacement incarnation already queued for this worker.
    let req = crate::SessionSyncRequest {
        operation: "upsert".to_string(),
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: "10.0.63.106".to_string(),
        dst_ip: "172.16.80.211".to_string(),
        src_port: key.src_port,
        dst_port: key.dst_port,
        owner_rg_id: 1,
        session_id: new_id,
        ..crate::SessionSyncRequest::default()
    };
    let mut replacement = crate::server::helpers::build_synced_session_entry(
        &req,
        &rustc_hash::FxHashMap::default(),
        0,
    )
    .expect("FIXTURE: replacement entry");
    replacement.key = key.clone();
    replacement.decision = decision_19026();
    replacement.metadata = metadata_19026();
    replacement.origin = SessionOrigin::WorkerLocalImport;
    replacement.session_id = new_id;
    h.own_queue
        .lock()
        .expect("own queue")
        .push_back(WorkerCommand::UpsertSynced(replacement));
    drop(held);
    for _ in 0..3 {
        h.tick(now);
        now += TICK_NS;
    }
    assert_eq!(h.flushed_closes_for(&key), 1, "FIXTURE: the old Close retired");
    crate::afxdp::session_glue::apply_worker_commands(
        &h.own_queue,
        &mut h.sessions,
        SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        &ForwardingState::default(),
        &BTreeMap::new(),
        &Arc::new(ShardedNeighborMap::new()),
        0,
        &mut VecDeque::new(),
    );
    assert_eq!(
        h.sessions.session_id_for(&key),
        new_id,
        "#19026 Codex R15 P1#4: the queued replacement must survive the old Close's retirement"
    );
}

/// R13 F5 (cycle-2 form): a Close that blocks after a tick polled RX gets its
/// own teardown-before-poll window, even right after an earlier Close was
/// parked (master/bb9608f1a6 let it inherit the first's expired episode and
/// poll RX at once).
#[test]
fn chained_blocked_closes_each_get_their_own_window_19026() {
    let mut h = Harness19026::new();
    let first = key_19026(19_045);
    let second = key_19026(19_046);
    let gate = crate::afxdp::bpf_map::global_tuple_gate();
    h.queue_close(first.clone(), 0x1902_6014);
    let hold_first = gate.try_acquire_installs([first.clone()]).expect("hold first");
    let mut now = BASE_NS;
    for _ in 0..PARKED_BY_TICKS {
        h.tick(now);
        now += TICK_NS;
    }
    assert_eq!(h.close_barrier.parked.len(), 1, "FIXTURE: the first Close parked");
    assert!(!h.tick(now), "FIXTURE: this tick polls RX");
    now += TICK_NS;
    h.queue_close(second.clone(), 0x1902_6015);
    let hold_second = gate.try_acquire_installs([second.clone()]).expect("hold second");
    assert!(
        h.tick(now),
        "#19026 R13 F5: the second blocked Close starts its own RX window"
    );
    drop(hold_first);
    drop(hold_second);
}

/// R13 N1 (cycle 2): ONE RX bound per run of held ticks, whichever Closes
/// block in it. Five Closes, each blocked 0.9 ms and freed in order, kept
/// 2e7dfd349b skipping RX for ~49 consecutive ticks (each Close opened a
/// fresh window) with no log line.
#[test]
fn back_to_back_short_blocks_share_one_rx_bound_19026() {
    let mut h = Harness19026::new();
    let gate = crate::afxdp::bpf_map::global_tuple_gate();
    let keys: Vec<SessionKey> = (0..5u16).map(|i| key_19026(19_060 + i)).collect();
    let mut holds = Vec::new();
    for (i, key) in keys.iter().enumerate() {
        h.queue_close(key.clone(), 0x1902_6060 + i as u64);
        holds.push(Some(gate.try_acquire_installs([key.clone()]).expect("hold")));
    }
    let mut now = BASE_NS;
    let mut run = 0u64;
    let mut longest = 0u64;
    for tick in 0..80u64 {
        // Close i's holder lets go 0.9 ms after Close i-1's did.
        for (i, hold) in holds.iter_mut().enumerate() {
            if tick == 9 * (i as u64 + 1) {
                hold.take();
            }
        }
        if h.tick(now) {
            run += 1;
            longest = longest.max(run);
        } else {
            run = 0;
        }
        now += TICK_NS;
    }
    holds.clear();
    for _ in 0..3 {
        h.tick(now);
        now += TICK_NS;
    }
    assert!(
        longest <= BARRIER_TICKS,
        "#19026 R13 N1: back-to-back blocked Closes withheld RX for {longest} consecutive \
         ticks; the bound is {BARRIER_TICKS} per run"
    );
    for key in &keys {
        assert_eq!(h.flushed_closes_for(key), 1, "every Close retires exactly once");
    }
}

/// R13 R1(b) (cycle 2): when the RX bound expires, the Closes queued BEHIND the
/// blocked one (their permits are free) retire before the first tick that
/// polls RX, so only the blocked tuple is exposed to RX (#10419). On
/// 2e7dfd349b they waited behind it while RX polled until the 10 ms park.
#[test]
fn closes_behind_a_blocked_head_retire_before_rx_polls_19026() {
    let mut h = Harness19026::new();
    let stuck = key_19026(19_070);
    let behind = key_19026(19_071);
    h.queue_close(stuck.clone(), 0x1902_6070);
    h.queue_close(behind.clone(), 0x1902_6071);
    let held = crate::afxdp::bpf_map::global_tuple_gate()
        .try_acquire_installs([stuck.clone()])
        .expect("hold the stuck tuple");
    let mut now = BASE_NS;
    let mut first_rx_tick = None;
    for tick in 0..PARKED_BY_TICKS {
        if !h.tick(now) {
            first_rx_tick = Some(tick);
            break;
        }
        now += TICK_NS;
    }
    let behind_flushed = h.flushed_closes_for(&behind);
    drop(held);
    assert!(first_rx_tick.is_some(), "FIXTURE: RX polls within the bound");
    assert_eq!(
        behind_flushed, 1,
        "#19026 R13 R1(b): the free Close behind the blocked one must retire before RX polls"
    );
}

/// The same with TWO blocked Closes in the ring, each with a free Close
/// behind it. Past the bound, the drain parks the first blocked Close and
/// keeps going, parks the second and keeps going, so both free Closes retire
/// before RX polls. The final ring drain after the overflow suffix (Codex
/// review of bbe57884f2, P2#3) covers only ONE more stop, so it cannot stand
/// in for "keep draining after a park".
#[test]
fn closes_behind_two_blocked_heads_retire_before_rx_polls_19026() {
    let mut h = Harness19026::new();
    let stuck = [key_19026(19_072), key_19026(19_074)];
    let behind = [key_19026(19_073), key_19026(19_075)];
    h.queue_close(stuck[0].clone(), 0x1902_6072);
    h.queue_close(behind[0].clone(), 0x1902_6073);
    h.queue_close(stuck[1].clone(), 0x1902_6074);
    h.queue_close(behind[1].clone(), 0x1902_6075);
    let held = crate::afxdp::bpf_map::global_tuple_gate()
        .try_acquire_installs([stuck[0].clone(), stuck[1].clone()])
        .expect("hold both stuck tuples");
    let mut now = BASE_NS;
    let mut first_rx_tick = None;
    for tick in 0..PARKED_BY_TICKS {
        if !h.tick(now) {
            first_rx_tick = Some(tick);
            break;
        }
        now += TICK_NS;
    }
    let behind_flushed = [h.flushed_closes_for(&behind[0]), h.flushed_closes_for(&behind[1])];
    let parked = h.close_barrier.parked.len();
    drop(held);
    assert!(first_rx_tick.is_some(), "FIXTURE: RX polls within the bound");
    assert_eq!(parked, 2, "both blocked Closes are parked");
    assert_eq!(
        behind_flushed,
        [1, 1],
        "#19026 R13 R1(b): every free Close behind a blocked one retires before RX polls"
    );
}

/// Codex R15 P1#3 / R13 N2 (cycle 2): a deferred overflow Close must not
/// overtake an OLDER Open of its own session still queued in the ring behind
/// a blocked head. 2e7dfd349b retried the deferred suffix before the ring and
/// emitted [Close(X), Open(X)].
#[test]
fn overflow_close_never_overtakes_its_own_older_open_19026() {
    let mut h = Harness19026::new();
    let stuck = key_19026(19_081);
    let key = key_19026(19_082);
    h.queue_close(stuck.clone(), 0x1902_6081);
    h.queue_open(key.clone());
    for p in 20_000..24_094u16 {
        h.queue_open(key_19026(p));
    }
    assert_eq!(h.sessions.pending_delta_count(), 4096, "FIXTURE: the ring is full");
    let mut overflow = Harness19026::new();
    overflow.queue_close(key.clone(), 0x1902_6082);
    h.deferred_expiry_overflow_deltas
        .push(overflow.sessions.pop_front_delta().expect("overflow close"));
    let held = crate::afxdp::bpf_map::global_tuple_gate()
        .try_acquire_installs([stuck.clone()])
        .expect("hold the head");
    let mut now = BASE_NS;
    h.tick(now);
    drop(held);
    for _ in 0..PARKED_BY_TICKS {
        now += TICK_NS;
        h.tick(now);
    }
    let order: Vec<bool> = h
        .flushed
        .iter()
        .filter(|d| d.key == key)
        .map(|d| d.kind == SessionDeltaKind::Close)
        .collect();
    assert_eq!(
        order,
        vec![false, true],
        "#19026 Codex R15 P1#3: Open(X) must precede its own overflow Close(X)"
    );
}

/// Codex P2 #5: an overflow Close deferred by an earlier tick, blocked past
/// the bound, is parked and retried first on every tick, so once its permit
/// frees it flushes before newer ring events (RX-era opens) that housekeeping
/// drains. (The post-RX export slice may drain such a newer delta first:
/// different sessions carry no order; see the session README.)
#[test]
fn deferred_overflow_close_precedes_newer_ring_events_19026() {
    let mut h = Harness19026::new();
    let old = key_19026(19_047);
    let newer = key_19026(19_048);
    let mut close = None;
    h.sessions.emit_close_delta_with_origin(
        old.clone(),
        decision_19026(),
        metadata_19026(),
        SessionOrigin::ForwardFlow,
        false,
        0x1902_6016,
    );
    if let Some(delta) = h.sessions.pop_front_delta() {
        close = Some(delta);
    }
    h.deferred_expiry_overflow_deltas.push(close.expect("FIXTURE: overflow close"));
    let held = crate::afxdp::bpf_map::global_tuple_gate()
        .try_acquire_installs([old.clone()])
        .expect("hold the overflow close's tuple");
    let mut now = BASE_NS;
    for _ in 0..(BARRIER_TICKS + 2) {
        h.tick(now);
        now += TICK_NS;
    }
    h.queue_open(newer.clone()); // produced by RX after the bound
    drop(held);
    h.tick(now);
    let order: Vec<_> = h
        .flushed
        .iter()
        .map(|d| (d.kind == SessionDeltaKind::Close, d.key.clone()))
        .collect();
    assert_eq!(
        order,
        vec![(true, old), (false, newer)],
        "#19026 Codex P2 #5: the older overflow Close flushes before the newer open"
    );
}

// ---- R13 F6: the diagnostic's pure pieces ----

#[test]
fn barrier_warn_throttle_is_one_line_per_interval_19026() {
    use super::close_barrier::{CLOSE_PERMIT_BARRIER_WARN_INTERVAL_NS as I, close_barrier_warn_due};
    assert!(close_barrier_warn_due(0, 5), "never emitted: due");
    assert!(!close_barrier_warn_due(1_000, 1_000 + I - 1), "inside the interval: suppressed");
    assert!(close_barrier_warn_due(1_000, 1_000 + I), "at the interval: due");
}

#[test]
fn barrier_line_names_the_tuple_and_the_holder_class_19026() {
    let key = key_19026(19_049);
    let gate = crate::afxdp::bpf_map::global_tuple_gate();
    let held = gate.try_acquire_installs([key.clone()]).expect("hold");
    let mut h = Harness19026::new();
    h.queue_close(key.clone(), 0x1902_6017);
    let delta = h.sessions.front_pending_delta().expect("queued close").clone();
    let [fwd, rev] = crate::afxdp::session_delta::close_install_keys(&delta);
    let line = super::close_barrier::format_close_barrier_line(
        3,
        "waiting",
        2_500_000,
        &delta,
        gate.probe(&fwd),
        gate.probe(&rev),
        7,
        4,
    );
    drop(held);
    for needle in [
        "w3: #19026 session close waiting 2500 us",
        "10.0.63.106:19049 -> 172.16.80.211:443",
        "id=0x19026017",
        "state: \"publishing\"",
        "installs: 1",
        "queued=7",
        "since last line: 4",
    ] {
        assert!(line.contains(needle), "missing {needle:?} in {line}");
    }
}

// ---- #19026 Codex review of af0ea8415c: the cost of ONE parking pass ----

/// Drive `h` until its first post-bound pass, then up to `max_ticks` more
/// passes. Returns, per pass, the ring deltas drained and whether the pass
/// skipped RX.
fn parking_passes(h: &mut Harness19026, max_ticks: u64, done: &dyn Fn(&mut Harness19026) -> bool) -> Vec<(u64, bool)> {
    let mut now = BASE_NS;
    assert!(h.tick(now), "FIXTURE: the first blocked tick holds RX");
    now += super::close_barrier::CLOSE_PERMIT_BARRIER_NS;
    let mut passes = Vec::new();
    for _ in 0..max_ticks {
        let before = h.sessions.delta_drained_for_test();
        let skipped = h.tick(now);
        passes.push((h.sessions.delta_drained_for_test() - before, skipped));
        now += TICK_NS;
        if done(h) {
            break;
        }
    }
    passes
}

/// One parking pass is bounded by one ring's worth of re-drain
/// (`CLOSE_PARK_PASS_BUDGET`), not by the number of blocked Closes. Here
/// blocked Closes alternate with free ones, so every park re-drains a batch.
/// At af0ea8415c one pass re-drained about 255 deltas per blocked Close, so
/// 2,048 of them took about half a million drains in ONE pass. Now every pass
/// stays within budget plus one ring, RX polls every pass, and the run
/// carries over, so later passes park at once without a fresh hold.
#[test]
fn one_parking_pass_is_bounded_with_interleaved_blocked_closes_19026() {
    let mut h = Harness19026::new();
    let blocked: Vec<SessionKey> = (0..2048u16).map(|i| key_19026(40_000 + i)).collect();
    for (i, key) in blocked.iter().enumerate() {
        h.queue_close(key.clone(), 0x1902_7000 + i as u64);
        h.queue_close(key_19026(44_100 + i as u16), 0x1902_9000 + i as u64);
    }
    let held = crate::afxdp::bpf_map::global_tuple_gate()
        .try_acquire_installs(blocked.clone())
        .expect("hold every blocked tuple");
    let passes = parking_passes(&mut h, 400, &|h| h.close_barrier.parked.len() == 2048);
    let parked = h.close_barrier.parked.len();
    let free_flushed = (0..2048u16)
        .filter(|i| h.flushed_closes_for(&key_19026(44_100 + i)) == 1)
        .count();
    drop(held);
    let bound = (super::close_barrier::CLOSE_PARK_PASS_BUDGET
        + crate::session::MAX_SESSION_DELTAS
        + 256) as u64;
    for (pass, (drained, skipped)) in passes.iter().enumerate() {
        assert!(
            *drained <= bound,
            "Codex (af0ea8415c): pass {pass} drained {drained} deltas, over {bound}"
        );
        assert!(!skipped, "pass {pass}: past the bound every pass polls RX (the run carries over)");
    }
    assert_eq!(parked, 2048, "every blocked Close is parked in the end");
    assert_eq!(free_flushed, 2048, "every free Close retired");
}

/// Dense blocked Closes (no free delta between them) park with one permit
/// try each: a newly exposed blocked head is marked, so it is not re-drained.
#[test]
fn dense_blocked_closes_park_without_redraining_19026() {
    let mut h = Harness19026::new();
    let blocked: Vec<SessionKey> = (0..4096u16).map(|i| key_19026(48_000 + i)).collect();
    for (i, key) in blocked.iter().enumerate() {
        h.queue_close(key.clone(), 0x1902_b000 + i as u64);
    }
    let held = crate::afxdp::bpf_map::global_tuple_gate()
        .try_acquire_installs(blocked.clone())
        .expect("hold every blocked tuple");
    let passes = parking_passes(&mut h, 8, &|h| h.close_barrier.parked.len() == 4096);
    let parked = h.close_barrier.parked.len();
    drop(held);
    let drained: u64 = passes.iter().map(|(d, _)| d).sum();
    assert_eq!(parked, 4096, "every blocked Close is parked within a few passes");
    assert!(
        drained <= 2 * 256,
        "dense blocked heads cost one permit try each, not a re-drain: {drained} drains"
    );
    assert!(passes.iter().all(|(_, skipped)| !skipped), "RX polls every pass");
}

/// Blocked Closes in the deferred #10309 overflow suffix: each park copies
/// the rest of the suffix, so one pass parks only as many as its budget
/// covers, and the rest wait for later passes (RX polls in between).
#[test]
fn overflow_parking_is_bounded_per_pass_19026() {
    let mut h = Harness19026::new();
    let blocked: Vec<SessionKey> = (0..1024u16).map(|i| key_19026(53_000 + i)).collect();
    let mut producer = SessionTable::new();
    for (i, key) in blocked.iter().enumerate() {
        producer.emit_close_delta_with_origin(
            key.clone(),
            decision_19026(),
            metadata_19026(),
            SessionOrigin::ForwardFlow,
            false,
            0x1902_d000 + i as u64,
        );
    }
    h.deferred_expiry_overflow_deltas = producer.drain_deltas(4096);
    assert_eq!(h.deferred_expiry_overflow_deltas.len(), 1024, "FIXTURE: overflow suffix");
    let held = crate::afxdp::bpf_map::global_tuple_gate()
        .try_acquire_installs(blocked.clone())
        .expect("hold every blocked tuple");
    let mut now = BASE_NS;
    assert!(h.tick(now), "FIXTURE: the first blocked tick holds RX");
    now += super::close_barrier::CLOSE_PERMIT_BARRIER_NS;
    let mut parks_per_pass = Vec::new();
    for _ in 0..2000 {
        let before = h.close_barrier.parked.len();
        assert!(!h.tick(now), "past the bound every pass polls RX");
        parks_per_pass.push(h.close_barrier.parked.len() - before);
        now += TICK_NS;
        if h.close_barrier.parked.len() == 1024 {
            break;
        }
    }
    drop(held);
    assert_eq!(h.close_barrier.parked.len(), 1024, "every blocked overflow Close parks in the end");
    assert!(
        parks_per_pass[0] < 1024,
        "Codex (af0ea8415c): one pass must not copy a 1,024-delta suffix 1,024 times"
    );
}

/// Codex review of af0ea8415c (passing control, kept as a cell): a
/// cancellation record cancels only the exact key and session id, and a
/// record taken while nothing is parked cannot cancel a later obligation.
#[test]
fn parked_close_cancellations_are_scoped_and_consumed_19026() {
    let mut h = Harness19026::new();
    let a = key_19026(19_083);
    h.queue_close(a.clone(), 101);
    let delta = h.sessions.drain_deltas(1).pop().unwrap();
    h.close_barrier.parked.push(delta.clone());
    // A stale id and a different full key must both leave A alone.
    assert!(!h.sessions.cancel_pending_close(&a, 100));
    let mut scope = a.clone();
    scope.routing_domain += 1;
    assert!(!h.sessions.cancel_pending_close(&scope, 101));
    let held = crate::afxdp::bpf_map::global_tuple_gate()
        .try_acquire_installs([a.clone()]).unwrap();
    h.tick(BASE_NS);
    assert_eq!(h.close_barrier.parked.len(), 1);
    assert!(h.sessions.take_parked_close_cancellations().is_empty());
    assert!(!h.sessions.cancel_pending_close(&a, 101));
    h.tick(BASE_NS + TICK_NS);
    assert!(h.close_barrier.parked.is_empty());
    assert!(h.sessions.take_parked_close_cancellations().is_empty());
    // Even a matching-id stale record is consumed when there is no parked row.
    assert!(!h.sessions.cancel_pending_close(&a, 101));
    h.tick(BASE_NS + 2*TICK_NS);
    h.close_barrier.parked.push(delta);
    h.tick(BASE_NS + 3*TICK_NS);
    assert_eq!(h.close_barrier.parked.len(), 1, "stale record cannot cancel a later obligation");
    drop(held);
    h.tick(BASE_NS + 4*TICK_NS);
    assert_eq!(h.flushed_closes_for(&a), 1);
}

// ---- R14 review of 661d9cb6ba (delta af0ea8415c..661d9cb6ba) ----

/// R14 (661d9cb6ba): `drain_ring_bounded` now returns `false` when the pass
/// parking budget runs out with the ring still non-empty. The caller reads
/// `false` as "ring drained" and runs the #10309 overflow suffix next, so an
/// overflow Close(X) flushes AHEAD of its own older Open(X) still in the ring
/// -- the Codex R15 P1#3 / R13 N2 order that
/// `overflow_close_never_overtakes_its_own_older_open_19026` pins with ONE
/// blocked head (under budget). Here 32 interleaved blocked heads (about 256
/// re-drained deltas per park, so the budget runs out after about 16 parks)
/// sit ahead of Open(X). At af0ea8415c the drain parks all 32 and retires
/// Open(X) before the suffix: [Open, Close].
#[test]
fn budget_exit_never_lets_an_overflow_close_overtake_its_older_open_19026() {
    let mut h = Harness19026::new();
    let blocked: Vec<SessionKey> = (0..32u16).map(|i| key_19026(56_000 + i)).collect();
    for (i, key) in blocked.iter().enumerate() {
        h.queue_close(key.clone(), 0x1902_e000 + i as u64);
        h.queue_open(key_19026(57_000 + i as u16));
    }
    let x = key_19026(19_090);
    h.queue_open(x.clone());
    let mut p = 58_000u16;
    while h.sessions.pending_delta_count() < 4096 {
        h.queue_open(key_19026(p));
        p += 1;
    }
    assert_eq!(h.sessions.pending_delta_count(), 4096, "FIXTURE: the ring is full");
    let mut producer = SessionTable::new();
    producer.emit_close_delta_with_origin(
        x.clone(),
        decision_19026(),
        metadata_19026(),
        SessionOrigin::ForwardFlow,
        false,
        0x1902_e090,
    );
    h.deferred_expiry_overflow_deltas
        .push(producer.pop_front_delta().expect("FIXTURE: overflow close"));
    let held = crate::afxdp::bpf_map::global_tuple_gate()
        .try_acquire_installs(blocked.clone())
        .expect("hold every blocked tuple");
    let mut now = BASE_NS;
    assert!(h.tick(now), "FIXTURE: the first blocked tick holds RX");
    now += super::close_barrier::CLOSE_PERMIT_BARRIER_NS;
    let mut first_pass_open_x = None;
    for i in 0..64 {
        h.tick(now);
        if i == 0 {
            first_pass_open_x = Some(
                h.flushed
                    .iter()
                    .any(|d| d.key == x && d.kind == SessionDeltaKind::Open),
            );
        }
        now += TICK_NS;
    }
    drop(held);
    for _ in 0..4 {
        h.tick(now);
        now += TICK_NS;
    }
    let order: Vec<bool> = h
        .flushed
        .iter()
        .filter(|d| d.key == x)
        .map(|d| d.kind == SessionDeltaKind::Close)
        .collect();
    eprintln!(
        "R14 budget-exit order: {order:?} parked_total={} first_pass_open_x={first_pass_open_x:?}",
        h.close_barrier.parked_total
    );
    assert_eq!(
        order,
        vec![false, true],
        "R14 (661d9cb6ba): a budget-exhausted pass must not run the overflow suffix ahead of \
         an older Open of the same session still in the ring"
    );
}

/// R13 N7 (D11 shape, inverted): 2,000 blocked Closes interleaved with free
/// Opens, then Open(K) in the ring and Close(K) in the deferred #10309
/// overflow suffix. Every pass exits on its parking budget with the ring
/// non-empty, so the suffix must wait behind the ring: K's order is
/// [Open, Close]. At 661d9cb6ba it was [Close, Open].
#[test]
fn budget_exit_defers_the_overflow_suffix_behind_the_ring_19026() {
    let mut h = Harness19026::new();
    let blocked: Vec<SessionKey> = (0..2000u16).map(|i| key_19026(30_000 + i)).collect();
    for (i, key) in blocked.iter().enumerate() {
        h.queue_close(key.clone(), 0x1903_0000 + i as u64);
        h.queue_open(key_19026(33_000 + i as u16));
    }
    let k = key_19026(19_091);
    h.queue_open(k.clone());
    let mut producer = SessionTable::new();
    producer.emit_close_delta_with_origin(
        k.clone(),
        decision_19026(),
        metadata_19026(),
        SessionOrigin::ForwardFlow,
        false,
        0x1903_9091,
    );
    h.deferred_expiry_overflow_deltas
        .push(producer.pop_front_delta().expect("FIXTURE: overflow close"));
    let held = crate::afxdp::bpf_map::global_tuple_gate()
        .try_acquire_installs(blocked.clone())
        .expect("hold every blocked tuple");
    let mut now = BASE_NS;
    let mut ticks = 0;
    while ticks < 400
        && !h
            .flushed
            .iter()
            .any(|d| d.key == k && d.kind == SessionDeltaKind::Close)
    {
        h.tick(now);
        now += TICK_NS;
        ticks += 1;
    }
    drop(held);
    let order: Vec<SessionDeltaKind> = h
        .flushed
        .iter()
        .filter(|d| d.key == k)
        .map(|d| d.kind)
        .collect();
    assert_eq!(
        order,
        vec![SessionDeltaKind::Open, SessionDeltaKind::Close],
        "R13 N7: a budget exit must not let the overflow Close overtake its older Open ({ticks} ticks)"
    );
}

/// Codex review of b62a36e29d (blocker 1): with stable permits, the parked
/// retry keeps a key's Closes in age order. Fold 3's cursor walk retired by
/// `swap_remove`, so retiring X swapped K(new) ahead of K(old): [102, 101].
/// The restored walk is one in-order pass with survivors kept in order.
#[test]
fn stable_permits_keep_same_key_close_order_19026() {
    let mut h = Harness19026::new();
    let x = key_19026(19_220);
    let k = key_19026(19_221);
    h.queue_close(x.clone(), 100);
    h.queue_close(k.clone(), 101);
    h.queue_close(k.clone(), 102);
    let held = crate::afxdp::bpf_map::global_tuple_gate()
        .try_acquire_installs([x, k.clone()])
        .expect("hold both tuples");
    assert!(h.tick(BASE_NS), "FIXTURE: the first blocked tick holds RX");
    let ready = BASE_NS + super::close_barrier::CLOSE_PERMIT_BARRIER_NS;
    assert!(!h.tick(ready));
    assert_eq!(h.close_barrier.parked.len(), 3, "FIXTURE: all three Closes parked");
    drop(held); // every permit stays free through the retirement pass
    assert!(!h.tick(ready + TICK_NS));
    let ids: Vec<_> = h
        .flushed
        .iter()
        .filter(|d| d.key == k)
        .map(|d| d.session_id)
        .collect();
    assert_eq!(ids, vec![101, 102], "a key's parked Closes retire oldest first");
}

/// Codex review of b62a36e29d (blocker 2): an eligible old parked Close is
/// not starved by newer arrivals. 513 parked Closes, all eligible, with the
/// victim second; 256 newly parked, eligible Closes are appended after every
/// pass. Fold 3's 256-try cursor stayed pinned at index 0 and never reached
/// the victim. The restored walk retires it on the first pass.
#[test]
fn a_ready_old_close_retires_despite_parked_store_refill_19026() {
    let mut h = Harness19026::new();
    let victim = key_19026(55_001);
    // Boundary fixture: previously parked entries, now all eligible (the
    // same seeding as the cancellation cell).
    for i in 0..513u16 {
        h.queue_close(key_19026(55_000 + i), 1000 + u64::from(i));
    }
    h.close_barrier.parked = h.sessions.drain_deltas(4096).into_iter().collect();
    let mut retired_at = None;
    for pass in 0..8u64 {
        assert!(!h.tick(BASE_NS + pass * TICK_NS));
        if retired_at.is_none() && h.flushed_closes_for(&victim) == 1 {
            retired_at = Some(pass);
        }
        for i in 0..256u16 {
            h.queue_close(key_19026(56_000 + i), 10_000 + pass * 256 + u64::from(i));
        }
        h.close_barrier.parked.extend(h.sessions.drain_deltas(4096));
    }
    assert_eq!(h.flushed_closes_for(&victim), 1, "the eligible old Close retires exactly once");
    assert_eq!(retired_at, Some(0), "it retires on the first pass it is eligible, ahead of later arrivals");
}

/// #19064 (superseding #19026 fold 4's unbounded single-pass walk): 1,000
/// parked Closes whose permits free together retire in exact parked order
/// across bounded passes (`CLOSE_PARKED_RETRY_BUDGET` per pass), so lifting a
/// wide clear fence never spikes one tick past the 1 ms RX bound.
#[test]
fn every_freed_parked_close_retires_in_order_within_budget_19064() {
    let mut h = Harness19026::new();
    let blocked: Vec<SessionKey> = (0..1000u16).map(|i| key_19026(36_000 + i)).collect();
    for (i, key) in blocked.iter().enumerate() {
        h.queue_close(key.clone(), 0x1903_a000 + i as u64);
    }
    let held = crate::afxdp::bpf_map::global_tuple_gate()
        .try_acquire_installs(blocked.clone())
        .expect("hold every blocked tuple");
    let mut now = BASE_NS;
    for _ in 0..30 {
        h.tick(now);
        now += TICK_NS;
        if h.close_barrier.parked.len() == 1000 {
            break;
        }
    }
    assert_eq!(h.close_barrier.parked.len(), 1000, "FIXTURE: every Close parked");
    let parked_order: Vec<u64> = h.close_barrier.parked.iter().map(|d| d.session_id).collect();
    drop(held);
    let before = h.flushed.len();
    let budget = super::close_barrier::CLOSE_PARKED_RETRY_BUDGET;
    let max_passes = 1000usize.div_ceil(budget);
    for _ in 0..max_passes {
        let flushed_before = h.flushed.len();
        assert!(!h.tick(now), "parked retirement pass polls RX");
        let retired_this_pass = h.flushed.len() - flushed_before;
        assert!(
            retired_this_pass <= budget,
            "#19064: one pass retired {retired_this_pass} parked Closes (budget {budget})"
        );
        assert!(
            h.close_barrier.last_pass_parked_inspected <= budget,
            "#19064: one pass inspected {} parked Closes (budget {budget})",
            h.close_barrier.last_pass_parked_inspected
        );
        now += TICK_NS;
    }
    let retired: Vec<u64> = h.flushed[before..].iter().map(|d| d.session_id).collect();
    assert_eq!(
        retired, parked_order,
        "every freed parked Close retires in parked order across bounded passes"
    );
    assert!(h.close_barrier.parked.is_empty());
}

/// #19064 (superseding #19026 fold 4's unbounded single-pass walk): a Close
/// parked last, whose permit frees while 600 earlier ones stay blocked,
/// retires within `ceil(601 / CLOSE_PARKED_RETRY_BUDGET)` bounded passes while
/// each pass inspects at most `CLOSE_PARKED_RETRY_BUDGET` entries and every
/// blocked Close stays parked.
#[test]
fn a_parked_close_freed_last_retires_within_bounded_passes_19064() {
    let mut h = Harness19026::new();
    let stuck: Vec<SessionKey> = (0..600u16).map(|i| key_19026(38_000 + i)).collect();
    let last = key_19026(38_700);
    for (i, key) in stuck.iter().enumerate() {
        h.queue_close(key.clone(), 0x1903_c000 + i as u64);
    }
    h.queue_close(last.clone(), 0x1903_c700);
    let held = crate::afxdp::bpf_map::global_tuple_gate()
        .try_acquire_installs(stuck.clone())
        .expect("hold the stuck tuples");
    let held_last = crate::afxdp::bpf_map::global_tuple_gate()
        .try_acquire_installs([last.clone()])
        .expect("hold the last tuple");
    let mut now = BASE_NS;
    for _ in 0..30 {
        h.tick(now);
        now += TICK_NS;
        if h.close_barrier.parked.len() == 601 {
            break;
        }
    }
    assert_eq!(h.close_barrier.parked.len(), 601, "FIXTURE: every Close parked");
    let stuck_ids: std::collections::BTreeSet<u64> =
        (0..600u64).map(|i| 0x1903_c000 + i).collect();
    drop(held_last);
    let budget = super::close_barrier::CLOSE_PARKED_RETRY_BUDGET;
    let max_passes = 601usize.div_ceil(budget);
    for _ in 0..max_passes {
        assert!(!h.tick(now), "parked retry pass polls RX");
        assert!(
            h.close_barrier.last_pass_parked_inspected <= budget,
            "#19064: inspected {} > budget {budget}",
            h.close_barrier.last_pass_parked_inspected
        );
        now += TICK_NS;
    }
    let kept: std::collections::BTreeSet<u64> =
        h.close_barrier.parked.iter().map(|d| d.session_id).collect();
    drop(held);
    assert_eq!(
        h.flushed_closes_for(&last),
        1,
        "the freed Close retires within ceil(601 / {budget}) passes"
    );
    assert_eq!(kept, stuck_ids, "all 600 blocked Closes stay parked");
}

/// Codex review of 661d9cb6ba (P1, the drop half), on a DRAINED ring. An
/// overflow chunk whose flush loses the permit race is requeued into the
/// ring. That is not a blocked head, because no permit is held, and the rest
/// of the suffix is newer than that chunk. So the pass stops the suffix
/// behind it: RX still polls, nothing parks, the final ring drain retires the
/// chunk, and the next pass flushes the rest. Every Close flushes once, in
/// suffix order. (Not continuing also keeps every requeue within the ring's
/// room: one chunk always fits a drained ring.)
#[test]
fn a_requeued_overflow_chunk_stops_the_suffix_behind_it_19026() {
    let mut h = Harness19026::new();
    let keys: Vec<SessionKey> = (0..512u16).map(|i| key_19026(47_100 + i)).collect();
    let mut producer = SessionTable::new();
    for (i, key) in keys.iter().enumerate() {
        producer.emit_close_delta_with_origin(
            key.clone(),
            decision_19026(),
            metadata_19026(),
            SessionOrigin::ForwardFlow,
            false,
            0x1902_f000 + i as u64,
        );
    }
    h.deferred_expiry_overflow_deltas = producer.drain_deltas(4096);
    assert_eq!(h.deferred_expiry_overflow_deltas.len(), 512, "FIXTURE: a two-chunk overflow suffix");
    h.flush_requeues_remaining = Some(1);
    let mut now = BASE_NS;
    let skipped = h.tick(now);
    assert_eq!(h.flush_requeues_remaining, Some(0), "FIXTURE: a flush lost the permit race");
    assert!(!skipped, "a requeued chunk is not a blocked head: RX polls");
    assert_eq!(h.close_barrier.parked.len(), 0, "nothing parks: no permit is held");
    assert_eq!(
        (h.flushed.len(), h.deferred_expiry_overflow_deltas.len()),
        (256, 256),
        "the final ring drain retires the requeued chunk; the rest of the suffix waits behind it"
    );
    for _ in 0..4 {
        now += TICK_NS;
        h.tick(now);
    }
    let order: Vec<u16> = h.flushed.iter().map(|d| d.key.src_port).collect();
    let want: Vec<u16> = keys.iter().map(|k| k.src_port).collect();
    assert_eq!(order, want, "every Close flushes once, in suffix order");
}

/// The first ring drain is what lets an overflow suffix run in the same
/// pass. Since cycle 3 the suffix waits whenever the ring still holds deltas
/// after that drain (R13 N7 / R14 R1). So without the drain, a ring that RX
/// refills before every pass would defer the suffix for as long as traffic
/// flows. Here RX queues one Open before every pass and no permit is held:
/// the suffix still retires on the first pass, right after that pass's Open.
#[test]
fn an_overflow_suffix_retires_while_rx_refills_the_ring_every_pass_19026() {
    let mut h = Harness19026::new();
    let mut producer = SessionTable::new();
    for i in 0..8u16 {
        producer.emit_close_delta_with_origin(
            key_19026(47_700 + i),
            decision_19026(),
            metadata_19026(),
            SessionOrigin::ForwardFlow,
            false,
            0x1902_f700 + u64::from(i),
        );
    }
    h.deferred_expiry_overflow_deltas = producer.drain_deltas(4096);
    assert_eq!(h.deferred_expiry_overflow_deltas.len(), 8, "FIXTURE: an overflow suffix");
    let mut now = BASE_NS;
    for i in 0..4u16 {
        h.queue_open(key_19026(47_800 + i));
        assert!(!h.tick(now), "no permit is held: RX polls");
        now += TICK_NS;
    }
    let kinds: Vec<bool> = h.flushed.iter().map(|d| d.kind == SessionDeltaKind::Close).collect();
    assert_eq!(h.deferred_expiry_overflow_deltas.len(), 0, "the suffix retired while RX kept the ring busy");
    assert_eq!(
        kinds.iter().position(|close| *close),
        Some(1),
        "the suffix retires on the first pass, right after the Open RX queued before it"
    );
    assert_eq!(kinds.iter().filter(|close| **close).count(), 8, "every Close flushes once");
}

// ---- #19064: RX share floor across runs, bounded parked retry + read-only probe,
//              and overflow-suffix progress fairness ----

fn key_19064(tag: u8, idx: u32) -> SessionKey {
    SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(Ipv4Addr::new(
            10,
            190,
            tag,
            ((idx >> 16) & 0xff) as u8,
        )),
        dst_ip: IpAddr::V4(Ipv4Addr::new(
            172,
            19,
            tag,
            ((idx >> 8) & 0xff) as u8,
        )),
        src_port: 1024 + (idx as u16 % 60_000),
        dst_port: 443 + ((idx / 60_000) as u16),
        discriminator: Default::default(),
        routing_domain: 0,
    }
}

/// #19064 (R13 D8): sustained chained blocked Closes (one new blocked Close
/// queued on every RX-polling tick) must not starve RX to ~1 batch/ms (~90/1000
/// ticks). Across runs, the barrier enforces an RX share floor.
#[test]
fn chained_blocked_closes_keep_rx_share_floor_across_runs_19064() {
    let mut h = Harness19026::new();
    let keys: Vec<SessionKey> = (0..1024u32).map(|i| key_19064(64, i)).collect();
    let held = crate::afxdp::bpf_map::global_tuple_gate()
        .try_acquire_installs(keys.clone())
        .expect("hold every chained tuple");

    let mut next_key = 0usize;
    h.queue_close(keys[next_key].clone(), 0x1906_4000);
    next_key += 1;

    let ticks = 1_000u64;
    let mut now = BASE_NS;
    let mut rx_polled = 0u64;
    let mut skip_run = 0u64;
    let mut longest_skip_run = 0u64;
    for _ in 0..ticks {
        if h.tick(now) {
            skip_run += 1;
            longest_skip_run = longest_skip_run.max(skip_run);
        } else {
            rx_polled += 1;
            skip_run = 0;
            // RX produces a new blocked Close on every RX-polling tick (D8).
            h.queue_close(keys[next_key].clone(), 0x1906_4000 + next_key as u64);
            next_key += 1;
        }
        now += TICK_NS;
    }
    drop(held);

    eprintln!(
        "#19064 D8: ticks={ticks} rx_polled={rx_polled} longest_skip_run={longest_skip_run} \
         parked={}",
        h.close_barrier.parked.len()
    );
    assert!(
        longest_skip_run <= BARRIER_TICKS,
        "#19064 D8: single run exceeded BARRIER_TICKS ({longest_skip_run} > {BARRIER_TICKS})"
    );
    assert!(
        rx_polled >= 700,
        "#19064 D8: chained blocked Closes starved RX to {rx_polled}/{ticks} ticks \
         (expected >= 700 with cross-run RX share floor)"
    );
}

/// #19064 (R13 D8, adversarial short-run variant): even when every blocked
/// Close frees just BEFORE the 1 ms single-run bound (so nothing parks on the
/// first run), chaining 0.8 ms holds separated by single RX ticks must still
/// honor the cross-run RX share floor.
#[test]
fn adversarial_sub_ms_blocked_runs_still_honor_rx_share_floor_19064() {
    let mut h = Harness19026::new();
    let gate = crate::afxdp::bpf_map::global_tuple_gate();
    let mut now = BASE_NS;
    let ticks = 1_000u64;
    let mut rx_polled = 0u64;
    let mut run_ticks = 0u64;
    let mut next_idx = 0u32;

    let k0 = key_19064(69, next_idx);
    next_idx += 1;
    h.queue_close(k0.clone(), 0x1906_9000);
    let mut current_hold = Some(gate.try_acquire_installs([k0]).expect("hold k0"));

    for _ in 0..ticks {
        if run_ticks == 8 {
            // Free right before the 10-tick (1 ms) single-run bound!
            drop(current_hold.take());
        }
        if h.tick(now) {
            run_ticks += 1;
        } else {
            rx_polled += 1;
            run_ticks = 0;
            // Immediately drop any old hold and arm a fresh blocked Close on
            // the very next tick.
            drop(current_hold.take());
            let k = key_19064(69, next_idx);
            next_idx += 1;
            h.queue_close(k.clone(), 0x1906_9000 + u64::from(next_idx));
            current_hold = Some(gate.try_acquire_installs([k]).expect("hold next"));
        }
        now += TICK_NS;
    }
    drop(current_hold);

    eprintln!("#19064 D8-short: ticks={ticks} rx_polled={rx_polled}");
    assert!(
        rx_polled >= 700,
        "#19064 D8-short: sub-ms chained runs starved RX to {rx_polled}/{ticks} ticks"
    );
}

/// #19064 (Codex residual 3): a deferred #10309 overflow suffix whose own
/// permits are free must make progress even when every pass's first ring drain
/// exhausts `CLOSE_PARK_PASS_BUDGET` under sustained interleaved refill, while
/// STILL respecting ring-before-overflow order for older ring deltas.
#[test]
fn overflow_suffix_progresses_under_sustained_budget_exhausting_refill_19064() {
    let mut h = Harness19026::new();
    let blocked_keys: Vec<SessionKey> = (0..2500u32).map(|i| key_19064(65, i)).collect();
    let held = crate::afxdp::bpf_map::global_tuple_gate()
        .try_acquire_installs(blocked_keys.clone())
        .expect("hold every refill blocked tuple");

    let mut next_blocked = 0usize;
    let mut next_open = 0u32;
    // Initial ring: 256 interleaved (blocked Close, free Open) pairs (512
    // deltas so every park re-drains a full 256-delta batch and 16 parks hit
    // CLOSE_PARK_PASS_BUDGET = 4096), followed by Open(ordered_k).
    for _ in 0..256 {
        h.queue_close(
            blocked_keys[next_blocked].clone(),
            0x1906_5000 + next_blocked as u64,
        );
        next_blocked += 1;
        h.queue_open(key_19064(66, next_open));
        next_open += 1;
    }
    let ordered_k = key_19064(67, 1);
    h.queue_open(ordered_k.clone());

    // Overflow suffix: Close(ordered_k) plus 15 more free Closes.
    let mut producer = SessionTable::new();
    producer.emit_close_delta_with_origin(
        ordered_k.clone(),
        decision_19026(),
        metadata_19026(),
        SessionOrigin::ForwardFlow,
        false,
        0x1906_7001,
    );
    for i in 2..17u32 {
        producer.emit_close_delta_with_origin(
            key_19064(67, i),
            decision_19026(),
            metadata_19026(),
            SessionOrigin::ForwardFlow,
            false,
            0x1906_7000 + u64::from(i),
        );
    }
    h.deferred_expiry_overflow_deltas = producer.drain_deltas(4096);
    assert_eq!(h.deferred_expiry_overflow_deltas.len(), 16, "FIXTURE: 16 free overflow Closes");

    // Hold initial tick, then jump past the barrier so parking starts.
    let mut now = BASE_NS;
    assert!(h.tick(now), "FIXTURE: initial blocked tick holds RX");
    now += super::close_barrier::CLOSE_PERMIT_BARRIER_NS;

    let mut passes_with_non_empty_ring = 0usize;
    let mut total_passes = 0usize;
    for _ in 0..40 {
        total_passes += 1;
        assert!(!h.tick(now), "post-bound pass must poll RX");
        assert!(
            h.sessions.has_pending_deltas(),
            "FIXTURE: pass {total_passes} must keep the ring non-empty (budget-exhausting refill)"
        );
        passes_with_non_empty_ring += 1;
        // Sustain budget-exhausting ring contention: refill 32 interleaved pairs
        // so the ring NEVER empties on the next pass.
        for _ in 0..32 {
            h.queue_close(
                blocked_keys[next_blocked].clone(),
                0x1906_5000 + next_blocked as u64,
            );
            next_blocked += 1;
            h.queue_open(key_19064(66, next_open));
            next_open += 1;
        }
        now += TICK_NS;
        if h.deferred_expiry_overflow_deltas.is_empty() {
            break;
        }
    }
    let remaining = h.deferred_expiry_overflow_deltas.len();
    drop(held);

    let k_order: Vec<SessionDeltaKind> = h
        .flushed
        .iter()
        .filter(|d| d.key == ordered_k)
        .map(|d| d.kind)
        .collect();
    eprintln!(
        "#19064 residual 3: total_passes={total_passes} non_empty_ring_passes={passes_with_non_empty_ring} \
         remaining={remaining} k_order={k_order:?}"
    );
    assert!(
        passes_with_non_empty_ring >= 10,
        "FIXTURE: ring must stay non-empty across budget-exhausting passes ({passes_with_non_empty_ring})"
    );
    assert_eq!(
        remaining, 0,
        "#19064 residual 3: overflow suffix starved under sustained budget-exhausting refill \
         ({remaining}/16 still deferred after {total_passes} passes)"
    );
    assert_eq!(
        k_order,
        vec![SessionDeltaKind::Open, SessionDeltaKind::Close],
        "#19064: overflow Close(K) must still flush strictly AFTER its older ring Open(K)"
    );
}

/// #19064 (R13-N8 / R14): 16,000 parked Closes have strictly O(1)-bounded
/// per-pass inspection count (`<= CLOSE_PARKED_RETRY_BUDGET`), sub-millisecond
/// wall cost in release, starvation-free retirement of the tail entry while
/// 15,999 others remain blocked, and bounded multi-pass drainage when all
/// 16,000 free at once.
#[test]
fn parked_retry_cost_at_16000_parked_19064() {
    let mut h = Harness19026::new();
    let count = 16_000usize;
    let keys: Vec<SessionKey> = (0..count as u32).map(|i| key_19064(68, i)).collect();
    let held_head = crate::afxdp::bpf_map::global_tuple_gate()
        .try_acquire_installs(keys[..count - 1].to_vec())
        .expect("hold 15,999 tuples");
    let held_tail = crate::afxdp::bpf_map::global_tuple_gate()
        .try_acquire_installs([keys[count - 1].clone()])
        .expect("hold tail tuple");
    let mut producer = SessionTable::new();
    for (i, key) in keys.iter().enumerate() {
        producer.emit_close_delta_with_origin(
            key.clone(),
            decision_19026(),
            metadata_19026(),
            SessionOrigin::ForwardFlow,
            false,
            0x1906_8000 + i as u64,
        );
        if producer.pending_delta_count() >= 4096 {
            h.close_barrier.parked.extend(producer.drain_deltas(4096));
        }
    }
    h.close_barrier.parked.extend(producer.drain_deltas(4096));
    assert_eq!(h.close_barrier.parked.len(), count, "FIXTURE: 16,000 parked Closes");

    let budget = super::close_barrier::CLOSE_PARKED_RETRY_BUDGET;
    let mut now = BASE_NS;
    let ticks = 25usize;
    let mut tick_us = Vec::with_capacity(ticks);
    for _ in 0..ticks {
        let started = std::time::Instant::now();
        assert!(!h.tick(now), "parked Closes never hold RX");
        tick_us.push(started.elapsed().as_micros() as u64);
        assert!(
            h.close_barrier.last_pass_parked_inspected <= budget,
            "#19064 R13-N8: pass inspected {} parked entries > budget {budget}",
            h.close_barrier.last_pass_parked_inspected
        );
        now += TICK_NS;
    }
    tick_us.sort_unstable();
    let median_us = tick_us[ticks / 2];
    eprintln!(
        "#19064 16k parked: min_us={} median_us={median_us} max_us={} inspected_per_pass={} (ticks={ticks})",
        tick_us[0],
        tick_us[ticks - 1],
        h.close_barrier.last_pass_parked_inspected
    );
    #[cfg(not(debug_assertions))]
    assert!(
        median_us < 1_000,
        "#19064 R13-N8/R14: 16,000 parked Closes median cost {median_us} us/tick (exceeds 1 ms RX bound)"
    );

    // Free ONLY the very last entry while 15,999 stay held: must retire within
    // one full round-robin rotation (`ceil(16000 / budget)` passes).
    let tail_key = keys[count - 1].clone();
    drop(held_tail);
    let rotation_passes = count.div_ceil(budget) + 1;
    let mut tail_retired_at = None;
    for pass in 0..rotation_passes {
        assert!(!h.tick(now));
        assert!(h.close_barrier.last_pass_parked_inspected <= budget);
        if tail_retired_at.is_none() && h.flushed_closes_for(&tail_key) == 1 {
            tail_retired_at = Some(pass);
            break;
        }
        now += TICK_NS;
    }
    assert!(
        tail_retired_at.is_some(),
        "#19064: freed tail Close at 16,000 parked must retire within one rotation ({rotation_passes} passes)"
    );
    assert_eq!(h.close_barrier.parked.len(), count - 1);

    // Release all remaining 15,999: must drain cleanly within bounded passes
    // without exceeding `budget` inspections on any pass.
    drop(held_head);
    let drain_passes = (count - 1).div_ceil(budget) + 1;
    for _ in 0..drain_passes {
        assert!(!h.tick(now));
        assert!(h.close_barrier.last_pass_parked_inspected <= budget);
        now += TICK_NS;
        if h.close_barrier.parked.is_empty() {
            break;
        }
    }
    assert!(
        h.close_barrier.parked.is_empty(),
        "all 16,000 parked Closes drain cleanly ({} remaining)",
        h.close_barrier.parked.len()
    );
    assert_eq!(h.flushed.len(), count, "every parked Close retires exactly once");
}

/// #19064 (R13-N8): strict per-key FIFO even when two parked Closes of the
/// SAME key fence DIFFERENT permit sets (an older ordinary Close blocked on
/// its reverse key, and a newer purge-retirement Close whose forward-only
/// permit is free). The newer Close must wait behind the older one.
#[test]
fn same_key_parked_closes_keep_fifo_even_with_different_reverse_permits_19064() {
    let mut h = Harness19026::new();
    let k = key_19064(70, 1);
    let rev = crate::session::reverse_session_key(&k, decision_19026().nat);

    // Older Close is an ordinary close (fences k AND rev).
    h.sessions.emit_close_delta_with_origin(
        k.clone(),
        decision_19026(),
        metadata_19026(),
        SessionOrigin::ForwardFlow,
        false,
        201,
    );
    // Newer Close is a purge-retirement close (fences ONLY k).
    h.sessions.emit_close_delta_with_origin(
        k.clone(),
        decision_19026(),
        metadata_19026(),
        SessionOrigin::ForwardFlow,
        true,
        202,
    );
    h.close_barrier.parked = h.sessions.drain_deltas(4096).into_iter().collect();
    assert_eq!(h.close_barrier.parked.len(), 2);

    // Hold ONLY `rev`: `k` itself is FREE, so 202's permits are free while
    // 201's reverse permit is held!
    let held_rev = crate::afxdp::bpf_map::global_tuple_gate()
        .try_acquire_installs([rev])
        .expect("hold reverse tuple");

    let mut now = BASE_NS;
    for _ in 0..4 {
        assert!(!h.tick(now));
        now += TICK_NS;
    }
    assert_eq!(
        h.flushed_closes_for(&k),
        0,
        "#19064: newer purge-retirement Close(202) must NOT overtake blocked older Close(201)"
    );
    assert_eq!(h.close_barrier.parked.len(), 2);

    drop(held_rev);
    assert!(!h.tick(now));
    let ids: Vec<u64> = h
        .flushed
        .iter()
        .filter(|d| d.key == k)
        .map(|d| d.session_id)
        .collect();
    assert_eq!(ids, vec![201, 202], "#19064: per-key FIFO preserved [201, 202]");
    assert!(h.close_barrier.parked.is_empty());
}

/// #19064 (R13-N8): even an eligible old Close sitting at the VERY TAIL of
/// 1,024 parked Closes retires within `ceil(1024 / CLOSE_PARKED_RETRY_BUDGET)`
/// passes despite 256 new eligible arrivals appended after every pass.
#[test]
fn tail_ready_old_close_retires_despite_continuous_refill_19064() {
    let mut h = Harness19026::new();
    let initial = 1024u32;
    let victim = key_19064(71, initial - 1);
    let mut producer = SessionTable::new();
    for i in 0..initial {
        producer.emit_close_delta_with_origin(
            key_19064(71, i),
            decision_19026(),
            metadata_19026(),
            SessionOrigin::ForwardFlow,
            false,
            0x1906_b000 + u64::from(i),
        );
    }
    h.close_barrier.parked = producer.drain_deltas(4096).into_iter().collect();

    let budget = super::close_barrier::CLOSE_PARKED_RETRY_BUDGET;
    let max_passes = (initial as usize).div_ceil(budget);
    let mut retired_at = None;
    for pass in 0..max_passes {
        assert!(!h.tick(BASE_NS + pass as u64 * TICK_NS));
        if retired_at.is_none() && h.flushed_closes_for(&victim) == 1 {
            retired_at = Some(pass);
            break;
        }
        for j in 0..256u32 {
            producer.emit_close_delta_with_origin(
                key_19064(72, (pass as u32) * 256 + j),
                decision_19026(),
                metadata_19026(),
                SessionOrigin::ForwardFlow,
                false,
                0x1906_c000 + (pass as u64) * 256 + u64::from(j),
            );
        }
        h.close_barrier.parked.extend(producer.drain_deltas(4096));
    }
    assert!(
        retired_at.is_some(),
        "#19064: tail victim at index {} must retire within {max_passes} passes despite continuous 256/pass refill",
        initial - 1
    );
    assert_eq!(h.flushed_closes_for(&victim), 1);
}

/// #19064 (Round-1 P1): when `drain_and_flush_all_impl` has a partial purge
/// (`handled < deltas.len()`) AND `flush_deltas(&deltas[..handled])` loses a
/// tuple-permit race and requeues `&deltas[k..handled]`, the older prefix must
/// land strictly IN FRONT OF `&deltas[handled..]` with exact monotonic
/// `delta_seqs`, so a deferred overflow `Close(X)` waiting behind `Open(X)` in
/// `&deltas[..handled]` never overtakes `Open(X)`.
#[test]
fn partial_flush_requeue_preserves_fifo_delta_seqs_and_overflow_order_19064() {
    let mut h = Harness19026::new();
    let key_a = key_19064(73, 1);
    let key_x = key_19064(73, 2);
    let key_b = key_19064(73, 3);

    // Enqueue [Close(A) (seq 1), Open(X) (seq 2)], then record an overflow
    // Close(X) whose watermark is seq(Open(X)) = 2, then enqueue a newer
    // blocked Close(B) (seq 3).
    h.queue_close(key_a.clone(), 0x1906_d001);
    h.queue_open(key_x.clone());
    let wm_x = h.sessions.current_delta_seq();
    assert_eq!(wm_x, 2, "FIXTURE: Open(X) has seq 2");

    let mut producer = SessionTable::new();
    producer.emit_close_delta_with_origin(
        key_x.clone(),
        decision_19026(),
        metadata_19026(),
        SessionOrigin::ForwardFlow,
        false,
        0x1906_d002,
    );
    h.deferred_expiry_overflow_deltas = producer.drain_deltas(16);
    h.close_barrier.sync_overflow_watermarks(1, wm_x);

    h.queue_close(key_b.clone(), 0x1906_d003);
    assert_eq!(h.sessions.delta_seqs_for_test(), vec![1, 2, 3]);

    // Hold Close(B) so purge stops at handled = 2 ([Close(A), Open(X)]).
    let held_b = crate::afxdp::bpf_map::global_tuple_gate()
        .try_acquire_installs([key_b.clone()])
        .expect("hold Close(B)");

    // Run `drain_and_flush_all_impl` directly with a flush closure that loses
    // the permit race on Close(A) and requeues `&deltas[..handled]`.
    let mut bindings: Vec<BindingWorker> = Vec::new();
    let binding_lookup = WorkerBindingLookup::default();
    let shared_runtime = h.runtime.reader();
    let mut deferred = false;
    let mut flush_lost_race = |sessions: &mut SessionTable,
                               _: &mut [BindingWorker],
                               _: &mut bool,
                               deltas: &[SessionDelta]| {
        assert_eq!(
            deltas.len(),
            2,
            "FIXTURE: flush_deltas receives handled prefix [Close(A), Open(X)]"
        );
        assert!(sessions.requeue_deltas_front(deltas));
    };
    let done = super::housekeeping::drain_and_flush_all_impl(
        &mut h.sessions,
        &mut bindings,
        &binding_lookup,
        &mut h.shared_recycles,
        &shared_runtime,
        &h.shared_sessions,
        &h.shared_owner_rg_indexes,
        &mut deferred,
        &mut h.wedged,
        &mut flush_lost_race,
    );
    assert!(!done && deferred, "partial purge yields as deferred");

    // FIFO order and delta_seqs MUST be strictly preserved: [1, 2, 3], NOT [3, 1, 2].
    assert_eq!(
        h.sessions.delta_seqs_for_test(),
        vec![1, 2, 3],
        "#19064 P1: partial-flush requeue must preserve strict delta_seqs monotonicity"
    );
    assert_eq!(
        h.sessions.front_pending_delta().map(|d| (&d.key, d.kind)),
        Some((&key_a, SessionDeltaKind::Close)),
        "#19064 P1: older Close(A) must remain strictly ahead of Close(B)"
    );
    assert_eq!(
        h.close_barrier
            .eligible_overflow_prefix(h.sessions.front_delta_seq()),
        0,
        "#19064 P1: overflow Close(X) (wm=2) must NOT become eligible ahead of seq 1/2"
    );

    // Now drive full housekeeping ticks past the barrier (Close(B) still held):
    // Close(A) and Open(X) flush first, Close(B) holds/parks, and ONLY AFTER
    // Open(X) has flushed does overflow Close(X) flush.
    h.sessions.set_close_head_blocked(false);
    let mut now = BASE_NS;
    assert!(
        h.tick(now),
        "Close(A)+Open(X) flush, then Close(B) holds RX"
    );
    let k_after_hold: Vec<SessionDeltaKind> = h
        .flushed
        .iter()
        .filter(|d| d.key == key_x)
        .map(|d| d.kind)
        .collect();
    assert_eq!(
        k_after_hold,
        vec![SessionDeltaKind::Open],
        "Open(X) flushed while overflow Close(X) still waits"
    );
    now += super::close_barrier::CLOSE_PERMIT_BARRIER_NS;
    assert!(
        !h.tick(now),
        "post-bound tick parks Close(B) and retires overflow Close(X)"
    );
    drop(held_b);
    let k_order: Vec<SessionDeltaKind> = h
        .flushed
        .iter()
        .filter(|d| d.key == key_x)
        .map(|d| d.kind)
        .collect();
    assert_eq!(
        k_order,
        vec![SessionDeltaKind::Open, SessionDeltaKind::Close],
        "#19064 P1: exact [Open(X), Close(X)] order preserved"
    );
}

/// #19064 (Seat 3 F1a): watermark equality boundary (`wm < front_seq` vs
/// `wm <= front_seq`). When a budget-exhausted pass leaves `Open(K)` at the
/// EXACT ring front (`front_delta_seq == wm`), overflow `Close(K)` must remain
/// deferred until a later pass flushes `Open(K)`.
#[test]
fn overflow_watermark_equality_boundary_defers_close_until_open_flushes_19064() {
    let mut h = Harness19026::new();
    let blocked_keys: Vec<SessionKey> = (0..200u32).map(|i| key_19064(74, i)).collect();
    let held = crate::afxdp::bpf_map::global_tuple_gate()
        .try_acquire_installs(blocked_keys.clone())
        .expect("hold blocked keys");

    // Queue 16 (blocked_close, free_open) pairs + 17th blocked_close + Open(K).
    // With >= 256 trailing deltas behind Open(K), one budget-exhausted pass
    // parks bc_0 (cost 1) and then bc_1..=bc_16 (16 * 256 = 4096 -> total 4097
    // >= CLOSE_PARK_PASS_BUDGET), exiting with Open(K) at the EXACT ring front.
    let mut next_blocked = 0usize;
    let mut next_open = 0u32;
    for _ in 0..16 {
        h.queue_close(
            blocked_keys[next_blocked].clone(),
            0x1906_e000 + next_blocked as u64,
        );
        next_blocked += 1;
        h.queue_open(key_19064(75, next_open));
        next_open += 1;
    }
    h.queue_close(
        blocked_keys[next_blocked].clone(),
        0x1906_e000 + next_blocked as u64,
    );
    next_blocked += 1;
    let k = key_19064(76, 1);
    h.queue_open(k.clone());
    let open_k_seq = h.sessions.current_delta_seq();

    // Seed overflow Close(K) right here so its watermark equals `open_k_seq`.
    let mut producer = SessionTable::new();
    producer.emit_close_delta_with_origin(
        k.clone(),
        decision_19026(),
        metadata_19026(),
        SessionOrigin::ForwardFlow,
        false,
        0x1906_e999,
    );
    h.deferred_expiry_overflow_deltas = producer.drain_deltas(16);

    // Hold tick 0 so `sync_overflow_watermarks` stamps `wm == open_k_seq` and
    // marks bc_0 head-blocked.
    let mut now = BASE_NS;
    assert!(h.tick(now), "FIXTURE: initial blocked tick holds RX");

    // Enqueue 256 trailing deltas behind Open(K) so every park in pass 1
    // re-drains a full 256-delta batch and stops right at Open(K).
    for _ in 0..128 {
        h.queue_close(
            blocked_keys[next_blocked].clone(),
            0x1906_e000 + next_blocked as u64,
        );
        next_blocked += 1;
        h.queue_open(key_19064(75, next_open));
        next_open += 1;
    }

    // Pass 1: budget exhausts leaving Open(K) at the exact ring front
    // (`front_delta_seq == Some(open_k_seq) == wm`).
    now += super::close_barrier::CLOSE_PERMIT_BARRIER_NS;
    assert!(!h.tick(now), "pass 1 polls RX after exhausting park budget");
    assert_eq!(
        h.sessions.front_pending_delta().map(|d| (&d.key, d.kind)),
        Some((&k, SessionDeltaKind::Open)),
        "FIXTURE: budget exit must leave Open(K) at the exact ring front"
    );
    assert_eq!(
        h.sessions.front_delta_seq(),
        Some(open_k_seq),
        "FIXTURE: front_delta_seq must equal Close(K)'s exact watermark"
    );
    assert_eq!(
        h.deferred_expiry_overflow_deltas.len(),
        1,
        "#19064 F1a: Close(K) must stay deferred when front_delta_seq == wm"
    );
    assert_eq!(
        h.flushed_closes_for(&k),
        0,
        "#19064 F1a: Close(K) must not overtake Open(K) at exact watermark equality"
    );

    // Pass 2: Open(K) flushes first, front_delta_seq advances past wm, and
    // Close(K) retires on the same pass in exact [Open, Close] order.
    now += TICK_NS;
    assert!(!h.tick(now), "pass 2 polls RX");
    drop(held);
    assert!(
        h.deferred_expiry_overflow_deltas.is_empty(),
        "Close(K) retires once Open(K) has flushed"
    );
    let k_order: Vec<SessionDeltaKind> = h
        .flushed
        .iter()
        .filter(|d| d.key == k)
        .map(|d| d.kind)
        .collect();
    assert_eq!(
        k_order,
        vec![SessionDeltaKind::Open, SessionDeltaKind::Close]
    );
}

/// #19064 (Seat 3 F1b-1): on a non-empty ring, the overflow fairness slice
/// retires at most `CLOSE_OVERFLOW_FAIR_SLICE` (256) eligible Closes per pass.
#[test]
fn overflow_fairness_slice_caps_at_256_per_non_empty_ring_pass_19064() {
    let mut h = Harness19026::new();
    let blocked_keys: Vec<SessionKey> = (0..250u32).map(|i| key_19064(77, i)).collect();
    let held = crate::afxdp::bpf_map::global_tuple_gate()
        .try_acquire_installs(blocked_keys.clone())
        .expect("hold blocked keys");

    // Seed 1 blocked Close (seq 1) and 300 free overflow Closes (wm = 1).
    let mut next_blocked = 0usize;
    let mut next_open = 0u32;
    h.queue_close(blocked_keys[next_blocked].clone(), 0x1906_f000);
    next_blocked += 1;

    let overflow_total = super::close_barrier::CLOSE_OVERFLOW_FAIR_SLICE + 44;
    let mut producer = SessionTable::new();
    for i in 0..overflow_total as u32 {
        producer.emit_close_delta_with_origin(
            key_19064(79, i),
            decision_19026(),
            metadata_19026(),
            SessionOrigin::ForwardFlow,
            false,
            0x1906_f500 + u64::from(i),
        );
    }
    h.deferred_expiry_overflow_deltas = producer.drain_deltas(4096);
    assert_eq!(h.deferred_expiry_overflow_deltas.len(), overflow_total);

    // Tick 0 holds RX and stamps wm = 1 on all 300 overflow Closes.
    let mut now = BASE_NS;
    assert!(h.tick(now), "FIXTURE: tick 0 holds RX");

    // Enqueue 180 interleaved (free_open, blocked_close) pairs (seqs >= 2 > wm)
    // so pass 1 exhausts CLOSE_PARK_PASS_BUDGET with a non-empty ring and
    // front_delta_seq > wm.
    for _ in 0..180 {
        h.queue_open(key_19064(78, next_open));
        next_open += 1;
        h.queue_close(
            blocked_keys[next_blocked].clone(),
            0x1906_f000 + next_blocked as u64,
        );
        next_blocked += 1;
    }

    now += super::close_barrier::CLOSE_PERMIT_BARRIER_NS;
    assert!(!h.tick(now), "pass 1 polls RX");
    assert!(
        h.sessions.has_pending_deltas(),
        "FIXTURE: ring must remain non-empty after pass 1"
    );
    assert_eq!(
        h.deferred_expiry_overflow_deltas.len(),
        overflow_total - super::close_barrier::CLOSE_OVERFLOW_FAIR_SLICE,
        "#19064 F1b-1: non-empty-ring fairness slice must cap at CLOSE_OVERFLOW_FAIR_SLICE (256)"
    );

    // Pass 2 retires the remaining 44 eligible overflow Closes.
    now += TICK_NS;
    assert!(!h.tick(now), "pass 2 polls RX");
    drop(held);
    assert!(
        h.deferred_expiry_overflow_deltas.is_empty(),
        "remaining 44 overflow Closes retire on pass 2"
    );
    let flushed_overflow = h
        .flushed
        .iter()
        .filter(|d| d.kind == SessionDeltaKind::Close)
        .count();
    assert_eq!(flushed_overflow, overflow_total);
}

/// #19064 (Seat 3 F1b-2): on a near-full ring (`ring_room < eligible_overflow`),
/// the fairness slice caps by `delta_ring_room()` so a lost permit race in
/// `flush_deltas` produces ZERO `delta_drops`, AND stamps the requeued chunk
/// with `seq = 0` so it retires strictly before the remaining overflow suffix.
#[test]
fn overflow_fairness_slice_caps_by_ring_room_and_stamps_seq_zero_on_requeue_19064() {
    let mut h = Harness19026::new();
    let blocked_keys: Vec<SessionKey> = (0..32u32).map(|i| key_19064(80, i)).collect();
    let held_ring = crate::afxdp::bpf_map::global_tuple_gate()
        .try_acquire_installs(blocked_keys.clone())
        .expect("hold ring blocked keys");

    // Seed bc_0 (seq 1) and 64 free overflow Closes (wm = 1).
    let ov_keys: Vec<SessionKey> = (0..64u32).map(|i| key_19064(82, i)).collect();
    h.queue_close(blocked_keys[0].clone(), 0x1907_0000);
    let mut producer = SessionTable::new();
    for (i, k) in ov_keys.iter().enumerate() {
        producer.emit_close_delta_with_origin(
            k.clone(),
            decision_19026(),
            metadata_19026(),
            SessionOrigin::ForwardFlow,
            false,
            0x1907_1000 + i as u64,
        );
    }
    h.deferred_expiry_overflow_deltas = producer.drain_deltas(4096);
    assert_eq!(h.deferred_expiry_overflow_deltas.len(), 64);

    // Tick 0 holds RX and stamps wm = 1 on all 64 overflow Closes.
    let mut now = BASE_NS;
    assert!(h.tick(now), "FIXTURE: tick 0 holds RX");

    // Fill the ring to MAX_SESSION_DELTAS (4096):
    // 16 (free_open, blocked_close) pairs (32 deltas) + 4063 free_opens.
    // Pass 1 parks bc_0 (-1) + flushes 16 free_opens & parks 16 blocked_closes (-32),
    // exhausting CLOSE_PARK_PASS_BUDGET with ring_room == 33 (< 64 < 256).
    let mut next_open = 0u32;
    for i in 1..=16usize {
        h.queue_open(key_19064(81, next_open));
        next_open += 1;
        h.queue_close(blocked_keys[i].clone(), 0x1907_0000 + i as u64);
    }
    while h.sessions.pending_delta_count() < crate::session::MAX_SESSION_DELTAS {
        h.queue_open(key_19064(81, next_open));
        next_open += 1;
    }
    assert_eq!(h.sessions.delta_ring_room(), 0, "FIXTURE: ring starts full");

    // Pass 1: flush_deltas loses the permit race ONLY for the overflow slice
    // (headed by ov_keys[0]) and requeues the entire slice to the ring front.
    now += super::close_barrier::CLOSE_PERMIT_BARRIER_NS;
    let ov0 = ov_keys[0].clone();
    let mut requeued_slice_len = 0usize;
    let mut flushed_pass1: Vec<SessionDelta> = Vec::new();
    let mut flush_pass1 = |sessions: &mut SessionTable,
                           _: &mut [BindingWorker],
                           _: &mut bool,
                           deltas: &[SessionDelta]| {
        if deltas.first().is_some_and(|d| d.key == ov0) {
            requeued_slice_len = deltas.len();
            let ok = sessions.requeue_deltas_front(deltas);
            assert!(
                ok,
                "#19064 F1b-2: requeue of ring_room-capped overflow slice must not drop"
            );
            return;
        }
        flushed_pass1.extend(deltas.iter().cloned());
    };
    assert!(!h.tick_with_flush(now, &mut flush_pass1), "pass 1 polls RX");
    h.flushed.extend(flushed_pass1);

    assert_eq!(
        requeued_slice_len, 33,
        "FIXTURE: fairness slice must be capped to exact ring_room (33)"
    );
    assert_eq!(
        h.sessions.delta_drops(),
        0,
        "#19064 F1b-2: ring_room cap prevents any delta drops on overflow flush requeue"
    );
    assert_eq!(
        h.sessions.front_delta_seq(),
        Some(0),
        "#19064 F1b-2: requeued overflow chunk must be stamped seq=0"
    );
    assert_eq!(
        h.deferred_expiry_overflow_deltas.len(),
        64 - 33,
        "remaining 31 overflow Closes stay deferred"
    );

    // Pass 2: hold the 16 even entries ov_keys[0, 2, ..., 30] so pass 2 exhausts
    // CLOSE_PARK_PASS_BUDGET while leaving free ov_keys[31] and ov_keys[32] at
    // the ring front. Because they carry seq=0 <= wm (1), ov_keys[33..64] MUST
    // NOT overtake them on pass 2 (kills removing `stamp_front_delta_seqs`).
    let even_ov: Vec<SessionKey> = (0..16usize).map(|i| ov_keys[i * 2].clone()).collect();
    let held_even_ov = crate::afxdp::bpf_map::global_tuple_gate()
        .try_acquire_installs(even_ov)
        .expect("hold even requeued overflow Closes");
    now += TICK_NS;
    assert!(!h.tick(now), "pass 2 polls RX");
    assert_eq!(
        h.sessions.front_pending_delta().map(|d| d.key.clone()),
        Some(ov_keys[31].clone()),
        "FIXTURE: pass 2 budget exit leaves ov_keys[31] at ring front"
    );
    assert_eq!(
        h.sessions.front_delta_seq(),
        Some(0),
        "#19064 F1b-2: ov_keys[31] still carries seq=0"
    );
    assert_eq!(
        h.deferred_expiry_overflow_deltas.len(),
        31,
        "#19064 F1b-2: remaining overflow suffix must wait behind seq=0 requeued chunk"
    );
    assert_eq!(
        h.flushed_closes_for(&ov_keys[33]),
        0,
        "#19064 F1b-2: ov_keys[33] must not overtake ov_keys[31..=32]"
    );

    // Pass 3: ov_keys[31..=32] flush first, then ov_keys[33..64] retire.
    now += TICK_NS;
    assert!(!h.tick(now), "pass 3 polls RX");
    drop(held_even_ov);
    drop(held_ring);
    assert!(h.deferred_expiry_overflow_deltas.is_empty());
    let pos_31 = h
        .flushed
        .iter()
        .position(|d| d.key == ov_keys[31])
        .expect("ov_keys[31] flushed");
    let pos_32 = h
        .flushed
        .iter()
        .position(|d| d.key == ov_keys[32])
        .expect("ov_keys[32] flushed");
    let pos_33 = h
        .flushed
        .iter()
        .position(|d| d.key == ov_keys[33])
        .expect("ov_keys[33] flushed");
    assert!(
        pos_31 < pos_33 && pos_32 < pos_33,
        "#19064 F1b-2: requeued chunk [ov31@{pos_31}, ov32@{pos_32}] must retire strictly before suffix ov33@{pos_33}"
    );
    assert_eq!(h.sessions.delta_drops(), 0);
}

/// #19064 (Seat 3 F1b-3): covers BOTH blocked paths inside the non-empty-ring
/// overflow fairness slice: (a) `head_blocked` (`housekeeping.rs:394-410`) and
/// (b) partial `handled < slice_len` (`housekeeping.rs:435-452`).
#[test]
fn overflow_fairness_slice_handles_head_blocked_and_partial_blocked_19064() {
    let mut h = Harness19026::new();
    let ring_blocked: Vec<SessionKey> = (0..120u32).map(|i| key_19064(83, i)).collect();
    let held_ring = crate::afxdp::bpf_map::global_tuple_gate()
        .try_acquire_installs(ring_blocked.clone())
        .expect("hold ring blocked keys");

    let ov_blocked_head = key_19064(85, 0);
    let ov_free_1 = key_19064(85, 1);
    let ov_free_2 = key_19064(85, 2);
    let ov_blocked_mid = key_19064(85, 3);
    let ov_free_4 = key_19064(85, 4);
    let held_ov_head = crate::afxdp::bpf_map::global_tuple_gate()
        .try_acquire_installs([ov_blocked_head.clone()])
        .expect("hold ov_blocked_head");
    let held_ov_mid = crate::afxdp::bpf_map::global_tuple_gate()
        .try_acquire_installs([ov_blocked_mid.clone()])
        .expect("hold ov_blocked_mid");

    // Seed bc_0 (seq 1) and overflow [blocked_head, free_1, free_2, blocked_mid, free_4].
    h.queue_close(ring_blocked[0].clone(), 0x1907_2000);
    let mut producer = SessionTable::new();
    for (idx, k) in [
        &ov_blocked_head,
        &ov_free_1,
        &ov_free_2,
        &ov_blocked_mid,
        &ov_free_4,
    ]
    .into_iter()
    .enumerate()
    {
        producer.emit_close_delta_with_origin(
            k.clone(),
            decision_19026(),
            metadata_19026(),
            SessionOrigin::ForwardFlow,
            false,
            0x1907_2500 + idx as u64,
        );
    }
    h.deferred_expiry_overflow_deltas = producer.drain_deltas(64);

    // Tick 0 holds RX and stamps wm = 1 on all 5 overflow Closes.
    let mut now = BASE_NS;
    assert!(h.tick(now), "FIXTURE: tick 0 holds RX");

    // Enqueue 100 (free_open, blocked_close) pairs (seqs >= 2 > wm) so multiple
    // passes exit drain_ring_bounded with a non-empty ring and front_seq > wm.
    let mut next_open = 0u32;
    for i in 1..=100usize {
        h.queue_open(key_19064(84, next_open));
        next_open += 1;
        h.queue_close(ring_blocked[i].clone(), 0x1907_2000 + i as u64);
    }

    // Pass 1 exercises `head_blocked`: ov_blocked_head is parked out of the
    // overflow suffix while the ring stays non-empty.
    now += super::close_barrier::CLOSE_PERMIT_BARRIER_NS;
    assert!(!h.tick(now), "pass 1 polls RX");
    assert!(
        h.sessions.has_pending_deltas(),
        "FIXTURE: ring non-empty on pass 1"
    );
    assert!(
        h.close_barrier
            .parked
            .iter()
            .any(|d| d.key == ov_blocked_head),
        "#19064 F1b-3a: head_blocked overflow Close must be parked"
    );
    assert_eq!(
        h.deferred_expiry_overflow_deltas.len(),
        4,
        "4 overflow Closes remain after parking head_blocked"
    );

    // Pass 2 exercises partial `handled < slice_len`: ov_free_1 and ov_free_2
    // flush, ov_blocked_mid is parked, and ov_free_4 remains deferred.
    now += TICK_NS;
    assert!(!h.tick(now), "pass 2 polls RX");
    assert!(
        h.sessions.has_pending_deltas(),
        "FIXTURE: ring non-empty on pass 2"
    );
    assert_eq!(h.flushed_closes_for(&ov_free_1), 1);
    assert_eq!(h.flushed_closes_for(&ov_free_2), 1);
    assert!(
        h.close_barrier
            .parked
            .iter()
            .any(|d| d.key == ov_blocked_mid),
        "#19064 F1b-3b: partial-slice blocked overflow Close must be parked"
    );
    assert_eq!(
        h.deferred_expiry_overflow_deltas
            .iter()
            .map(|d| d.key.clone())
            .collect::<Vec<_>>(),
        vec![ov_free_4.clone()],
        "only ov_free_4 remains in deferred_expiry_overflow_deltas"
    );

    // Pass 3 retires ov_free_4 on a still-non-empty ring; releasing the held
    // overflow permits retires both parked overflow Closes.
    now += TICK_NS;
    assert!(!h.tick(now), "pass 3 polls RX");
    assert!(h.deferred_expiry_overflow_deltas.is_empty());
    assert_eq!(h.flushed_closes_for(&ov_free_4), 1);

    drop(held_ov_head);
    drop(held_ov_mid);
    now += TICK_NS;
    assert!(!h.tick(now), "pass 4 retires freed parked overflow Closes");
    drop(held_ring);
    assert_eq!(h.flushed_closes_for(&ov_blocked_head), 1);
    assert_eq!(h.flushed_closes_for(&ov_blocked_mid), 1);
}

/// #19064 (Seat 3 F2a): deterministic unit test for `close_permits_available` /
/// `close_permits_available_on` pinning `Open`, `purge_retirement = false/true`
/// across fwd-held, rev-held, and map-wide clear fence, AND proving strictly
/// read-only zero-mutation behavior (no shard entries inserted, no admissions).
#[test]
fn close_permits_available_is_read_only_and_honors_purge_and_clear_fence_19064() {
    let gate = Arc::new(crate::afxdp::bpf_map::TupleGate::new());
    let k = key_19064(86, 1);
    let rev = crate::session::reverse_session_key(&k, decision_19026().nat);

    let mut tbl = SessionTable::new();
    tbl.emit_open_delta_with_origin(
        k.clone(),
        decision_19026(),
        metadata_19026(),
        SessionOrigin::ForwardFlow,
        false,
    );
    tbl.emit_close_delta_with_origin(
        k.clone(),
        decision_19026(),
        metadata_19026(),
        SessionOrigin::ForwardFlow,
        false,
        8601,
    );
    tbl.emit_close_delta_with_origin(
        k.clone(),
        decision_19026(),
        metadata_19026(),
        SessionOrigin::ForwardFlow,
        true,
        8602,
    );
    let drained = tbl.drain_deltas(8);
    let open = &drained[0];
    let normal_close = &drained[1];
    let purge_close = &drained[2];

    // Idle gate: all return true AND zero shard entries / admissions created.
    assert!(super::close_barrier::close_permits_available_on(
        &gate, open
    ));
    assert!(super::close_barrier::close_permits_available_on(
        &gate,
        normal_close
    ));
    assert!(super::close_barrier::close_permits_available_on(
        &gate,
        purge_close
    ));
    let p_fwd = gate.probe(&k);
    let p_rev = gate.probe(&rev);
    assert_eq!(
        (p_fwd.state, p_fwd.shard_len, p_fwd.admitted),
        ("absent", 0, 0),
        "close_permits_available must not insert shard entries or mutate TupleGate"
    );
    assert_eq!(
        (p_rev.state, p_rev.shard_len, p_rev.admitted),
        ("absent", 0, 0)
    );

    // Forward key held: Open still true; both normal and purge Close return false.
    let held_fwd = gate
        .try_acquire_installs([k.clone()])
        .expect("hold forward key");
    assert!(super::close_barrier::close_permits_available_on(
        &gate, open
    ));
    assert!(!super::close_barrier::close_permits_available_on(
        &gate,
        normal_close
    ));
    assert!(!super::close_barrier::close_permits_available_on(
        &gate,
        purge_close
    ));
    drop(held_fwd);

    // Reverse key held: normal Close returns false, purge_retirement Close returns true!
    let held_rev = gate
        .try_acquire_installs([rev.clone()])
        .expect("hold reverse key");
    assert!(super::close_barrier::close_permits_available_on(
        &gate, open
    ));
    assert!(
        !super::close_barrier::close_permits_available_on(&gate, normal_close),
        "normal Close fences both forward and reverse keys"
    );
    assert!(
        super::close_barrier::close_permits_available_on(&gate, purge_close),
        "purge_retirement Close fences forward key only"
    );
    drop(held_rev);

    // Map-wide clear fence: Open still true; both Close kinds return false.
    let clear_fence = gate.begin_clear().expect("acquire clear fence");
    assert!(super::close_barrier::close_permits_available_on(
        &gate, open
    ));
    assert!(!super::close_barrier::close_permits_available_on(
        &gate,
        normal_close
    ));
    assert!(!super::close_barrier::close_permits_available_on(
        &gate,
        purge_close
    ));
    drop(clear_fence);

    // Still zero residual shard entries / admissions after probes.
    assert!(super::close_barrier::close_permits_available_on(
        &gate,
        normal_close
    ));
    assert_eq!(
        (
            gate.probe(&k).state,
            gate.probe(&k).shard_len,
            gate.probe(&k).admitted
        ),
        ("absent", 0, 0)
    );

    // Also pin the global-gate wrapper (`close_permits_available`) with a unique key.
    let gk = key_19064(86, 2);
    let grev = crate::session::reverse_session_key(&gk, decision_19026().nat);
    let mut gtbl = SessionTable::new();
    gtbl.emit_close_delta_with_origin(
        gk.clone(),
        decision_19026(),
        metadata_19026(),
        SessionOrigin::ForwardFlow,
        false,
        8603,
    );
    gtbl.emit_close_delta_with_origin(
        gk.clone(),
        decision_19026(),
        metadata_19026(),
        SessionOrigin::ForwardFlow,
        true,
        8604,
    );
    let gdrained = gtbl.drain_deltas(4);
    assert!(super::close_barrier::close_permits_available(&gdrained[0]));
    assert_eq!(
        crate::afxdp::bpf_map::global_tuple_gate().probe(&gk).state,
        "absent"
    );
    let gheld_rev = crate::afxdp::bpf_map::global_tuple_gate()
        .try_acquire_installs([grev])
        .expect("hold global reverse key");
    assert!(!super::close_barrier::close_permits_available(&gdrained[0]));
    assert!(super::close_barrier::close_permits_available(&gdrained[1]));
    drop(gheld_rev);
}

/// #19064 (Seat 3 F2b): unit test for `ParkedCloseQueue::cancel` and
/// `unlink_and_free` covering middle key, tail key, partial same-key cancel,
/// `free_slots` reuse, rotation, restore, and full drain to empty.
#[test]
fn parked_close_queue_cancel_middle_tail_and_partial_same_key_19064() {
    let make_close = |key: SessionKey, session_id: u64| {
        let mut tbl = SessionTable::new();
        tbl.emit_close_delta_with_origin(
            key,
            decision_19026(),
            metadata_19026(),
            SessionOrigin::ForwardFlow,
            false,
            session_id,
        );
        tbl.drain_deltas(1).pop().expect("one close delta")
    };

    let k0 = key_19064(87, 0);
    let k1 = key_19064(87, 1);
    let k2 = key_19064(87, 2);
    let k3 = key_19064(87, 3);
    let k4 = key_19064(87, 4);

    let mut q = super::close_barrier::ParkedCloseQueue::default();
    q.push(make_close(k0.clone(), 10));
    q.push(make_close(k1.clone(), 20));
    q.push(make_close(k2.clone(), 30));
    q.push(make_close(k2.clone(), 31));
    q.push(make_close(k3.clone(), 40));
    assert_eq!((q.len(), q.key_count()), (5, 4));

    // Non-matching key / non-matching session_id cancels nothing.
    q.cancel(&[(key_19064(87, 99), 999), (k0.clone(), 999)]);
    assert_eq!((q.len(), q.key_count()), (5, 4));

    // Cancel middle key k1 (unlinks middle node).
    q.cancel(&[(k1.clone(), 20)]);
    assert_eq!((q.len(), q.key_count()), (4, 3));
    let ids: Vec<u64> = q.iter().map(|d| d.session_id).collect();
    assert_eq!(ids, vec![10, 30, 31, 40]);

    // Cancel tail key k3 (unlinks tail node).
    q.cancel(&[(k3.clone(), 40)]);
    assert_eq!((q.len(), q.key_count()), (3, 2));
    let ids: Vec<u64> = q.iter().map(|d| d.session_id).collect();
    assert_eq!(ids, vec![10, 30, 31]);

    // Push k4 to exercise `free_slots` reuse + `link_tail` after tail unlink.
    q.push(make_close(k4.clone(), 50));
    assert_eq!((q.len(), q.key_count()), (4, 3));
    let ids: Vec<u64> = q.iter().map(|d| d.session_id).collect();
    assert_eq!(ids, vec![10, 30, 31, 50]);

    // Cancel 1 of 2 Closes on shared key k2: k2 remains linked with id 31.
    q.cancel(&[(k2.clone(), 30)]);
    assert_eq!((q.len(), q.key_count()), (3, 3));
    let ids: Vec<u64> = q.iter().map(|d| d.session_id).collect();
    assert_eq!(ids, vec![10, 31, 50]);

    // Rotate head k0 to tail -> [k2(31), k4(50), k0(10)].
    q.rotate_front_to_back();
    assert_eq!(q.front_delta().map(|d| d.session_id), Some(31));
    let ids: Vec<u64> = q.iter().map(|d| d.session_id).collect();
    assert_eq!(ids, vec![31, 50, 10]);

    // Pop + restore_front_delta_and_rotate -> [k4(50), k0(10), k2(31)].
    let (slot_idx, d31) = q.pop_front_delta_of_head_key().expect("pop k2");
    assert_eq!(d31.session_id, 31);
    q.restore_front_delta_and_rotate(slot_idx, d31);
    let ids: Vec<u64> = q.iter().map(|d| d.session_id).collect();
    assert_eq!(ids, vec![50, 10, 31]);

    // Retire survivors in exact order.
    let mut retired = Vec::new();
    while let Some((idx, delta)) = q.pop_front_delta_of_head_key() {
        retired.push(delta.session_id);
        assert!(!q.finish_head_retirement(idx));
    }
    assert_eq!(retired, vec![50, 10, 31]);
    assert!(q.is_empty());
    assert_eq!(q.key_count(), 0);

    // Reusable after empty-reset in `unlink_and_free`.
    q.push(make_close(k1, 60));
    assert_eq!((q.len(), q.key_count()), (1, 1));
    assert_eq!(q.front_delta().map(|d| d.session_id), Some(60));
}

/// #19064 (Seat 3 F4): `CLOSE_PERMIT_BARRIER_MAX_DEBT_NS` clamp mutant kill.
/// A 50 ms OS preemption stall during a single held tick must clamp accumulated
/// debt to `CLOSE_PERMIT_BARRIER_MAX_DEBT_NS` (3 ms) rather than charging
/// 150 ms, so after 3 ms of RX polling the next blocked Close re-arms `HoldRx`.
#[test]
fn max_debt_clamp_recovers_hold_rx_after_preemption_stall_19064() {
    let mut h = Harness19026::new();
    let k0 = key_19064(88, 0);
    let k1 = key_19064(88, 1);
    let held = crate::afxdp::bpf_map::global_tuple_gate()
        .try_acquire_installs([k0.clone(), k1.clone()])
        .expect("hold k0 and k1");

    // Tick 0: blocked Close(k0) enters HoldRx.
    let mut now = BASE_NS;
    h.queue_close(k0, 0x1907_8800);
    assert!(h.tick(now), "FIXTURE: initial blocked Close holds RX");

    // Tick 1: 50 ms OS preemption stall between held tick 0 and tick 1.
    // Debt charges min(50ms * 3, 3ms) = 3ms and parks k0.
    now += 50_000_000;
    assert!(!h.tick(now), "post-preemption tick parks k0 and polls RX");
    assert_eq!(h.close_barrier.parked.len(), 1);

    // After CLOSE_PERMIT_BARRIER_MAX_DEBT_NS (3 ms) of RX polling, clamped debt
    // has drained back to 0 so a fresh blocked Close(k1) re-arms HoldRx.
    now += super::close_barrier::CLOSE_PERMIT_BARRIER_MAX_DEBT_NS;
    h.queue_close(k1, 0x1907_8801);
    let held_again = h.tick(now);
    drop(held);
    assert!(
        held_again,
        "#19064 F4: after 3 ms RX cooldown, clamped hold debt must reach 0 and re-arm HoldRx"
    );
    assert_eq!(
        h.close_barrier.parked.len(),
        1,
        "k1 must be held (not parked) once clamped cooldown has cleared"
    );
}
