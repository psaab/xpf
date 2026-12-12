//! #19473: `restamp_shared_forward_wire_established` must NEVER insert an
//! ownerless forward-wire alias from a stale canonical snapshot taken under an
//! already-released `shared_sessions` lock, and must NEVER stamp a different
//! session's alias row Established when `entry.key != *forward_key`.
//!
//! Two deterministic two-thread interleaving cells mirror
//! `wire_lock_order_18658_tests`: a test-only hook immediately before
//! `restamp_shared_forward_wire_established` acquires
//! `shared_forward_wire_sessions` parks the restamp thread while a concurrent
//! thread tears down K1 (or tears down K1 and publishes K2 reusing the SNAT
//! tuple). Additional cells pin 2-way collision, 3-way retirement (#19179),
//! stale-NAT re-NAT (#19179), reverse-row rejection, and the zero-lock non-NAT
//! fast path.

use super::*;
use crate::session::{SessionOrigin, TcpHandshakeState};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Condvar, mpsc};
use std::time::{Duration, Instant};

struct PauseState {
    armed_wire_key: Option<SessionKey>,
    reached: bool,
    go: bool,
}

static PAUSE: Mutex<PauseState> = Mutex::new(PauseState {
    armed_wire_key: None,
    reached: false,
    go: false,
});
static PAUSE_CV: Condvar = Condvar::new();
/// Serializes cells sharing `PAUSE`.
static CELL: Mutex<()> = Mutex::new(());

fn pause_state() -> std::sync::MutexGuard<'static, PauseState> {
    PAUSE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

struct ArmGuard;

impl Drop for ArmGuard {
    fn drop(&mut self) {
        let mut state = pause_state();
        state.armed_wire_key = None;
        state.go = true;
        PAUSE_CV.notify_all();
    }
}

fn arm(wire_key: SessionKey) -> ArmGuard {
    let mut state = pause_state();
    *state = PauseState {
        armed_wire_key: Some(wire_key),
        reached: false,
        go: false,
    };
    ArmGuard
}

fn wait_on(
    mut state: std::sync::MutexGuard<'static, PauseState>,
    timeout: Duration,
    ready: impl Fn(&PauseState) -> bool,
) -> (std::sync::MutexGuard<'static, PauseState>, bool) {
    let deadline = Instant::now() + timeout;
    while !ready(&state) {
        let now = Instant::now();
        if now >= deadline {
            return (state, false);
        }
        state = PAUSE_CV
            .wait_timeout(state, deadline - now)
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .0;
    }
    (state, true)
}

fn wait_for(timeout: Duration, ready: impl Fn(&PauseState) -> bool) -> bool {
    wait_on(pause_state(), timeout, ready).1
}

/// Test-only hook called by `restamp_shared_forward_wire_established` right
/// before it acquires `shared_forward_wire_sessions` (the former Phase 1 ->
/// Phase 2 boundary). A no-op unless armed for a wire key in `established_keys`.
pub(in crate::afxdp) fn before_wire_lock(
    established_keys: &[(SessionKey, crate::nat::NatDecision)],
) {
    let mut state = pause_state();
    let Some(armed) = state.armed_wire_key.as_ref() else {
        return;
    };
    let matches = established_keys.iter().any(|(forward_key, nat)| {
        let wire_key = crate::session::forward_wire_key(forward_key, *nat);
        wire_key != *forward_key && wire_key == *armed
    });
    if !matches {
        return;
    }
    state.reached = true;
    PAUSE_CV.notify_all();
    let _ = wait_on(state, Duration::from_secs(10), |s| s.go);
}

type Maps = (
    std::sync::Arc<crate::afxdp::ShardedSharedSessions>,
    Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    SharedSessionOwnerRgIndexes,
);

fn maps() -> Maps {
    (
        std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new()),
        Arc::new(Mutex::new(FastMap::default())),
        Arc::new(Mutex::new(FastMap::default())),
        SharedSessionOwnerRgIndexes::default(),
    )
}

fn key(src_last: u8, src_port: u16) -> SessionKey {
    SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: crate::ip_proto::PROTO_TCP,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, src_last)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200)),
        src_port,
        dst_port: 5211,
        discriminator: Default::default(),
        routing_domain: 0,
    }
}

fn snat(port: u16) -> crate::nat::NatDecision {
    crate::nat::NatDecision {
        rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(172, 16, 80, 8))),
        rewrite_src_port: Some(port),
        ..crate::nat::NatDecision::default()
    }
}

fn row(
    key: &SessionKey,
    nat: crate::nat::NatDecision,
    stage: u8,
    session_id: u64,
    owner_rg_id: i32,
    is_reverse: bool,
) -> SyncedSessionEntry {
    SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
        sibling_last_seen_ns: 0,
        last_served_ns: 0,
        key: key.clone(),
        decision: crate::session::SessionDecision {
            resolution: crate::afxdp::ForwardingResolution {
                disposition: crate::afxdp::ForwardingDisposition::ForwardCandidate,
                local_ifindex: 0,
                egress_ifindex: 12,
                tx_ifindex: 12,
                tunnel_endpoint_id: 0,
                next_hop: None,
                neighbor_mac: None,
                src_mac: None,
                tx_vlan_id: 0,
                source_ifindex: 0,
                route_mtu: 0,
                transport_route_mtu: 0,
                outer_egress_ifindex: 0,
            },
            nat,
            install_table_domain: 0,
            install_table_check: 0,
        },
        metadata: crate::session::SessionMetadata {
            peer_egress_ifindex: None,
            forward_wire_alias_origin: false,
            ingress_zone: 1,
            egress_zone: 2,
            ingress_zone_check: 0,
            egress_zone_check: 0,
            ingress_ifindex: 0,
            ingress_vlan_id: 0,
            forward_ingress_vlan_id: None,
            owner_rg_id,
            fabric_ingress: false,
            is_reverse,
            nat64_reverse: None,
            log_session_init: false,
            log_session_close: false,
            policy_id: 0,
            inactivity_timeout_ns: None,
            policy_counter_idx: 0,
            policy_counter: None,
            nat_scope_ifindex: None,
        },
        persistent_lease_hold: None,
        source_nat_static: None,
        leak_incarnation: 0,
        origin: SessionOrigin::ForwardFlow,
        protocol: crate::ip_proto::PROTO_TCP,
        tcp_flags: 0,
        generation: 0,
        session_id,
        tcp_close_class: 0,
        tcp_handshake_state: stage,
        rev_packets: 0,
        fwd_packets: 0,
        pptp_call_ids: 0,
    }
}

/// #19473 primary interleaving: a concurrent `remove_shared_session` runs
/// between restamp entry (formerly Phase 1 canonical snapshot) and acquiring
/// `shared_forward_wire_sessions`. Restamp MUST NOT resurrect an ownerless
/// alias for deleted K1, and a later session K2 reusing the SNAT tuple W MUST
/// resolve uniquely without being falsely marked ambiguous.
#[test]
fn restamp_concurrent_removal_never_resurrects_orphan_session_alias_19473() {
    let _cell = CELL.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let (shared, nat_map, wire_map, indexes) = maps();
    let pending = TcpHandshakeState::HandshakePending.to_wire();
    let established = TcpHandshakeState::Established.to_wire();
    let nat = snat(39473);
    let k1 = key(101, 41001);
    let k2 = key(102, 41002);
    let wire_key = forward_wire_key(&k1, nat);
    assert_ne!(wire_key, k1, "premise: SNAT produces a distinct wire key");
    assert_eq!(
        forward_wire_key(&k2, nat),
        wire_key,
        "premise: K2 reuses K1's SNAT wire tuple"
    );

    publish_shared_session(
        &shared,
        &nat_map,
        &wire_map,
        &indexes,
        &row(&k1, nat, pending, 1001, 1, false),
    );
    assert_eq!(
        lookup_shared_forward_wire_match(&wire_map, &indexes, &wire_key).map(|e| e.key),
        Some(k1.clone()),
        "premise: K1 initially owns W uniquely"
    );

    let _arm = arm(wire_key.clone());
    let (done_tx, done_rx) = mpsc::channel();
    {
        let wire_map = Arc::clone(&wire_map);
        let k1 = k1.clone();
        std::thread::spawn(move || {
            let transitioned = restamp_shared_forward_wire_established(&wire_map, &[(k1, nat)]);
            let _ = done_tx.send(transitioned);
        });
    }
    assert!(
        wait_for(Duration::from_secs(5), |s| s.reached),
        "fixture: restamp thread never reached before_wire_lock hook"
    );

    // Concurrent removal tears down K1 while restamp is parked before the wire lock.
    remove_shared_session(&shared, &nat_map, &wire_map, &indexes, &k1);
    assert!(!shared.lock_recover_for_test().contains_key(&k1));
    assert!(!lock_shared_recover(&wire_map).contains_key(&wire_key));

    // Release restamp thread and wait for completion.
    {
        let mut state = pause_state();
        state.go = true;
        PAUSE_CV.notify_all();
    }
    let transitioned = done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("restamp thread must complete without deadlock");

    assert!(
        transitioned.is_empty(),
        "#19473: restamp must not report a transition for deleted K1"
    );
    assert!(
        !lock_shared_recover(&wire_map).contains_key(&wire_key),
        "#19473: deleted K1 must NEVER be resurrected as an ownerless forward-wire alias"
    );
    {
        let wire_amb = lock_shared_recover(&indexes.wire_ambiguities);
        assert_eq!(wire_amb.wire_owner_count(&wire_key), 0);
        assert!(!wire_amb.contains(&wire_key));
        assert!(!wire_amb.is_unique_for(&wire_key, &k1));
    }
    assert!(
        !owner_rg_session_keys(&indexes.forward_wire_sessions, &[1]).contains(&wire_key),
        "#19473: owner-RG wire index must stay clean for deleted K1"
    );
    assert!(
        lock_shared_recover(&indexes.stage_counts_forward_wire_sessions)
            .get(&k1)
            .is_none(),
        "#19473: pruned stage-counts bucket for K1 must not be recreated"
    );

    // Downstream consequence proof: K2 reuses the same SNAT tuple W. On pre-fix
    // code, the orphaned K1 alias caused `wire_displaced = true` ->
    // `wire_ambiguities.mark(W)`, making lookup fail closed (None) for K2's life.
    publish_shared_session(
        &shared,
        &nat_map,
        &wire_map,
        &indexes,
        &row(&k2, nat, pending, 1002, 1, false),
    );
    assert_eq!(
        lookup_shared_forward_wire_match(&wire_map, &indexes, &wire_key).map(|e| (
            e.key,
            e.session_id,
            e.tcp_handshake_state
        )),
        Some((k2.clone(), 1002, pending)),
        "#19473: K2 reusing SNAT tuple W must resolve uniquely, not fail closed as ambiguous"
    );
    {
        let wire_amb = lock_shared_recover(&indexes.wire_ambiguities);
        assert!(!wire_amb.contains(&wire_key));
        assert!(wire_amb.is_unique_for(&wire_key, &k2));
        assert_eq!(wire_amb.wire_owner_count(&wire_key), 1);
    }

    // Positive control: restamping K2 itself advances K2's alias to Established.
    let k2_transitioned = restamp_shared_forward_wire_established(&wire_map, &[(k2.clone(), nat)]);
    assert_eq!(k2_transitioned, vec![(k2.clone(), nat)]);
    assert_eq!(
        lookup_shared_established_for_wire(&shared, &wire_map, &indexes, &wire_key)
            .map(|e| (e.key, e.tcp_handshake_state)),
        Some((k2.clone(), established)),
        "positive control: K2 must be adoptable once its own alias is restamped"
    );

    // Final teardown leaves zero state behind.
    remove_shared_session(&shared, &nat_map, &wire_map, &indexes, &k2);
    assert!(shared.lock_recover_for_test().is_empty());
    assert!(lock_shared_recover(&wire_map).is_empty());
    assert_eq!(
        lock_shared_recover(&indexes.wire_ambiguities).wire_owner_entry_count(),
        0
    );
}

/// #19473 secondary interleaving: K1 is removed AND a new session K2 reuses
/// SNAT tuple W (still HandshakePending) before K1's parked restamp acquires
/// `shared_forward_wire_sessions`. The update arm checks `entry.key == *forward_key`,
/// so K1's stale restamp must NOT advance K2's wire alias to Established.
#[test]
fn restamp_concurrent_snat_reuse_never_stamps_replacement_established_19473() {
    let _cell = CELL.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let (shared, nat_map, wire_map, indexes) = maps();
    let pending = TcpHandshakeState::HandshakePending.to_wire();
    let established = TcpHandshakeState::Established.to_wire();
    let nat = snat(39474);
    let k1 = key(103, 41003);
    let k2 = key(104, 41004);
    let wire_key = forward_wire_key(&k1, nat);
    assert_eq!(forward_wire_key(&k2, nat), wire_key);

    publish_shared_session(
        &shared,
        &nat_map,
        &wire_map,
        &indexes,
        &row(&k1, nat, pending, 2001, 1, false),
    );

    let _arm = arm(wire_key.clone());
    let (done_tx, done_rx) = mpsc::channel();
    {
        let wire_map = Arc::clone(&wire_map);
        let k1 = k1.clone();
        std::thread::spawn(move || {
            let transitioned = restamp_shared_forward_wire_established(&wire_map, &[(k1, nat)]);
            let _ = done_tx.send(transitioned);
        });
    }
    assert!(
        wait_for(Duration::from_secs(5), |s| s.reached),
        "fixture: restamp thread never reached before_wire_lock hook"
    );

    // Tear down K1 and immediately reuse W for K2 in HandshakePending.
    remove_shared_session(&shared, &nat_map, &wire_map, &indexes, &k1);
    publish_shared_session(
        &shared,
        &nat_map,
        &wire_map,
        &indexes,
        &row(&k2, nat, pending, 2002, 1, false),
    );

    {
        let mut state = pause_state();
        state.go = true;
        PAUSE_CV.notify_all();
    }
    let transitioned = done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("restamp thread must complete");

    assert!(
        transitioned.is_empty(),
        "#19473: stale K1 restamp must not report a transition on K2's slot"
    );
    let alias = lock_shared_recover(&wire_map)
        .get(&wire_key)
        .cloned()
        .expect("K2 alias present");
    assert_eq!(alias.key, k2);
    assert_eq!(alias.session_id, 2002);
    assert_eq!(
        alias.tcp_handshake_state, pending,
        "#19473: K1's stale restamp must NOT advance K2's wire alias to Established"
    );
    assert!(
        lookup_shared_established_for_wire(&shared, &wire_map, &indexes, &wire_key).is_none(),
        "#19473: HandshakePending K2 must not become prematurely adoptable"
    );

    // Positive control: restamping K2 advances K2 to Established.
    let k2_transitioned = restamp_shared_forward_wire_established(&wire_map, &[(k2.clone(), nat)]);
    assert_eq!(k2_transitioned, vec![(k2.clone(), nat)]);
    assert_eq!(
        lock_shared_recover(&wire_map)
            .get(&wire_key)
            .map(|e| e.tcp_handshake_state),
        Some(established)
    );
}

/// #19473 sibling invariants:
/// - 2-way collision: displaced owner K1 cannot stamp displacing occupant K2.
/// - 3-way retirement (#19179): once K1 departs and leaves `wire_map[W]` absent
///   for ambiguous `[K2, K3]`, restamping K2 must not fabricate a winner.
/// - Translation-changing republish (#19179): once K1 moves `T1 -> T2` and
///   retires W1, a stale caller passing `(K1, T1)` must not resurrect W1,
///   while `(K1, T2)` advances W2 in place.
/// - Reverse-row guard: a reverse entry stored under W is never stamped.
#[test]
fn restamp_preserves_collision_3way_drop_and_renatted_retirement_19473() {
    let pending = TcpHandshakeState::HandshakePending.to_wire();
    let established = TcpHandshakeState::Established.to_wire();

    // Subcase A + B: 2-way collision and 3-way retirement.
    {
        let (shared, nat_map, wire_map, indexes) = maps();
        let nat = snat(39475);
        let k1 = key(110, 42001);
        let k2 = key(111, 42002);
        let k3 = key(112, 42003);
        let w = forward_wire_key(&k1, nat);
        assert_eq!(forward_wire_key(&k2, nat), w);
        assert_eq!(forward_wire_key(&k3, nat), w);

        publish_shared_session(
            &shared,
            &nat_map,
            &wire_map,
            &indexes,
            &row(&k2, nat, pending, 3002, 2, false),
        );
        publish_shared_session(
            &shared,
            &nat_map,
            &wire_map,
            &indexes,
            &row(&k3, nat, pending, 3003, 3, false),
        );
        publish_shared_session(
            &shared,
            &nat_map,
            &wire_map,
            &indexes,
            &row(&k1, nat, pending, 3001, 1, false),
        );

        // K1 occupies W; restamping K2 must not stamp K1 Established.
        assert!(
            restamp_shared_forward_wire_established(&wire_map, &[(k2.clone(), nat)]).is_empty()
        );
        assert_eq!(
            lock_shared_recover(&wire_map)
                .get(&w)
                .map(|e| (e.key.clone(), e.tcp_handshake_state)),
            Some((k1.clone(), pending))
        );

        // Removing K1 drops W without fabricating a winner while [K2, K3] stay ambiguous.
        remove_shared_session(&shared, &nat_map, &wire_map, &indexes, &k1);
        assert!(!lock_shared_recover(&wire_map).contains_key(&w));
        assert!(
            restamp_shared_forward_wire_established(&wire_map, &[(k2.clone(), nat)]).is_empty()
        );
        assert!(
            !lock_shared_recover(&wire_map).contains_key(&w),
            "#19473: restamp must not fabricate a winner in an empty 3-way ambiguous slot"
        );
    }

    // Subcase C: #19179 translation-changing republish (T1 -> T2).
    {
        let (shared, nat_map, wire_map, indexes) = maps();
        let k1 = key(113, 42004);
        let t1 = snat(39476);
        let t2 = snat(39477);
        let w1 = forward_wire_key(&k1, t1);
        let w2 = forward_wire_key(&k1, t2);
        assert_ne!(w1, w2);

        publish_shared_session(
            &shared,
            &nat_map,
            &wire_map,
            &indexes,
            &row(&k1, t1, pending, 3010, 1, false),
        );
        publish_shared_session(
            &shared,
            &nat_map,
            &wire_map,
            &indexes,
            &row(&k1, t2, pending, 3011, 1, false),
        );
        assert!(!lock_shared_recover(&wire_map).contains_key(&w1));
        assert!(lock_shared_recover(&wire_map).contains_key(&w2));

        // Stale caller holding T1 must not resurrect retired W1.
        assert!(restamp_shared_forward_wire_established(&wire_map, &[(k1.clone(), t1)]).is_empty());
        assert!(
            !lock_shared_recover(&wire_map).contains_key(&w1),
            "#19473: stale T1 restamp must never resurrect retired W1"
        );
        assert_eq!(
            lock_shared_recover(&indexes.wire_ambiguities).wire_owner_count(&w1),
            0
        );

        // Positive control: current T2 advances W2 in place.
        assert_eq!(
            restamp_shared_forward_wire_established(&wire_map, &[(k1.clone(), t2)]),
            vec![(k1.clone(), t2)]
        );
        assert_eq!(
            lock_shared_recover(&wire_map)
                .get(&w2)
                .map(|e| e.tcp_handshake_state),
            Some(established)
        );
    }

    // Subcase D: reverse row at W is never stamped.
    {
        let (_, _, wire_map, _) = maps();
        let k1 = key(114, 42005);
        let nat = snat(39478);
        let w = forward_wire_key(&k1, nat);
        lock_shared_recover(&wire_map).insert(w.clone(), row(&k1, nat, pending, 3020, 1, true));
        assert!(
            restamp_shared_forward_wire_established(&wire_map, &[(k1.clone(), nat)]).is_empty()
        );
        assert_eq!(
            lock_shared_recover(&wire_map)
                .get(&w)
                .map(|e| e.tcp_handshake_state),
            Some(pending)
        );
    }
}

/// #19473 HPC fast-path control: empty or untranslated (`wire_key == key`)
/// batches return without acquiring `shared_forward_wire_sessions`, and a
/// steady-state already-Established NAT'd alias reports no duplicate transition.
#[test]
fn restamp_non_nat_batch_takes_no_wire_lock_19473() {
    let (shared, nat_map, wire_map, indexes) = maps();
    let k_plain = key(120, 43001);
    let k_nat = key(121, 43002);
    let no_nat = crate::nat::NatDecision::default();
    let nat = snat(39479);
    let pending = TcpHandshakeState::HandshakePending.to_wire();
    let established = TcpHandshakeState::Established.to_wire();

    publish_shared_session(
        &shared,
        &nat_map,
        &wire_map,
        &indexes,
        &row(&k_nat, nat, pending, 4001, 1, false),
    );

    // Hold the wire map lock on this thread while a helper runs empty and
    // non-NAT restamps. If either tried to acquire `wire_map`, it would block.
    let hold = lock_shared_recover(&wire_map);
    let (tx, rx) = mpsc::channel();
    {
        let wire_map = Arc::clone(&wire_map);
        let k_plain = k_plain.clone();
        std::thread::spawn(move || {
            let empty = restamp_shared_forward_wire_established(&wire_map, &[]);
            let plain = restamp_shared_forward_wire_established(&wire_map, &[(k_plain, no_nat)]);
            let _ = tx.send((empty, plain));
        });
    }
    let (empty, plain) = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("#19473: empty and non-NAT batches must not acquire shared_forward_wire_sessions");
    assert!(empty.is_empty());
    assert!(plain.is_empty());
    drop(hold);

    // Positive control: NAT'd pair transitions once and is idempotent on replay.
    let first = restamp_shared_forward_wire_established(&wire_map, &[(k_nat.clone(), nat)]);
    assert_eq!(first, vec![(k_nat.clone(), nat)]);
    let wire_key = forward_wire_key(&k_nat, nat);
    assert_eq!(
        lock_shared_recover(&wire_map)
            .get(&wire_key)
            .map(|e| e.tcp_handshake_state),
        Some(established)
    );
    let second = restamp_shared_forward_wire_established(&wire_map, &[(k_nat, nat)]);
    assert!(
        second.is_empty(),
        "already-Established alias must not re-report a transition"
    );
}
