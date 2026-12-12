//! #18722, production evidence chain. The session-level cells
//! (`session/idle_served_keepalive_18722_tests.rs`) model the HA context
//! with a closure. This cell wires the closure production builds
//! (`housekeeping.rs`: `shared_node_served_evidence` over the shared
//! synced map) and drives the shared row's counts through the batch
//! restamp the serving worker's ct-slice runs once per refresh cycle
//! (`run_shared_evidence_leg` -> `restamp_shared_packet_counts_batch`).
//!
//! It pins that the recency proof the expiry pass reads is the one
//! production actually moves: while the serving pair forwards, the
//! restamps advance `shared_served` and the opening replica survives;
//! once they stop, the replica reaps within two of its windows. A
//! `shared_node_served_evidence` that dropped the counts (the pre-#18722
//! shape) leaves `shared_served` absent, so the replica reaps on its first
//! crossed window even while served: the survival half reds.

use super::*;
use crate::afxdp::testfx::{test_key, test_metadata, test_resolution};
use crate::session::{
    ExpireHaContext, STALE_SYNCED_CEILING_ABS_NS, STALE_SYNCED_CEILING_MULT, SessionDecision,
    TcpHandshakeState,
};
use crate::tcp_flags::TCP_SYN;
use std::net::Ipv4Addr;

const SEC: u64 = 1_000_000_000;
/// `slice_pacing::CT_REFRESH_WINDOW_NS`: the shared-evidence leg's cadence.
const RESTAMP_EVERY: u64 = 10 * SEC;

fn decision() -> SessionDecision {
    SessionDecision {
        resolution: test_resolution(),
        nat: crate::nat::NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    }
}

/// The serving pair's canonical shared row: Established, counts as the
/// ct-slice last restamped them (0 until the first restamp).
fn serving_row(key: &SessionKey) -> SyncedSessionEntry {
    SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
        sibling_last_seen_ns: 0, last_served_ns: 0,
        key: key.clone(),
        decision: decision(),
        metadata: test_metadata(),
        source_nat_static: None,
        leak_incarnation: 0,
        origin: crate::session::SessionOrigin::ForwardFlow,
        protocol: PROTO_TCP,
        tcp_flags: 0,
        generation: 0,
        session_id: 0x18722,
        tcp_close_class: 0,
        tcp_handshake_state: TcpHandshakeState::Established.to_wire(),
        rev_packets: 0,
        fwd_packets: 0,
        pptp_call_ids: 0,
        persistent_lease_hold: None,
    }
}

#[test]
fn shared_restamps_keep_an_opening_replica_only_while_they_advance_18722() {
    let forward = test_key();
    let reverse = crate::session::reverse_session_key(&forward, crate::nat::NatDecision::default());
    let t0 = 1_000 * SEC;
    // This worker's replica pair: pure Opening, never answered here.
    let mut table = SessionTable::new();
    assert!(table.install_with_protocol(
        forward.clone(),
        decision(),
        test_metadata(),
        t0,
        PROTO_TCP,
        TCP_SYN
    ));
    let mut reverse_metadata = test_metadata();
    reverse_metadata.is_reverse = true;
    assert!(table.install_with_protocol(
        reverse.clone(),
        decision(),
        reverse_metadata,
        t0,
        PROTO_TCP,
        TCP_SYN
    ));
    let window = 20 * SEC;
    assert_eq!(
        table.timeout_secs_for(&forward),
        20,
        "premise: opening window"
    );

    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_forward_wire_sessions: Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>> =
        Arc::new(Mutex::new(FastMap::default()));
    shared_sessions
        .lock()
        .expect("shared")
        .insert(forward.clone(), serving_row(&forward));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    // The production closure (`housekeeping.rs`).
    let node_served = |key: &SessionKey| {
        crate::afxdp::shared_ops::shared_node_served_evidence(
            &shared_sessions,
            &shared_owner_rg_indexes,
            key,
        )
    };
    let forwards = |_: i32| true;
    let epoch = |_: i32| 0u32;
    let ha = ExpireHaContext {
        node_active: true,
        forwards_rg: &forwards,
        epoch_of: &epoch,
        ceiling_mult: STALE_SYNCED_CEILING_MULT,
        ceiling_abs_ns: STALE_SYNCED_CEILING_ABS_NS,
        node_served: &node_served,
        shared_row: &|_| None,
        fence_evidence_cadence_ns: 0,
    };

    // The serving worker forwards 100 packets each way per second; its
    // ct-slice restamps the live counts every refresh cycle.
    let source_namespace = table.session_id_namespace();
    let source_session_id = table.session_id_for(&forward);
    let restamp = |now: u64| {
        let elapsed = (now - t0) / SEC;
        crate::afxdp::shared_ops::restamp_shared_packet_counts_batch(
            &shared_sessions,
            &shared_forward_wire_sessions,
            source_namespace,
            &[(
                forward.clone(),
                crate::nat::NatDecision::default(),
                100 * elapsed,
                100 * elapsed,
                now,
                source_session_id,
            )],
        );
    };
    let quiet_at = t0 + 4 * window;
    let mut now = t0;
    while now < quiet_at {
        now += SEC;
        if (now - t0) % RESTAMP_EVERY == 0 {
            restamp(now);
        }
        let _ = table.expire_stale_entries_ha(now, Some(&ha));
    }
    assert!(
        crate::afxdp::shared_ops::shared_node_served_evidence(
            &shared_sessions,
            &shared_owner_rg_indexes,
            &forward,
        )
            .shared_served
            .is_some_and(|served| served > 0),
        "premise: the production evidence carries the restamped counts"
    );
    assert!(
        table.entry_with_origin(&forward).is_some() && table.entry_with_origin(&reverse).is_some(),
        "#16223/#18722: the replica survives four windows while the serving pair's \
         restamped counts advance"
    );
    // The client dies without a FIN: no more packets, no more advance. The
    // last restamp was at +80 s; crossed checks fall at +84 s and +105 s.
    // Exact contract: the window-1 check (+84 s) still sees that restamp and
    // KEEPS the replica, the window-2 check (+105 s) REAPS it.
    let mut events: Vec<(&'static str, u64)> = Vec::new();
    while now < quiet_at + 10 * window {
        now += SEC;
        let _ = table.expire_stale_entries_ha(now, Some(&ha));
        if table.last_pop_stats().kept_alive_by_companion > 0 {
            events.push(("kept", now));
        }
        if table.entry_with_origin(&forward).is_none()
            && table.entry_with_origin(&reverse).is_none()
        {
            events.push(("reaped", now));
            break;
        }
    }
    let rel: Vec<_> = events
        .iter()
        .map(|(e, t)| (*e, (t - quiet_at) / SEC))
        .collect();
    assert_eq!(
        events.len(),
        2,
        "#18722: expected [kept at the window-1 check, reaped at the window-2 check] after the \
         last restamp, got {rel:?} (seconds after it)"
    );
    assert_eq!(
        events[0].0, "kept",
        "#18722: the window-1 check must KEEP, got {rel:?}"
    );
    assert_eq!(
        events[1].0, "reaped",
        "#18722: the window-2 check must REAP, got {rel:?}"
    );
    assert!(
        events[0].1 <= quiet_at + window + 2 * SEC,
        "#18722: the keep must be the first crossed check after the last restamp, got {rel:?}"
    );
    assert!(
        events[1].1 > events[0].1 + window && events[1].1 <= events[0].1 + window + 2 * SEC,
        "#18722: the reap must be the next crossed check, one window after the keep, got {rel:?}"
    );
}

/// #18742 Sol: reverse replicas on two SNAT flows to the SAME server port
/// must not borrow one another's shared liveness evidence. The old
/// `snat_reverse` predicate compared only the derived source endpoint and
/// server port, so flow A could falsely mark flow B's reverse key Established
/// and served whenever their server port matched.
#[test]
fn shared_evidence_does_not_cross_snat_flows_sharing_server_port_18722() {
    let mut flow_a = test_key();
    flow_a.dst_ip = "198.51.100.80".parse().expect("server");
    flow_a.dst_port = 443;
    let mut flow_b = flow_a.clone();
    flow_b.src_ip = "10.0.61.103".parse().expect("client B");
    flow_b.src_port = 55069;
    let nat_a = crate::nat::NatDecision {
        rewrite_src: Some("203.0.113.9".parse().expect("public address")),
        rewrite_src_port: Some(40_000),
        ..crate::nat::NatDecision::default()
    };
    let nat_b = crate::nat::NatDecision {
        rewrite_src: Some("203.0.113.9".parse().expect("public address")),
        rewrite_src_port: Some(40_001),
        ..crate::nat::NatDecision::default()
    };
    let reverse_a = crate::session::reverse_session_key(&flow_a, nat_a);
    let reverse_b = crate::session::reverse_session_key(&flow_b, nat_b);
    assert_eq!(flow_a.dst_port, flow_b.dst_port, "premise: same server port");
    assert_ne!(flow_a, flow_b, "premise: distinct client tuples");
    assert_ne!(
        reverse_a, reverse_b,
        "premise: the translated reverse tuples differ"
    );

    let mut a = serving_row(&flow_a);
    a.decision.nat = nat_a;
    a.session_id = 0x18722_A;
    a.fwd_packets = 100;
    a.rev_packets = 200;
    let mut b = serving_row(&flow_b);
    b.decision.nat = nat_b;
    b.session_id = 0x18722_B;
    b.tcp_handshake_state = TcpHandshakeState::Opening.to_wire();
    b.fwd_packets = 500;
    let store = SharedServedStore::new();
    store.publish(&a);
    store.publish(&b);

    let own_evidence = store.evidence(&reverse_a);
    assert_eq!(own_evidence.shared_served, Some(300));
    assert_eq!(own_evidence.shared_incarnation, Some((0x18722_A, 0)));
    let evidence = store.evidence(&reverse_b);
    assert!(
        !evidence.shared_established && evidence.shared_served.is_none(),
        "#18742: flow A must not supply Established/served evidence for flow B's same-server-port \
         reverse tuple, got {evidence:?}"
    );
}

fn unique_served_key(index: u32) -> SessionKey {
    let mut key = test_key();
    key.src_ip = Ipv4Addr::from(0x0a00_0000u32 + index + 1).into();
    key
}

struct SharedServedStore {
    sessions: Arc<crate::afxdp::ShardedSharedSessions>,
    nat_aliases: Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    forward_wire_aliases: Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    owner_indexes: SharedSessionOwnerRgIndexes,
}

impl SharedServedStore {
    fn new() -> Self {
        Self {
            sessions: std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new()),
            nat_aliases: Arc::new(Mutex::new(FastMap::default())),
            forward_wire_aliases: Arc::new(Mutex::new(FastMap::default())),
            owner_indexes: SharedSessionOwnerRgIndexes::default(),
        }
    }

    fn publish(&self, entry: &SyncedSessionEntry) {
        crate::afxdp::shared_ops::publish_shared_session(
            &self.sessions,
            &self.nat_aliases,
            &self.forward_wire_aliases,
            &self.owner_indexes,
            entry,
        );
    }

    fn evidence(&self, key: &SessionKey) -> crate::session::NodeServedEvidence {
        crate::afxdp::shared_ops::shared_node_served_evidence(
            &self.sessions,
            &self.owner_indexes,
            key,
        )
    }

    fn remove(&self, key: &SessionKey) -> crate::afxdp::shared_ops::SharedRemoval {
        crate::afxdp::shared_ops::remove_shared_session_if(
            &self.sessions,
            &self.nat_aliases,
            &self.forward_wire_aliases,
            &self.owner_indexes,
            key,
            |_| true,
        )
    }
}

fn served_work_since(before: (u64, u64)) -> (u64, u64) {
    crate::afxdp::shared_ops::NODE_SERVED_WORK_18663.with(|stats| {
        let after = stats.get();
        (after.0 - before.0, after.1 - before.1)
    })
}

#[test]
fn shared_node_served_evidence_finds_direct_reverse_and_nat_alias_18663() {
    let direct = unique_served_key(1);
    let reverse_forward = unique_served_key(2);
    let nat_forward = unique_served_key(3);
    let nat = crate::nat::NatDecision {
        rewrite_src: Some("203.0.113.9".parse().expect("SNAT address")),
        rewrite_src_port: Some(40_000),
        ..crate::nat::NatDecision::default()
    };
    let nat_reverse = crate::session::reverse_session_key(&nat_forward, nat);
    let store = SharedServedStore::new();

    let mut direct_row = serving_row(&direct);
    direct_row.fwd_packets = 11;
    let mut reverse_row = serving_row(&reverse_forward);
    reverse_row.fwd_packets = 22;
    let mut nat_row = serving_row(&nat_forward);
    nat_row.decision.nat = nat;
    nat_row.fwd_packets = 33;
    nat_row.rev_packets = 4;
    store.publish(&direct_row);
    store.publish(&reverse_row);
    store.publish(&nat_row);

    let reverse = crate::session::reverse_session_key(
        &reverse_forward,
        crate::nat::NatDecision::default(),
    );
    let probes = [
        (&direct, 11, "direct"),
        (&reverse, 22, "reverse"),
        (&nat_reverse, 37, "NAT reverse alias"),
    ];
    for (key, served, shape) in probes {
        let before =
            crate::afxdp::shared_ops::NODE_SERVED_WORK_18663.with(|stats| stats.get());
        let evidence = store.evidence(key);
        let (calls, work) = served_work_since(before);
        assert_eq!(calls, 1, "{shape}: one evidence call");
        assert!(
            work <= 5,
            "{shape}: expected bounded keyed lookups, observed {work} work units"
        );
        assert_eq!(evidence.shared_served, Some(served), "{shape}: served evidence");
        assert!(evidence.shared_established, "{shape}: Established evidence");
    }

    let unrelated = unique_served_key(4);
    let before = crate::afxdp::shared_ops::NODE_SERVED_WORK_18663.with(|stats| stats.get());
    let absent = store.evidence(&unrelated);
    let (calls, work) = served_work_since(before);
    assert_eq!(calls, 1, "one negative evidence call");
    assert!(work <= 5, "negative probe work must be bounded, got {work}");
    assert!(
        !absent.shared_established && absent.shared_served.is_none(),
        "unmatched key must have no shared served evidence, got {absent:?}"
    );

    // An alias owner is only a hint: a primary row removed outside the normal
    // remover still cannot be resurrected by a stale keyed alias record.
    store.sessions.lock().expect("shared sessions").remove(&nat_forward);
    let missing = store.evidence(&nat_reverse);
    assert!(
        !missing.shared_established && missing.shared_served.is_none(),
        "removed primary row must fail closed, got {missing:?}"
    );
}

#[test]
fn shared_served_alias_is_visible_with_published_primary_18663() {
    let forward = unique_served_key(5);
    let nat = crate::nat::NatDecision {
        rewrite_src: Some("203.0.113.11".parse().expect("SNAT address")),
        rewrite_src_port: Some(40_005),
        ..crate::nat::NatDecision::default()
    };
    let alias = crate::session::reverse_session_key(&forward, nat);
    let mut row = serving_row(&forward);
    row.decision.nat = nat;
    row.fwd_packets = 9;
    let store = Arc::new(SharedServedStore::new());
    let entered = Arc::new(std::sync::Barrier::new(2));
    let release = Arc::new(std::sync::Barrier::new(2));

    let publish_store = Arc::clone(&store);
    let publish_entered = Arc::clone(&entered);
    let publish_release = Arc::clone(&release);
    let query_key = row.key.clone();
    let publisher = std::thread::spawn(move || {
        crate::afxdp::shared_ops::SHARED_ALIAS_PRIMARY_LOCK_HOOK_18663.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                publish_entered.wait();
                publish_release.wait();
            }));
        });
        publish_store.publish(&row);
    });
    entered.wait();

    let (blocked_tx, blocked_rx) = std::sync::mpsc::channel();
    let (evidence_tx, evidence_rx) = std::sync::mpsc::channel();
    let query_store = Arc::clone(&store);
    let query_alias = alias.clone();
    let query = std::thread::spawn(move || {
        let blocked = matches!(
            query_store.sessions.try_lock_shard_for_test(&query_key),
            Err(std::sync::TryLockError::WouldBlock)
        );
        blocked_tx.send(blocked).expect("send lock observation");
        evidence_tx
            .send(query_store.evidence(&query_alias))
            .expect("send evidence");
    });
    let query_blocked_on_primary = blocked_rx
        .recv_timeout(std::time::Duration::from_secs(1))
        .expect("query attempted during primary publish");
    let probe_waited_for_publish = matches!(
        evidence_rx.recv_timeout(std::time::Duration::from_millis(50)),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout)
    );

    release.wait();
    publisher.join().expect("publisher completes");
    let evidence = evidence_rx
        .recv_timeout(std::time::Duration::from_secs(1))
        .expect("probe resumes after alias publication");
    query.join().expect("query completes");
    assert!(
        query_blocked_on_primary,
        "the primary lock remains held between primary insertion and alias update"
    );
    assert!(
        probe_waited_for_publish,
        "probe must wait for the atomic primary-plus-alias publication"
    );
    assert_eq!(evidence.shared_served, Some(9));

}

#[test]
fn shared_node_served_evidence_work_is_bounded_for_64k_rows_18663() {
    const ROWS: u32 = 64 * 1024;
    let store = SharedServedStore::new();
    let mut filler = serving_row(&test_key());
    filler.tcp_handshake_state = TcpHandshakeState::Opening.to_wire();
    {
        let mut sessions = store.sessions.lock().expect("shared sessions");
        for index in 0..ROWS {
            let key = unique_served_key(index);
            let mut entry = filler.clone();
            entry.key = key.clone();
            sessions.insert(key, entry);
        }
    }
    let forward = unique_served_key(ROWS + 1);
    let nat = crate::nat::NatDecision {
        rewrite_src: Some("203.0.113.9".parse().expect("SNAT address")),
        rewrite_src_port: Some(40_000),
        ..crate::nat::NatDecision::default()
    };
    let mut target = serving_row(&forward);
    target.decision.nat = nat;
    target.fwd_packets = 100;
    target.rev_packets = 200;
    store.publish(&target);
    assert_eq!(store.sessions.lock().expect("shared sessions").len(), ROWS as usize + 1);

    let reverse = crate::session::reverse_session_key(&forward, nat);
    let before = crate::afxdp::shared_ops::NODE_SERVED_WORK_18663.with(|stats| stats.get());
    let evidence = store.evidence(&reverse);
    let (calls, work) = served_work_since(before);
    assert_eq!(calls, 1, "one evidence call");
    assert!(
        work <= 5,
        "64k shared rows must not change keyed work, observed {work} units"
    );
    assert_eq!(evidence.shared_served, Some(300));
    assert!(evidence.shared_established);

    let absent_key = unique_served_key(ROWS + 2);
    let before = crate::afxdp::shared_ops::NODE_SERVED_WORK_18663.with(|stats| stats.get());
    let absent = store.evidence(&absent_key);
    let (calls, work) = served_work_since(before);
    assert_eq!(calls, 1, "one large-table miss call");
    assert!(
        work <= 5,
        "64k shared rows must not change miss work, observed {work} units"
    );
    assert!(
        !absent.shared_established && absent.shared_served.is_none(),
        "unmatched 64k-table key must have no evidence, got {absent:?}"
    );
}

#[test]
fn shared_node_served_alias_sees_late_publish_after_prior_miss_18663() {
    let store = SharedServedStore::new();
    let unrelated = unique_served_key(60_001);
    assert!(
        !store.evidence(&unrelated).shared_established,
        "premise: initial unrelated miss does not vouch"
    );

    let forward = unique_served_key(60_002);
    let nat = crate::nat::NatDecision {
        rewrite_src: Some("203.0.113.12".parse().expect("SNAT address")),
        rewrite_src_port: Some(40_006),
        ..crate::nat::NatDecision::default()
    };
    let reverse_row_key = crate::session::reverse_session_key(&forward, nat);
    let reverse_nat = nat.reverse(
        forward.src_ip,
        forward.dst_ip,
        forward.src_port,
        forward.dst_port,
    );
    let mut reverse_row = serving_row(&reverse_row_key);
    reverse_row.metadata.is_reverse = true;
    reverse_row.decision.nat = reverse_nat;
    reverse_row.fwd_packets = 17;
    reverse_row.rev_packets = 23;
    store.publish(&reverse_row);

    let evidence = store.evidence(&forward);
    assert!(evidence.shared_established, "late-published reverse alias is found");
    assert_eq!(evidence.shared_served, Some(40));
}

#[test]
fn shared_node_served_evidence_finds_reverse_only_established_nat_alias_18663() {
    let forward = unique_served_key(30_001);
    let nat = crate::nat::NatDecision {
        rewrite_src: Some("203.0.113.9".parse().expect("SNAT address")),
        rewrite_src_port: Some(40_001),
        ..crate::nat::NatDecision::default()
    };
    let reverse_row_key = crate::session::reverse_session_key(&forward, nat);
    let reverse_nat = nat.reverse(
        forward.src_ip,
        forward.dst_ip,
        forward.src_port,
        forward.dst_port,
    );
    assert_eq!(
        crate::session::reverse_session_key(&reverse_row_key, reverse_nat),
        forward,
        "premise: reverse row's NAT companion is the original forward key"
    );
    let mut reverse_row = serving_row(&reverse_row_key);
    reverse_row.metadata.is_reverse = true;
    reverse_row.decision.nat = reverse_nat;
    reverse_row.fwd_packets = 17;
    reverse_row.rev_packets = 23;
    let store = SharedServedStore::new();
    store.publish(&reverse_row);
    assert!(
        !store.sessions.lock().expect("shared sessions").contains_key(&forward),
        "premise: forward canonical row is absent"
    );
    assert!(
        !store.nat_aliases.lock().expect("shared NAT aliases").contains_key(&forward),
        "premise: reverse-only alias is not in the forward-row NAT map"
    );

    let before_work =
        crate::afxdp::shared_ops::NODE_SERVED_WORK_18663.with(|stats| stats.get());
    let evidence = store.evidence(&forward);
    let (calls, work) = served_work_since(before_work);
    assert_eq!(calls, 1);
    assert!(
        work <= 5,
        "reverse-only alias should use bounded keyed work, got {work} units"
    );
    assert_eq!(evidence.shared_served, Some(40));
    assert!(evidence.shared_established);
    assert_eq!(
        evidence.shared_incarnation,
        Some((0x18722, 0)),
        "without the canonical row, retain the reverse row's own incarnation"
    );
}

#[test]
fn shared_node_served_promoted_opening_wire_alias_vouches_via_established_reverse_18663() {
    let forward_key = unique_served_key(30_101);
    let nat = crate::nat::NatDecision {
        rewrite_src: Some("203.0.113.25".parse().expect("SNAT address")),
        rewrite_src_port: Some(41_005),
        ..crate::nat::NatDecision::default()
    };
    let reverse_key = crate::session::reverse_session_key(&forward_key, nat);
    let reverse_nat = nat.reverse(
        forward_key.src_ip,
        forward_key.dst_ip,
        forward_key.src_port,
        forward_key.dst_port,
    );
    let wire_key = crate::session::reverse_session_key(
        &reverse_key,
        crate::nat::NatDecision::default(),
    );
    assert_eq!(
        wire_key,
        crate::session::forward_wire_key(&forward_key, nat),
        "premise: R's plain-reverse key is the promoted forward-wire alias W"
    );
    assert_eq!(
        crate::session::reverse_session_key(&reverse_key, reverse_nat),
        forward_key,
        "premise: R's NAT-derived canonical key is F"
    );

    let mut forward = serving_row(&forward_key);
    forward.decision.nat = nat;
    forward.tcp_handshake_state = TcpHandshakeState::Opening.to_wire();
    forward.fwd_packets = 17;
    forward.rev_packets = 23;
    forward.session_id = 0x18_663;
    forward.generation = 7;
    let mut reverse = serving_row(&reverse_key);
    reverse.metadata.is_reverse = true;
    reverse.decision.nat = reverse_nat;
    reverse.tcp_handshake_state = TcpHandshakeState::Opening.to_wire();
    reverse.fwd_packets = 3;
    reverse.rev_packets = 5;
    reverse.session_id = 0x28_663;
    reverse.generation = 11;
    let mut promoted = super::tests_support::imported_forward_wire_alias(&forward);
    promoted.tcp_handshake_state = TcpHandshakeState::Opening.to_wire();

    let store = SharedServedStore::new();
    store.publish(&promoted);
    store.publish(&forward);
    store.publish(&reverse);
    assert!(
        promoted.metadata.forward_wire_alias_origin,
        "premise: W is the production-imported promoted forward-wire alias"
    );
    assert_eq!(
        store
            .owner_indexes
            .served_aliases
            .lock()
            .expect("served alias index")
            .unique_owner(&wire_key),
        Some(&reverse_key),
        "R must file W in addition to canonical F"
    );
    let opening_evidence = store.evidence(&wire_key);
    assert!(
        !opening_evidence.shared_established && opening_evidence.shared_served.is_none(),
        "Opening W and Opening F/R do not vouch yet: {opening_evidence:?}"
    );

    // The sibling restamp advances only the canonical pair. W remains Opening
    // while its plain-reverse primary R supplies the established vouch.
    forward.tcp_handshake_state = TcpHandshakeState::Established.to_wire();
    reverse.tcp_handshake_state = TcpHandshakeState::Established.to_wire();
    store.publish(&forward);
    store.publish(&reverse);
    assert_eq!(
        store
            .sessions
            .lock()
            .expect("shared sessions")
            .get(&wire_key)
            .map(|entry| entry.tcp_handshake_state),
        Some(TcpHandshakeState::Opening.to_wire()),
        "premise: restamp advanced F/R but left W Opening"
    );

    let before_work =
        crate::afxdp::shared_ops::NODE_SERVED_WORK_18663.with(|stats| stats.get());
    let evidence = store.evidence(&wire_key);
    let (calls, work) = served_work_since(before_work);
    assert_eq!(calls, 1);
    assert!(
        work <= 5,
        "promoted W lookup must remain keyed and bounded, got {work} units"
    );
    assert!(evidence.shared_established, "R must vouch for W: {evidence:?}");
    assert_eq!(evidence.shared_served, Some(40), "counts come from canonical F");
    assert_eq!(
        evidence.shared_incarnation,
        Some((0x18_663, 7)),
        "evidence identity comes from canonical F"
    );
}

#[test]
fn shared_node_served_forward_nat_alias_collisions_fail_closed_in_both_publish_orders_18663() {
    let flow_a = unique_served_key(40_001);
    let mut flow_b = flow_a.clone();
    flow_b.src_ip = Ipv4Addr::new(10, 0, 61, 199).into();
    flow_b.src_port = flow_a.src_port.saturating_add(1);
    let nat = crate::nat::NatDecision {
        rewrite_src: Some("203.0.113.13".parse().expect("shared SNAT address")),
        rewrite_src_port: Some(40_007),
        ..crate::nat::NatDecision::default()
    };
    let alias = crate::session::reverse_session_key(&flow_a, nat);
    assert_eq!(crate::session::reverse_session_key(&flow_b, nat), alias);

    for b_stage in [
        TcpHandshakeState::Opening,
        TcpHandshakeState::Established,
    ] {
        for b_publishes_last in [false, true] {
            let mut a = serving_row(&flow_a);
            a.decision.nat = nat;
            a.fwd_packets = 111;
            a.session_id = 0x18_663_A;
            let mut b = serving_row(&flow_b);
            b.decision.nat = nat;
            b.tcp_handshake_state = b_stage.to_wire();
            b.fwd_packets = 999;
            b.session_id = 0x18_663_B;
            let store = SharedServedStore::new();
            if b_publishes_last {
                store.publish(&a);
                store.publish(&b);
            } else {
                store.publish(&b);
                store.publish(&a);
            }

            let evidence = store.evidence(&alias);
            assert!(
                !evidence.shared_established && evidence.shared_served.is_none(),
                "NAT alias collision must fail closed for B stage {b_stage:?}, \
                 B publishes last={b_publishes_last}: {evidence:?}"
            );
        }
    }
}

#[test]
fn shared_node_served_forward_reverse_alias_collision_fails_closed_18663() {
    let forward = unique_served_key(40_101);
    let forward_nat = crate::nat::NatDecision {
        rewrite_src: Some("203.0.113.14".parse().expect("forward SNAT address")),
        rewrite_src_port: Some(40_008),
        ..crate::nat::NatDecision::default()
    };
    let alias = crate::session::reverse_session_key(&forward, forward_nat);
    let competing_nat = crate::nat::NatDecision {
        rewrite_src: Some("203.0.113.15".parse().expect("reverse-row SNAT address")),
        rewrite_src_port: Some(40_009),
        ..crate::nat::NatDecision::default()
    };
    let reverse_row_key = crate::session::reverse_session_key(&alias, competing_nat);
    let reverse_row_nat = competing_nat.reverse(
        alias.src_ip,
        alias.dst_ip,
        alias.src_port,
        alias.dst_port,
    );
    assert_eq!(
        crate::session::reverse_session_key(&reverse_row_key, reverse_row_nat),
        alias,
        "premise: reverse-only row claims the forward NAT alias"
    );

    let mut forward_row = serving_row(&forward);
    forward_row.decision.nat = forward_nat;
    forward_row.fwd_packets = 100;
    let mut reverse_row = serving_row(&reverse_row_key);
    reverse_row.metadata.is_reverse = true;
    reverse_row.decision.nat = reverse_row_nat;
    reverse_row.fwd_packets = 999;
    let store = SharedServedStore::new();
    store.publish(&forward_row);
    store.publish(&reverse_row);

    let evidence = store.evidence(&alias);
    assert!(
        !evidence.shared_established && evidence.shared_served.is_none(),
        "ambiguous forward/reverse alias must fail closed, got {evidence:?}"
    );
}

#[test]
fn shared_node_served_alias_removal_forgets_primary_owner_18663() {
    let forward = unique_served_key(50_101);
    let nat = crate::nat::NatDecision {
        rewrite_src: Some("203.0.113.16".parse().expect("SNAT address")),
        rewrite_src_port: Some(40_010),
        ..crate::nat::NatDecision::default()
    };
    let alias = crate::session::reverse_session_key(&forward, nat);
    let mut row = serving_row(&forward);
    row.decision.nat = nat;
    let store = SharedServedStore::new();
    store.publish(&row);
    assert!(store.evidence(&alias).shared_established);

    assert!(matches!(
        store.remove(&forward),
        crate::afxdp::shared_ops::SharedRemoval::Removed(_)
    ));
    let evidence = store.evidence(&alias);
    assert!(
        !evidence.shared_established && evidence.shared_served.is_none(),
        "the production remove path must unfile every alias owner, got {evidence:?}"
    );
}

#[test]
fn shared_node_served_primary_replacement_reindexes_aliases_18663() {
    let forward = unique_served_key(50_201);
    let first_nat = crate::nat::NatDecision {
        rewrite_src: Some("203.0.113.17".parse().expect("first SNAT address")),
        rewrite_src_port: Some(40_011),
        ..crate::nat::NatDecision::default()
    };
    let second_nat = crate::nat::NatDecision {
        rewrite_src: Some("203.0.113.18".parse().expect("second SNAT address")),
        rewrite_src_port: Some(40_012),
        ..crate::nat::NatDecision::default()
    };
    let first_alias = crate::session::reverse_session_key(&forward, first_nat);
    let second_alias = crate::session::reverse_session_key(&forward, second_nat);
    let mut row = serving_row(&forward);
    row.decision.nat = first_nat;
    row.fwd_packets = 10;
    let store = SharedServedStore::new();
    store.publish(&row);
    assert!(store.evidence(&first_alias).shared_established);

    row.decision.nat = second_nat;
    row.fwd_packets = 20;
    store.publish(&row);
    let old = store.evidence(&first_alias);
    assert!(
        !old.shared_established && old.shared_served.is_none(),
        "replaced primary must no longer claim its old alias, got {old:?}"
    );
    assert_eq!(store.evidence(&second_alias).shared_served, Some(20));
}

#[test]
fn shared_node_served_clear_unfiles_alias_index_18663() {
    let forward = unique_served_key(50_301);
    let nat = crate::nat::NatDecision {
        rewrite_src: Some("203.0.113.19".parse().expect("SNAT address")),
        rewrite_src_port: Some(40_013),
        ..crate::nat::NatDecision::default()
    };
    let alias = crate::session::reverse_session_key(&forward, nat);
    let mut row = serving_row(&forward);
    row.decision.nat = nat;
    let store = SharedServedStore::new();
    store.publish(&row);
    assert!(store.evidence(&alias).shared_established);

    store
        .owner_indexes
        .clear(&store.sessions, &store.forward_wire_aliases);
    let evidence = store.evidence(&alias);
    assert!(
        !evidence.shared_established && evidence.shared_served.is_none(),
        "clear must retire primary rows and their served aliases, got {evidence:?}"
    );
}

#[test]
fn shared_node_served_nat_no_nat_collision_blocks_plain_reverse_in_both_orders_18663() {
    let nat_forward = unique_served_key(80_001);
    let nat = crate::nat::NatDecision {
        rewrite_src: Some("203.0.113.21".parse().expect("SNAT address")),
        rewrite_src_port: Some(41_001),
        ..crate::nat::NatDecision::default()
    };
    let alias = crate::session::reverse_session_key(&nat_forward, nat);
    let plain_forward =
        crate::session::reverse_session_key(&alias, crate::nat::NatDecision::default());
    assert_eq!(
        crate::session::reverse_session_key(
            &plain_forward,
            crate::nat::NatDecision::default()
        ),
        alias,
        "premise: no-NAT primary's reverse alias collides with the NAT wire alias"
    );
    assert_ne!(nat_forward, plain_forward);

    for nat_publishes_last in [false, true] {
        let mut nat_row = serving_row(&nat_forward);
        nat_row.decision.nat = nat;
        nat_row.fwd_packets = 101;
        let mut plain_row = serving_row(&plain_forward);
        plain_row.fwd_packets = 202;
        let store = SharedServedStore::new();
        if nat_publishes_last {
            store.publish(&plain_row);
            store.publish(&nat_row);
        } else {
            store.publish(&nat_row);
            store.publish(&plain_row);
        }

        assert!(
            !store.sessions.lock().expect("shared sessions").contains_key(&alias),
            "premise: the probe is not itself a primary key"
        );
        let ambiguous = store.evidence(&alias);
        assert!(
            !ambiguous.shared_established && ambiguous.shared_served.is_none(),
            "plain-reverse lookup must reject the NAT/no-NAT owner collision, \
             NAT publishes last={nat_publishes_last}: {ambiguous:?}"
        );

        // An actual primary at the probed key remains authoritative even when
        // other rows also claim it as an alias.
        let mut direct = serving_row(&alias);
        direct.fwd_packets = 303;
        store.publish(&direct);
        let direct_hit = store.evidence(&alias);
        assert!(direct_hit.shared_established);
        assert_eq!(direct_hit.shared_served, Some(303));
    }
}

#[test]
fn shared_node_served_canonical_alias_respects_routing_domain_18663() {
    let base_probe = unique_served_key(81_001);
    let nat = crate::nat::NatDecision {
        rewrite_src: Some("203.0.113.22".parse().expect("SNAT address")),
        rewrite_src_port: Some(41_002),
        ..crate::nat::NatDecision::default()
    };

    // A domain-zero probe must not be vouched by another domain. The
    // nonzero-domain control proves canonical alias scope is restored through
    // the whole lookup, not merely accepted when the owner is domain zero.
    for (owner_domain, probe_domain, should_vouch) in [(100, 0, false), (100, 100, true)] {
        let mut probe = base_probe.clone();
        probe.routing_domain = probe_domain;
        let mut forward =
            crate::session::reverse_session_key(&probe, crate::nat::NatDecision::default());
        forward.routing_domain = owner_domain;
        let canonical = crate::session::reverse_canonical_key(&forward, nat);
        assert_eq!(canonical.routing_domain, 0, "premise: helper is domain-neutral");
        let mut scoped_canonical = canonical;
        scoped_canonical.routing_domain = owner_domain;
        if should_vouch {
            assert_eq!(
                scoped_canonical, probe,
                "premise: canonical tuple matches when scoped to same-domain owner"
            );
        } else {
            assert_ne!(
                scoped_canonical, probe,
                "premise: foreign-domain canonical alias stays separate"
            );
        }

        let mut opening = serving_row(&probe);
        opening.tcp_handshake_state = TcpHandshakeState::Opening.to_wire();
        let mut established = serving_row(&forward);
        established.decision.nat = nat;
        established.fwd_packets = 77;
        let store = SharedServedStore::new();
        store.publish(&opening);
        store.publish(&established);

        let evidence = store.evidence(&probe);
        assert_eq!(
            evidence.shared_established, should_vouch,
            "only a same-domain owner may vouch; owner domain {owner_domain}, \
             probe domain {probe_domain}: {evidence:?}"
        );
        if should_vouch {
            assert_eq!(evidence.shared_served, Some(77));
        } else {
            assert!(
                evidence.shared_served.is_none(),
                "foreign-domain activity must not supply served counts: {evidence:?}"
            );
        }
    }
}

#[test]
fn shared_node_served_singleton_lookup_stays_bounded_after_collision_growth_18663() {
    const COLLIDERS: u32 = 512;
    let nat = crate::nat::NatDecision {
        rewrite_src: Some("203.0.113.23".parse().expect("shared SNAT address")),
        rewrite_src_port: Some(41_003),
        ..crate::nat::NatDecision::default()
    };
    let store = SharedServedStore::new();
    let mut owners = Vec::with_capacity(COLLIDERS as usize);
    for index in 0..COLLIDERS {
        let forward = unique_served_key(90_000 + index);
        let mut row = serving_row(&forward);
        row.decision.nat = nat;
        row.fwd_packets = u64::from(index + 1);
        if index != 0 {
            row.tcp_handshake_state = TcpHandshakeState::Opening.to_wire();
        }
        store.publish(&row);
        owners.push(row);
    }
    let alias = crate::session::reverse_session_key(&owners[0].key, nat);
    let grown_capacity = store
        .owner_indexes
        .served_aliases
        .lock()
        .expect("served alias index")
        .owner_capacity(&alias);
    assert!(
        grown_capacity >= COLLIDERS as usize,
        "premise: the alias-owner bucket grew to {COLLIDERS}, got capacity {grown_capacity}"
    );

    for row in owners.iter().skip(1) {
        assert!(matches!(
            store.remove(&row.key),
            crate::afxdp::shared_ops::SharedRemoval::Removed(_)
        ));
    }
    let retained_capacity = store
        .owner_indexes
        .served_aliases
        .lock()
        .expect("served alias index")
        .owner_capacity(&alias);
    assert!(
        retained_capacity >= grown_capacity,
        "premise: removal retains bucket allocation, capacity {retained_capacity} < {grown_capacity}"
    );

    let before = crate::afxdp::shared_ops::NODE_SERVED_WORK_18663.with(|stats| stats.get());
    let evidence = store.evidence(&alias);
    let (calls, work) = served_work_since(before);
    assert_eq!(calls, 1);
    assert_eq!(
        work, 4,
        "alias-owner map probe and singleton read are one keyed work unit"
    );
    assert!(evidence.shared_established);
    assert_eq!(evidence.shared_served, Some(1));
}

/// #18739: pin the install-seeded node-served baselines directly against the
/// production `shared_node_served_evidence` builder (and `SessionTable::node_served_evidence`),
/// across both `SyncImport` (nonzero HA generation) and `WorkerLocalImport`
/// (zero generation), for both plain and SNAT-translated pairs.
///
/// 1. Parity pin: right after `SyncedSessionEntry::into_session_install` ->
///    `upsert_synced_with_origin`, both halves' seeded baselines equal the exact
///    `(local_served, shared_served, shared_incarnation)` read from the real
///    evidence builders.
/// 2. Dead flow: with the shared row frozen at its install counts, both halves
///    reap at the window-1 crossed check with ZERO keeps (one-window contract).
/// 3. +1 packet sensitivity: a single packet restamp via
///    `restamp_shared_packet_counts_batch` before window 1 keeps the pair at
///    window 1 (catches a too-high seed), and once frozen again it reaps at
///    window 2.
#[test]
fn imported_opening_replica_seed_matches_shared_evidence_and_reaps_in_one_window_18739() {
    let t0 = 1_000 * SEC;
    let window = 20 * SEC;
    let snat = crate::nat::NatDecision {
        rewrite_src: Some("203.0.113.9".parse().expect("snat ip")),
        rewrite_src_port: Some(41_873),
        ..crate::nat::NatDecision::default()
    };

    for (label, origin, generation, nat) in [
        (
            "sync-plain",
            crate::session::SessionOrigin::SyncImport,
            7u64,
            crate::nat::NatDecision::default(),
        ),
        (
            "sync-snat",
            crate::session::SessionOrigin::SyncImport,
            11u64,
            snat,
        ),
        (
            "worker-local-plain",
            crate::session::SessionOrigin::WorkerLocalImport,
            0u64,
            crate::nat::NatDecision::default(),
        ),
        (
            "worker-local-snat",
            crate::session::SessionOrigin::WorkerLocalImport,
            0u64,
            snat,
        ),
    ] {
        for advance_by_one in [false, true] {
            let forward = test_key();
            let reverse = crate::session::reverse_session_key(&forward, nat);
            let mut fwd_decision = decision();
            fwd_decision.nat = nat;
            let mut rev_decision = decision();
            rev_decision.nat = nat.reverse(
                forward.src_ip,
                forward.dst_ip,
                forward.src_port,
                forward.dst_port,
            );
            let mut rev_meta = test_metadata();
            rev_meta.is_reverse = true;

            let mut shared_forward = serving_row(&forward);
            shared_forward.decision = fwd_decision;
            shared_forward.origin = origin;
            shared_forward.session_id = 0x18739;
            shared_forward.generation = generation;
            shared_forward.fwd_packets = 40;
            shared_forward.rev_packets = 35;

            let mut shared_reverse = shared_forward.clone();
            shared_reverse.key = reverse.clone();
            shared_reverse.decision = rev_decision;
            shared_reverse.metadata = rev_meta;

            let store = SharedServedStore::new();
            store.publish(&shared_forward);
            store.publish(&shared_reverse);

            // Install Opening replicas through the production `into_session_install`
            // path (matching the #16223 split-posture shape where the shared row
            // is Established with 40+35=75 packets and the local replica is Opening).
            let mut table = SessionTable::new();
            let mut install_fwd = shared_forward.clone();
            install_fwd.tcp_handshake_state = TcpHandshakeState::Opening.to_wire();
            let mut install_rev = shared_reverse.clone();
            install_rev.tcp_handshake_state = TcpHandshakeState::Opening.to_wire();
            assert!(table.upsert_synced_with_origin(install_fwd.into_session_install(t0), false));
            assert!(table.upsert_synced_with_origin(install_rev.into_session_install(t0), false));
            assert_eq!(
                table.timeout_secs_for(&forward),
                20,
                "{label}: premise opening window"
            );
            assert_eq!(
                table.timeout_secs_for(&reverse),
                20,
                "{label}: premise opening window"
            );

            // 1. Direct evidence-builder parity pin on BOTH halves.
            for (half, key) in [("forward", &forward), ("reverse", &reverse)] {
                let local_ev = table.node_served_evidence(key);
                let shared_ev = store.evidence(key);
                assert_eq!(
                    local_ev.local_served,
                    Some(75),
                    "{label} {half}: local evidence must sum fwd+rev (40+35=75)"
                );
                assert!(
                    shared_ev.shared_established,
                    "{label} {half}: production shared evidence must see Established"
                );
                assert_eq!(
                    shared_ev.shared_served,
                    Some(75),
                    "{label} {half}: production shared evidence must report 75"
                );
                assert_eq!(
                    shared_ev.shared_incarnation,
                    Some((0x18739, generation)),
                    "{label} {half}: production shared evidence must report (session_id, generation)"
                );
                assert_eq!(
                    table.node_served_baselines_for_test(key),
                    Some((
                        local_ev.local_served.expect("local_served"),
                        shared_ev.shared_served.expect("shared_served"),
                        shared_ev.shared_incarnation.expect("incarnation").0,
                        shared_ev.shared_incarnation.expect("incarnation").1,
                    )),
                    "#18739 {label} {half}: install-seeded baselines must match evidence builders exactly"
                );
            }

            let node_served = |key: &SessionKey| store.evidence(key);
            let forwards = |_: i32| true;
            let epoch = |_: i32| 0u32;
            let ha = ExpireHaContext {
                node_active: true,
                forwards_rg: &forwards,
                epoch_of: &epoch,
                ceiling_mult: STALE_SYNCED_CEILING_MULT,
                ceiling_abs_ns: STALE_SYNCED_CEILING_ABS_NS,
                node_served: &node_served,
                shared_row: &|_| None,
                fence_evidence_cadence_ns: 0,
            };

            let mut events: Vec<(&'static str, u64)> = Vec::new();
            let mut now = t0;
            while now < t0 + 5 * window {
                now += SEC;
                if advance_by_one && now == t0 + 10 * SEC {
                    crate::afxdp::shared_ops::restamp_shared_packet_counts_batch(
                        &store.sessions,
                        &store.forward_wire_aliases,
                        table.session_id_namespace(),
                        &[(forward.clone(), nat, 41, 35, now, 0x18739)],
                    );
                }
                let _ = table.expire_stale_entries_ha(now, Some(&ha));
                if table.last_pop_stats().kept_alive_by_companion > 0 {
                    events.push(("kept", (now - t0) / SEC));
                }
                if table.entry_with_origin(&forward).is_none()
                    && table.entry_with_origin(&reverse).is_none()
                {
                    events.push(("reaped", (now - t0) / SEC));
                    break;
                }
            }
            if advance_by_one {
                assert_eq!(
                    events,
                    vec![("kept", 21), ("reaped", 42)],
                    "#18739 {label}: a +1 packet restamp before window 1 must keep once then reap"
                );
            } else {
                assert_eq!(
                    events,
                    vec![("reaped", 21)],
                    "#18739 {label}: a dead imported replica must reap at window 1 with zero keeps"
                );
            }
        }
    }
}
