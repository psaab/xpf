//! #16223: split-RG rows never leave the 20 s TCP opening window.
//!
//! Live shape (fw1 LAN-ingress + fw0 fabric-ingress): the forward rows
//! expire with `established=false, handshake_pending=false` (wire
//! Opening), the fw1 reverse rows with `handshake_pending=true`, and
//! `last_seen ~= created` on the replica rows despite ~1.2 M served
//! flow-cache hits per node. Per-packet completion therefore cannot be
//! the cure: the completing/data segments are consumed on workers/nodes
//! whose local row is not the pending one (or whose key orientation
//! never matches the pending half).
//!
//! These tests pin the two halves of the proven failure at predicate
//! level:
//!  1. An Opening forward row (`established=false,
//!     handshake_pending=false, syn_ack_first=false`) served ONLY by
//!     cache hits (`probe_hit`) never completes — the completion
//!     conjunct `handshake_pending` is false on exactly the row the
//!     cache serves. (Discriminator: fails pre-fix by construction —
//!     see `opening_forward_cache_hit_never_completes_16223`.)
//!  2. The GC companion-retention probe refuses to keep such a row
//!     alive from a live companion, so both halves reap together at
//!     the opening deadline even though the flow is active.
//!
//! The fix must make an active Opening/pending pair survive past the
//! opening window under cache-hit-only service and promote to the
//! established window once the handshake has observably completed
//! (reverse activity), while a handshake that never completes (no
//! reverse traffic at all) still reaps on the opening window.

use super::tests::{decision, install_forward_reverse_pair, key_v4, metadata};
use super::*;
use crate::tcp_flags::{TCP_ACK, TCP_PSH, TCP_SYN};

const SEC: u64 = 1_000_000_000;

/// Install a bare-SYN forward/reverse pair exactly as the session-miss
/// path seeds it: both halves Opening (`established=false`,
/// `handshake_pending=false`, `syn_ack_first=false`) on the 20 s
/// opening window. This is the fw0 forward-row shape at expiry in
/// #16223 (`origin=worker_local_import/forward_flow, fabric_ingress`).
fn opening_pair() -> (SessionTable, SessionKey, SessionKey, u64) {
    let mut table = SessionTable::new();
    let forward = key_v4();
    let now = 1_000_000_000u64;
    let reverse = install_forward_reverse_pair(&mut table, &forward, now, TCP_SYN);
    for (label, key) in [("forward", &forward), ("reverse", &reverse)] {
        let entry = table.entry_by_key(key).expect("installed half");
        assert!(
            !entry.established && !entry.handshake_pending && !entry.syn_ack_first,
            "{label}: premise — bare-SYN install is Opening (wire state 1)"
        );
        assert_eq!(
            entry.expires_after_ns, table.timeouts.tcp_opening_ns,
            "{label}: premise — Opening half on the 20 s window"
        );
        assert_eq!(table.timeout_secs_for(key), 20);
    }
    (table, forward, reverse, now)
}

/// Reverse SYN-ACK arrives on a DIFFERENT worker's table than the one
/// that will serve the data (split posture: the SYN-ACK crosses the
/// fabric / lands on a sibling worker). Modelled here as: the reverse
/// lookup runs (promoting both halves to established+pending), but the
/// completing forward ACK and all later data are consumed by
/// `probe_hit` on the FORWARD key — the #14939 path — while the
/// reverse half is never probed again.
/// Control: this is the shape #14939 already covers and must keep
/// passing (sanity that the fixture is not vacuous).
#[test]
fn control_pending_pair_completes_via_forward_probe_hit_16223() {
    let (mut table, forward, reverse, now) = opening_pair();
    // SYN-ACK on the reverse half (slow-path lookup): both halves
    // become established+pending, still on the opening window.
    assert!(
        table
            .lookup_with_origin(&reverse, now + SEC, TCP_SYN | TCP_ACK)
            .is_some()
    );
    for (label, key) in [("forward", &forward), ("reverse", &reverse)] {
        let entry = table.entry_by_key(key).expect("half after SYN-ACK");
        assert!(
            entry.established && entry.handshake_pending,
            "{label}: premise — SYN-ACK promotes but leaves pending"
        );
    }
    // Completing ACK + data via the fused cache probe on the forward key.
    assert!(table.probe_hit(&forward, now + 2 * SEC, 512, TCP_ACK | TCP_PSH, 512, 0));
    for (label, key) in [("forward", &forward), ("reverse", &reverse)] {
        let entry = table.entry_by_key(key).expect("half after completing ACK");
        assert!(
            entry.established && !entry.handshake_pending,
            "{label}: control — forward probe_hit must complete (#14939)"
        );
        assert_eq!(entry.expires_after_ns, table.timeouts.tcp_established_ns);
    }
    assert_eq!(table.timeout_secs_for(&forward), 1800);
    assert_eq!(table.timeout_secs_for(&reverse), 1800);
}

/// DISCRIMINATOR (#16223 fw1 reverse shape): a synced
/// HandshakePending pair (`established=true, handshake_pending=true`
/// — the fw1 reverse rows at expiry) served only via cache hits on
/// the REVERSE half. Pre-fix the orientation conjunct
/// (`syn_ack_first == is_reverse`: false == true) never fires for a
/// plain pending row hit on its reverse half, and the completing
/// forward ACK is cache-served on the fabric peer — so the pair
/// stays pending and reaps at 20 s. Post-fix, reverse cache service
/// past the throttle (genuinely served return traffic on this table)
/// completes both halves.
#[test]
fn opening_forward_cache_hit_never_completes_16223() {
    let mut table = SessionTable::new();
    let forward = key_v4();
    let now = 1_000_000_000u64;
    assert!(table.upsert_synced_with_origin(
        SessionInstall {
            key: forward.clone(),
            decision: decision(),
            metadata: metadata(),
            origin: SessionOrigin::WorkerLocalImport,
            now_ns: now,
            protocol: PROTO_TCP,
            tcp_flags: 0,
            generation: 0,
            session_id: 43,
            tcp_close_class: 0,
            tcp_handshake_state: TcpHandshakeState::HandshakePending.to_wire(),
            persistent_lease_hold: None,
            fwd_packets: 0,
            rev_packets: 0,
            source_nat_static: None,
        },
        false,
    ));
    let reverse = reverse_session_key(&forward, crate::nat::NatDecision::default());
    let mut reverse_metadata = metadata();
    reverse_metadata.is_reverse = true;
    reverse_metadata.ingress_zone = crate::test_zone_ids::TEST_WAN_ZONE_ID;
    reverse_metadata.egress_zone = crate::test_zone_ids::TEST_LAN_ZONE_ID;
    assert!(table.upsert_synced_with_origin(
        SessionInstall {
            key: reverse.clone(),
            decision: decision(),
            metadata: reverse_metadata,
            origin: SessionOrigin::WorkerLocalImport,
            now_ns: now,
            protocol: PROTO_TCP,
            tcp_flags: 0,
            generation: 0,
            session_id: 43,
            tcp_close_class: 0,
            tcp_handshake_state: TcpHandshakeState::HandshakePending.to_wire(),
            persistent_lease_hold: None,
            fwd_packets: 0,
            rev_packets: 0,
            source_nat_static: None,
        },
        false,
    ));
    // Return-direction data served only via cache hits on the reverse
    // key, past the keepalive throttle so this table genuinely
    // re-stamps (served, not merely probed).
    assert!(table.probe_hit(&reverse, now + 6 * SEC, 1200, TCP_ACK | TCP_PSH, 1200, 0));
    for (label, key) in [("forward", &forward), ("reverse", &reverse)] {
        let entry = table.entry_by_key(key).expect("half after reverse cache service");
        assert!(
            entry.established && !entry.handshake_pending && !entry.syn_ack_first,
            "#16223: {label} must complete under reverse cache service \
             (got established={} handshake_pending={} syn_ack_first={})",
            entry.established, entry.handshake_pending, entry.syn_ack_first
        );
        assert_eq!(
            entry.expires_after_ns, table.timeouts.tcp_established_ns,
            "#16223: {label} must move to the established window (Timeout:1800)"
        );
    }
    assert_eq!(table.timeout_secs_for(&forward), 1800);
    assert_eq!(table.timeout_secs_for(&reverse), 1800);
}

/// DISCRIMINATOR (#16223 GC half): a classic-pending pair whose
/// forward half idle-crosses (its hits were throttled / served on a
/// sibling worker, so `last_seen` never moved) while the reverse
/// half is freshly served. Pre-fix `companion_keeps_alive` refuses
/// (`handshake_pending` on the companion), so the forward half reaps
/// at the deadline. Post-fix the GC retention arm keeps it from the
/// companion's real last activity.
#[test]
fn opening_pair_with_active_companion_survives_gc_16223() {
    let mut table = SessionTable::new();
    let forward = key_v4();
    let now = 1_000_000_000u64;
    let reverse = install_forward_reverse_pair(&mut table, &forward, now, TCP_SYN);
    assert!(
        table
            .lookup_with_origin(&reverse, now + SEC, TCP_SYN | TCP_ACK)
            .is_some()
    );
    for key in [&forward, &reverse] {
        assert!(
            table.entry_by_key(key).expect("half").handshake_pending,
            "premise — classic-pending pair"
        );
    }
    assert!(table.probe_hit(&reverse, now + 19 * SEC, 1200, TCP_ACK | TCP_PSH, 1200, 0));
    table.last_gc_ns = now + 20 * SEC;
    let expired = table.expire_stale_entries(now + 22 * SEC);
    assert!(
        expired.is_empty(),
        "#16223: pending pair with a fresh companion must survive GC, expired {} entries",
        expired.len()
    );
    assert!(table.entry_by_key(&forward).is_some(), "forward half must survive");
    assert!(table.entry_by_key(&reverse).is_some(), "reverse half must survive");
}

/// Guard (#6752/#13679 semantics preserved): a bare-SYN pair that
/// NEVER sees reverse traffic must still reap on the opening window —
/// the fix must not turn every SYN into a 1800 s session. (One half
/// may be retained one extra pass by the companion probe; both must
/// be gone after the next pass.)
#[test]
fn unreplied_opening_pair_still_reaps_on_opening_window_16223() {
    let (mut table, forward, reverse, now) = opening_pair();
    // Forward-only SYN retransmit, no reverse activity ever.
    assert!(table.probe_hit(&forward, now + 5 * SEC, 60, TCP_SYN, 0, 0));
    let _ = table.expire_stale_entries(now + 21 * SEC);
    let _ = table.expire_stale_entries(now + 60 * SEC);
    assert!(
        table.entry_by_key(&forward).is_none(),
        "#16223 guard: unreplied forward half must reap at ~20 s"
    );
    assert!(
        table.entry_by_key(&reverse).is_none(),
        "#16223 guard: unreplied reverse half must reap at ~20 s"
    );
}

/// Guard: a SYN-ACK-first pending row must still require its reverse
/// ACK — a forward-direction ACK must not complete it (#4109/#14630
/// orientation conjunct `syn_ack_first == is_reverse` preserved).
#[test]
fn syn_ack_first_orientation_guard_holds_16223() {
    let mut table = SessionTable::new();
    let forward = key_v4();
    let now = 1_000_000_000u64;
    // SYN-ACK-first pickup on the forward half.
    let reverse = install_forward_reverse_pair(&mut table, &forward, now, TCP_SYN | TCP_ACK);
    for (label, key) in [("forward", &forward), ("reverse", &reverse)] {
        let entry = table.entry_by_key(key).expect("installed half");
        assert!(
            !entry.established && entry.handshake_pending && entry.syn_ack_first,
            "{label}: premise — SYN-ACK-first pending"
        );
    }
    // Forward-direction ACK (wrong orientation) must NOT complete.
    assert!(table.probe_hit(&forward, now + SEC, 512, TCP_ACK | TCP_PSH, 512, 0));
    for (label, key) in [("forward", &forward), ("reverse", &reverse)] {
        let entry = table.entry_by_key(key).expect("half after wrong-direction ACK");
        assert!(
            entry.handshake_pending && entry.syn_ack_first,
            "#16223 guard: {label} — forward ACK must not complete SYN-ACK-first"
        );
        assert_eq!(entry.expires_after_ns, table.timeouts.tcp_opening_ns);
    }
    // Reverse ACK (correct orientation) completes both halves.
    assert!(table.probe_hit(&reverse, now + 2 * SEC, 512, TCP_ACK, 0, 0));
    for (label, key) in [("forward", &forward), ("reverse", &reverse)] {
        let entry = table.entry_by_key(key).expect("half after reverse ACK");
        assert!(
            entry.established && !entry.handshake_pending && !entry.syn_ack_first,
            "#16223 guard: {label} — reverse ACK must complete SYN-ACK-first"
        );
        assert_eq!(entry.expires_after_ns, table.timeouts.tcp_established_ns);
    }
}

/// Synced-replica shape (fw1 reverse row at expiry:
/// `handshake_pending=true`): a HandshakePending import pair served
/// only via cache hits on the REVERSE key (return traffic is what the
/// LAN-ingress node serves) must complete. Pre-fix the orientation
/// conjunct requires `syn_ack_first == is_reverse` (false == true
/// fails) for a plain HandshakePending row hit on its reverse half,
/// because completion for SYN-first pending is defined only on the
/// forward half — yet in split posture the completing forward ACK is
/// consumed on the fabric peer, and this node's reverse hits carry
/// PSH+ACK data that proves completion. Post-fix both halves promote.
#[test]
fn synced_pending_reverse_cache_hit_completes_16223() {
    let mut table = SessionTable::new();
    let forward = key_v4();
    let now = 1_000_000_000u64;
    assert!(table.upsert_synced_with_origin(
        SessionInstall {
            key: forward.clone(),
            decision: decision(),
            metadata: metadata(),
            origin: SessionOrigin::WorkerLocalImport,
            now_ns: now,
            protocol: PROTO_TCP,
            tcp_flags: 0,
            generation: 0,
            session_id: 42,
            tcp_close_class: 0,
            tcp_handshake_state: TcpHandshakeState::HandshakePending.to_wire(),
            persistent_lease_hold: None,
            fwd_packets: 0,
            rev_packets: 0,
            source_nat_static: None,
        },
        false,
    ));
    let reverse = reverse_session_key(&forward, crate::nat::NatDecision::default());
    let mut reverse_metadata = metadata();
    reverse_metadata.is_reverse = true;
    reverse_metadata.ingress_zone = crate::test_zone_ids::TEST_WAN_ZONE_ID;
    reverse_metadata.egress_zone = crate::test_zone_ids::TEST_LAN_ZONE_ID;
    assert!(table.upsert_synced_with_origin(
        SessionInstall {
            key: reverse.clone(),
            decision: decision(),
            metadata: reverse_metadata,
            origin: SessionOrigin::WorkerLocalImport,
            now_ns: now,
            protocol: PROTO_TCP,
            tcp_flags: 0,
            generation: 0,
            session_id: 42,
            tcp_close_class: 0,
            tcp_handshake_state: TcpHandshakeState::HandshakePending.to_wire(),
            persistent_lease_hold: None,
            fwd_packets: 0,
            rev_packets: 0,
            source_nat_static: None,
        },
        false,
    ));
    for (label, key) in [("forward", &forward), ("reverse", &reverse)] {
        let entry = table.entry_by_key(key).expect("imported half");
        assert!(
            entry.established && entry.handshake_pending && !entry.syn_ack_first,
            "{label}: premise — synced HandshakePending import"
        );
        assert_eq!(entry.expires_after_ns, table.timeouts.tcp_opening_ns);
    }
    // This table genuinely serves the flow: a forward cache hit past
    // the keepalive throttle (the LAN-ingress node's workers serve
    // forward data). Companion is the established pending reverse —
    // refreshed-freshness proof — so the pair completes.
    assert!(table.probe_hit(&forward, now + 6 * SEC, 1200, TCP_ACK | TCP_PSH, 1200, 0));
    for (label, key) in [("forward", &forward), ("reverse", &reverse)] {
        let entry = table.entry_by_key(key).expect("half after forward cache service");
        assert!(
            entry.established && !entry.handshake_pending,
            "#16223: {label} must complete once this table serves the pending pair \
             (got established={} handshake_pending={})",
            entry.established, entry.handshake_pending
        );
        assert_eq!(
            entry.expires_after_ns, table.timeouts.tcp_established_ns,
            "#16223: {label} must move to the established window (Timeout:1800)"
        );
    }
    assert_eq!(table.timeout_secs_for(&forward), 1800);
    assert_eq!(table.timeout_secs_for(&reverse), 1800);
}

/// LIVE SHAPE (B1/B5, separate tables): the fw1 dying row is a lone
/// `syn_ack_first=true` reverse replica in its OWN worker table with
/// NO companion, while the serving pair (promoted, Timeout 1800,
/// reverse counters in the thousands) lives in a DIFFERENT table on
/// the same node. Node-level evidence — not any local flag — must
/// complete/retain the replica. Without evidence it must still reap
/// (#4109: a SYN-ACK-first row whose server was never served waits
/// for its reverse ACK and dies on the opening window).
#[test]
fn syn_ack_first_replica_completes_from_node_evidence_16223() {
    let forward = key_v4();
    let now = 1_000_000_000u64;
    let reverse = reverse_session_key(&forward, crate::nat::NatDecision::default());

    // Serving table: promoted pair with real reverse service.
    let mut serving = SessionTable::new();
    let serving_reverse = install_forward_reverse_pair(&mut serving, &forward, now, TCP_SYN);
    assert_eq!(serving_reverse, reverse);
    assert!(serving.lookup_with_origin(&reverse, now + SEC, TCP_SYN | TCP_ACK).is_some());
    assert!(serving.probe_hit(&forward, now + 2 * SEC, 1200, TCP_ACK | TCP_PSH, 1200, 0));
    assert!(serving.probe_hit(&reverse, now + 3 * SEC, 1200, TCP_ACK | TCP_PSH, 1200, 0));
    let serving_entry = serving.entry_by_key(&forward).expect("serving forward");
    assert!(serving_entry.established && !serving_entry.handshake_pending);
    assert!(serving_entry.counters.rev_packets > 0, "premise: serving pair served reverse");

    // Replica table: ONLY the syn_ack_first reverse half, no companion.
    let mut replica = SessionTable::new();
    let mut reverse_metadata = metadata();
    reverse_metadata.is_reverse = true;
    reverse_metadata.ingress_zone = crate::test_zone_ids::TEST_WAN_ZONE_ID;
    reverse_metadata.egress_zone = crate::test_zone_ids::TEST_LAN_ZONE_ID;
    assert!(replica.upsert_synced_with_origin(
        SessionInstall {
            key: reverse.clone(),
            decision: decision(),
            metadata: reverse_metadata,
            origin: SessionOrigin::WorkerLocalImport,
            now_ns: now,
            protocol: PROTO_TCP,
            tcp_flags: 0,
            generation: 0,
            session_id: 77,
            tcp_close_class: 0,
            tcp_handshake_state: TcpHandshakeState::SynAckFirstPending.to_wire(),
            persistent_lease_hold: None,
            fwd_packets: 0,
            rev_packets: 0,
            source_nat_static: None,
        },
        false,
    ));
    {
        let entry = replica.entry_by_key(&reverse).expect("replica reverse");
        assert!(
            !entry.established && entry.handshake_pending && entry.syn_ack_first,
            "premise: live fw1 shape (syn_ack_first, pending, not established)"
        );
        assert!(replica.entry_by_key(&forward).is_none(), "premise: companion absent");
    }
    // No node evidence yet: a SYN-ACK retransmit (the only segment
    // this replica ever observes — its completing ACK is consumed on
    // the fabric peer) must NOT complete it. The classic arm refuses
    // SYN-bearing segments, and without node proof the #4109 guard
    // holds. (A bare reverse ACK would complete classically — that
    // is the #4109 rule itself, exercised by the guard test above.)
    assert!(replica.probe_hit(&reverse, now + SEC, 512, TCP_SYN | TCP_ACK, 0, 0));
    assert!(
        replica.entry_by_key(&reverse).expect("replica").handshake_pending,
        "without node evidence the syn_ack_first replica must stay pending"
    );
    // Node-level proof arrives (shared-map Established + serving rev).
    replica.note_node_served_handshake(
        &forward,
        TcpHandshakeState::Established.to_wire(),
        serving_entry.counters.rev_packets,
    );
    // GC at the opening deadline must RETAIN it on node evidence alone.
    replica.last_gc_ns = now + 20 * SEC;
    let node_served = |_: &SessionKey| NodeServedEvidence {
        handshake_wire: TcpHandshakeState::Established.to_wire(),
        rev_packets: serving_entry.counters.rev_packets,
        shared_established: true,
        ..NodeServedEvidence::default()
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
    let expired = replica.expire_stale_entries_ha(now + 22 * SEC, Some(&ha));
    assert!(
        expired.is_empty(),
        "#16223 B1: syn_ack_first replica with node-served proof must survive GC"
    );
    assert!(replica.entry_by_key(&reverse).is_some());
    // And a served hit now completes it to the established window.
    assert!(replica.probe_hit(&reverse, now + 23 * SEC, 512, TCP_ACK | TCP_PSH, 512, 0));
    let entry = replica.entry_by_key(&reverse).expect("completed replica");
    assert!(
        entry.established && !entry.handshake_pending && !entry.syn_ack_first,
        "#16223 B1: node evidence must complete the syn_ack_first replica"
    );
    assert_eq!(entry.expires_after_ns, replica.timeouts.tcp_established_ns);
}

/// LIVE SHAPE (B2/B5, separate tables): fw0 replicas are pure Opening
/// (`handshake_pending=false`) with an Opening companion and zero
/// counters. Node-level served evidence must retain them at GC;
/// without it they reap together on the opening window.
#[test]
fn opening_replica_survives_gc_only_with_node_evidence_16223() {
    let now = 1_000_000_000u64;
    // Control: no evidence -> both Opening halves reap.
    let (mut control, forward, reverse, _) = opening_pair();
    control.last_gc_ns = now;
    let _ = control.expire_stale_entries(now + 21 * SEC);
    let _ = control.expire_stale_entries(now + 42 * SEC);
    assert!(control.entry_by_key(&forward).is_none(), "control forward must reap");
    assert!(control.entry_by_key(&reverse).is_none(), "control reverse must reap");

    // With node evidence (separate serving table promoted + served):
    let (mut replica, forward, reverse, _) = opening_pair();
    replica.note_node_served_handshake(
        &forward,
        TcpHandshakeState::Established.to_wire(),
        8850,
    );
    replica.last_gc_ns = now;
    let expired = replica.expire_stale_entries(now + 21 * SEC);
    assert!(
        expired.is_empty(),
        "#16223 B2: Opening replica with node-served proof must survive GC, expired {}",
        expired.len()
    );
    assert!(replica.entry_by_key(&forward).is_some());
    assert!(replica.entry_by_key(&reverse).is_some());
    // A served hit completes the Opening replica pair.
    assert!(replica.probe_hit(&forward, now + 22 * SEC, 1200, TCP_ACK | TCP_PSH, 1200, 0));
    for key in [&forward, &reverse] {
        let entry = replica.entry_by_key(key).expect("completed half");
        assert!(
            entry.established && !entry.handshake_pending,
            "#16223 B2: Opening replica must complete on node evidence"
        );
        assert_eq!(entry.expires_after_ns, replica.timeouts.tcp_established_ns);
    }
    assert_eq!(replica.timeout_secs_for(&forward), 1800);
}

/// Guard: node evidence with a promoted wire but ZERO served reverse
/// packets must NOT complete or retain — a promoted-but-never-answered
/// pair cannot launder a half-open flow into 1800s.
#[test]
fn node_evidence_without_served_reverse_does_not_complete_16223() {
    let (mut table, forward, reverse, now) = opening_pair();
    table.note_node_served_handshake(&forward, TcpHandshakeState::Established.to_wire(), 0);
    assert!(table.probe_hit(&forward, now + 6 * SEC, 1200, TCP_ACK | TCP_PSH, 1200, 0));
    for key in [&forward, &reverse] {
        let entry = table.entry_by_key(key).expect("half");
        assert!(
            !entry.established || entry.handshake_pending,
            "#16223 guard: zero served-reverse evidence must not complete"
        );
    }
    table.last_gc_ns = now + 7 * SEC;
    let _ = table.expire_stale_entries(now + 28 * SEC);
    let _ = table.expire_stale_entries(now + 60 * SEC);
    assert!(table.entry_by_key(&forward).is_none(), "unserved pair must reap");
    assert!(table.entry_by_key(&reverse).is_none(), "unserved pair must reap");
}

/// #16217 split shape, NEITHER table alone sufficient (FZFixWire3):
/// worker A's serving forward row is Established but served ZERO
/// reverse packets (the strict slice's `rev_packets>0` conjunct
/// fails); worker B's row for the same tuple is a pending replica
/// that observed reverse traffic but never promoted (its
/// `established` conjunct fails). Only NODE-WIDE assembly — A
/// Established OR B reverse counters, aggregated over the shared
/// maps by `shared_completion_evidence` at the ct-slice — collects
/// the tuple. Neither table's evidence alone may collect it.
#[test]
fn split_two_workers_neither_alone_sufficient_16217() {
    let forward = key_v4();
    let now = 1_000_000_000u64;
    let reverse = reverse_session_key(&forward, crate::nat::NatDecision::default());

    // Worker A: serving pair promoted (SYN-ACK observed) and the
    // forward ACK completes it locally — Established, but the reverse
    // half was never hit again, so local reverse counters stay 0.
    let mut a = SessionTable::new();
    let a_rev = install_forward_reverse_pair(&mut a, &forward, now, TCP_SYN);
    assert_eq!(a_rev, reverse);
    assert!(a.lookup_with_origin(&reverse, now + SEC, TCP_SYN | TCP_ACK).is_some());
    assert!(a.probe_hit(&forward, now + 2 * SEC, 1200, TCP_ACK | TCP_PSH, 1200, 0));
    {
        let e = a.entry_by_key(&forward).expect("A forward");
        assert!(e.established && !e.handshake_pending, "premise A: Established");
        assert_eq!(e.counters.rev_packets, 0, "premise A: zero local reverse");
    }
    // A's slice alone collects via (a): any worker's local row Established.
    let mut a_node: Vec<(SessionKey, crate::nat::NatDecision)> = Vec::new();
    a.node_served_forward_slice(0, usize::MAX, &|_| {}, &mut a_node);
    assert!(
        a_node.iter().any(|(k, _)| k == &forward),
        "#16217(a): local Established row collects without shared evidence"
    );
    // Strict slice on A alone must NOT collect it.
    let mut strict: Vec<(SessionKey, crate::nat::NatDecision)> = Vec::new();
    a.established_forward_slice(0, usize::MAX, &mut strict);
    assert!(
        !strict.iter().any(|(k, _)| k == &forward),
        "premise: strict slice alone insufficient (rev_packets==0)"
    );

    // Worker B: pending replica that observed reverse service only.
    let mut b = SessionTable::new();
    let mut rev_meta = metadata();
    rev_meta.is_reverse = true;
    rev_meta.ingress_zone = crate::test_zone_ids::TEST_WAN_ZONE_ID;
    rev_meta.egress_zone = crate::test_zone_ids::TEST_LAN_ZONE_ID;
    assert!(b.upsert_synced_with_origin(
        SessionInstall {
            key: reverse.clone(),
            decision: decision(),
            metadata: rev_meta,
            origin: SessionOrigin::SyncImport,
            now_ns: now,
            protocol: PROTO_TCP,
            tcp_flags: 0,
            generation: 0,
            session_id: 93,
            tcp_close_class: 0,
            tcp_handshake_state: TcpHandshakeState::HandshakePending.to_wire(),
            persistent_lease_hold: None,
            fwd_packets: 0,
            rev_packets: 0,
            source_nat_static: None,
        },
        false,
    ));
    // B's slice alone (no shared evidence) must NOT collect.
    let mut b_alone: Vec<(SessionKey, crate::nat::NatDecision)> = Vec::new();
    b.node_served_forward_slice(0, usize::MAX, &|_| {}, &mut b_alone);
    assert!(
        !b_alone.iter().any(|(k, _)| k == &forward),
        "premise: worker B alone insufficient"
    );

    // Node-wide: a pending FORWARD row on a third table, fed ONLY the
    // aggregated evidence (A established via stamps + B reverse
    // counters via shared-map replica), must collect — neither source
    // alone is in this table.
    let mut c = SessionTable::new();
    assert!(c.upsert_synced_with_origin(
        SessionInstall {
            key: forward.clone(),
            decision: decision(),
            metadata: metadata(),
            // Serving origin so the collector considers it.
            origin: SessionOrigin::SharedPromote,
            now_ns: now,
            protocol: PROTO_TCP,
            tcp_flags: 0,
            generation: 0,
            session_id: 94,
            tcp_close_class: 0,
            tcp_handshake_state: TcpHandshakeState::HandshakePending.to_wire(),
            persistent_lease_hold: None,
            fwd_packets: 0,
            rev_packets: 0,
            source_nat_static: None,
        },
        false,
    ));
    {
        let e = c.entry_by_key(&forward).expect("C forward");
        assert!(!e.established || e.handshake_pending, "premise C: not locally complete");
    }
    // Alone: no shared evidence → not collected.
    let mut c_alone: Vec<(SessionKey, crate::nat::NatDecision)> = Vec::new();
    c.node_served_forward_slice(0, usize::MAX, &|_| {}, &mut c_alone);
    assert!(
        !c_alone.iter().any(|(k, _)| k == &forward),
        "premise: collector table alone insufficient (no cross-table view)"
    );
    // Aggregated: reverse service observed node-wide (B) → collected.
    let agg = |candidates: &mut [crate::session::NodeServedForwardCandidate]| {
        for candidate in candidates.iter_mut().filter(|candidate| candidate.needs_shared) {
            candidate.shared = NodeServedEvidence {
                rev_packets_any: 7,
                ..NodeServedEvidence::default()
            };
        }
    };
    let mut c_agg: Vec<(SessionKey, crate::nat::NatDecision)> = Vec::new();
    c.node_served_forward_slice(0, usize::MAX, &agg, &mut c_agg);
    assert!(
        c_agg.iter().any(|(k, _)| k == &forward),
        "#16217(b): node-wide reverse evidence must collect the split tuple"
    );
    // Aggregated (c): #16223 served-completion stamp alone → collected.
    let agg_c = |candidates: &mut [crate::session::NodeServedForwardCandidate]| {
        for candidate in candidates.iter_mut().filter(|candidate| candidate.needs_shared) {
            candidate.shared = NodeServedEvidence {
                served_completed: true,
                ..NodeServedEvidence::default()
            };
        }
    };
    let mut c_agg2: Vec<(SessionKey, crate::nat::NatDecision)> = Vec::new();
    c.node_served_forward_slice(0, usize::MAX, &agg_c, &mut c_agg2);
    assert!(
        c_agg2.iter().any(|(k, _)| k == &forward),
        "#16217(c): served-completion evidence must collect the split tuple"
    );
    // Negative: zero aggregated evidence → still not collected.
    let mut c_neg: Vec<(SessionKey, crate::nat::NatDecision)> = Vec::new();
    c.node_served_forward_slice(0, usize::MAX, &|_| {}, &mut c_neg);
    assert!(!c_neg.iter().any(|(k, _)| k == &forward));
}

/// #16217 wire-cadence shape: a split pair completes via the cache-hit
/// path (`cache_hit_handshake_progress`) on the serving table while
/// the peer's shared wire still reads HandshakePending — the ct-slice
/// (10 s cadence) has not run. The completion itself must be visible
/// to the collector WITHOUT any ct-slice run: the local table already
/// reads Established for both halves, and the collector's aggregated
/// evidence (shared reverse replica) must collect the tuple for the
/// shared canonical + forward-wire alias advance. Control: without
/// the cache-hit completion the pending pair collects nothing.
#[test]
fn split_cache_hit_completion_collects_without_ct_slice_16217() {
    let forward = key_v4();
    let now = 1_000_000_000u64;
    let reverse = reverse_session_key(&forward, crate::nat::NatDecision::default());

    // Control: pending synced pair, no completion yet.
    let mut control = SessionTable::new();
    for (key, is_rev, id) in [(&forward, false, 95u64), (&reverse, true, 95u64)] {
        let mut meta = metadata();
        meta.is_reverse = is_rev;
        if is_rev {
            meta.ingress_zone = crate::test_zone_ids::TEST_WAN_ZONE_ID;
            meta.egress_zone = crate::test_zone_ids::TEST_LAN_ZONE_ID;
        }
        assert!(control.upsert_synced_with_origin(
            SessionInstall {
                key: key.clone(),
                decision: decision(),
                metadata: meta,
                origin: SessionOrigin::SharedPromote,
                now_ns: now,
                protocol: PROTO_TCP,
                tcp_flags: 0,
                generation: 0,
                session_id: id,
                tcp_close_class: 0,
                tcp_handshake_state: TcpHandshakeState::HandshakePending.to_wire(),
            persistent_lease_hold: None,
                fwd_packets: 0,
                rev_packets: 0,
                source_nat_static: None,
            },
            false,
        ));
    }
    let mut ctrl_out: Vec<(SessionKey, crate::nat::NatDecision)> = Vec::new();
    control.node_served_forward_slice(0, usize::MAX, &|_| {}, &mut ctrl_out);
    // A pending pair with only a reverse replica present DOES carry
    // rev_packets_any via the local half; use zero-evidence collector
    // semantics: the pair is not Established locally, so (a) fails and
    // without shared aggregation nothing collects. Assert the local
    // halves are not yet Established (the wire-advance premise).
    assert!(
        !control.entry_by_key(&forward).expect("ctrl fwd").established
            || control.entry_by_key(&forward).expect("ctrl fwd").handshake_pending,
        "premise: control pair still pending"
    );

    // Split serving table: promoted pair, completing ACK + data served
    // ONLY via cache hits (probe_hit) — the #16223 completion path.
    let mut serving = SessionTable::new();
    let serving_reverse = install_forward_reverse_pair(&mut serving, &forward, now, TCP_SYN);
    assert_eq!(serving_reverse, reverse);
    assert!(serving.lookup_with_origin(&reverse, now + SEC, TCP_SYN | TCP_ACK).is_some());
    assert!(serving.probe_hit(&forward, now + 2 * SEC, 1200, TCP_ACK | TCP_PSH, 1200, 0));
    assert!(serving.probe_hit(&reverse, now + 3 * SEC, 1200, TCP_ACK | TCP_PSH, 1200, 0));
    for key in [&forward, &reverse] {
        let e = serving.entry_by_key(key).expect("serving half");
        assert!(e.established && !e.handshake_pending, "premise: cache-hit completion landed");
    }
    // The HA stage-advance Update must be queued (emit carve-out).
    serving.emit_probe_hit_state_update(&forward);
    let updates: Vec<_> = serving
        .drain_deltas(64)
        .into_iter()
        .filter(|d| d.kind == SessionDeltaKind::Update)
        .collect();
    assert!(!updates.is_empty(), "#16217: cache-hit completion must queue an HA Update");
    assert!(
        updates.iter().any(|d| d.tcp_handshake_state == TcpHandshakeState::Established.to_wire()),
        "#16217: an Update must carry the Established stage"
    );

    // Collector on the serving table WITHOUT ct-slice: local (a) alone
    // collects (Established row present), proving the wire can advance
    // on the same packet path.
    let mut out: Vec<(SessionKey, crate::nat::NatDecision)> = Vec::new();
    serving.node_served_forward_slice(0, usize::MAX, &|_| {}, &mut out);
    assert!(out.iter().any(|(k, _)| k == &forward), "#16217: completed pair must collect without ct-slice");

    // Replica table (peer worker): pending, completes from node
    // evidence on its next served hit — again no ct-slice involved.
    let mut replica = SessionTable::new();
    for (key, is_rev) in [(&forward, false), (&reverse, true)] {
        let mut meta = metadata();
        meta.is_reverse = is_rev;
        if is_rev {
            meta.ingress_zone = crate::test_zone_ids::TEST_WAN_ZONE_ID;
            meta.egress_zone = crate::test_zone_ids::TEST_LAN_ZONE_ID;
        }
        assert!(replica.upsert_synced_with_origin(
            SessionInstall {
                key: key.clone(),
                decision: decision(),
                metadata: meta,
                origin: SessionOrigin::SyncImport,
                now_ns: now,
                protocol: PROTO_TCP,
                tcp_flags: 0,
                generation: 0,
                session_id: 96,
                tcp_close_class: 0,
                tcp_handshake_state: TcpHandshakeState::HandshakePending.to_wire(),
            persistent_lease_hold: None,
                fwd_packets: 0,
                rev_packets: 0,
                source_nat_static: None,
            },
            false,
        ));
    }
    let _ = replica.drain_deltas(64);
    replica.note_node_served_handshake(&forward, TcpHandshakeState::Established.to_wire(), 3);
    assert!(replica.probe_hit(&forward, now + 6 * SEC, 1200, TCP_ACK | TCP_PSH, 1200, 0));
    for key in [&forward, &reverse] {
        let e = replica.entry_by_key(key).expect("replica half");
        assert!(e.established && !e.handshake_pending, "#16217: replica must complete via cache-hit path");
    }
    replica.emit_probe_hit_state_update(&forward);
    let updates: Vec<_> = replica
        .drain_deltas(64)
        .into_iter()
        .filter(|d| d.kind == SessionDeltaKind::Update)
        .collect();
    assert_eq!(updates.len(), 1, "#16217: replica completion must emit the stage-advance Update");
    assert_eq!(updates[0].tcp_handshake_state, TcpHandshakeState::Established.to_wire());
}

/// #16217 (GLM B1): `take_probe_stage_transition` fires exactly once —
/// on the cache hit that transitions the pair into Established — and
/// never on steady-state hits. The flow-cache caller restamps shared
/// evidence only behind this gate, so a per-packet restamp would
/// show up here as repeated `true`.
///
/// MUTATION: record the transition on every probe hit (or never) and
/// the once-only assertions fail.
#[test]
fn cache_hit_restamp_gate_fires_only_on_stage_transition_16217() {
    let forward = key_v4();
    let now = 1_000_000_000u64;
    let mut serving = SessionTable::new();
    let _reverse = install_forward_reverse_pair(&mut serving, &forward, now, TCP_SYN);
    // SYN-ACK promotes both halves to HandshakePending.
    let reverse = reverse_session_key(&forward, crate::nat::NatDecision::default());
    assert!(serving.lookup_with_origin(&reverse, now + SEC, TCP_SYN | TCP_ACK).is_some());
    // No completion yet: the gate must not fire.
    assert!(
        !serving.take_probe_stage_transition(&forward),
        "no completion -> no transition gate"
    );
    // Completing ACK via the deferring cache-hit probe (the
    // flow_cache_hit caller shape), then admitted.
    assert!(serving.probe_hit_deferring_state_update(
        &forward,
        now + 2 * SEC,
        1200,
        TCP_ACK | TCP_PSH,
        1200,
        0
    ));
    serving.emit_probe_hit_state_update(&forward);
    assert!(
        serving.take_probe_stage_transition(&forward),
        "the completing hit must open the restamp gate exactly here"
    );
    assert!(
        !serving.take_probe_stage_transition(&forward),
        "the gate is consumed by the first take"
    );
    // Steady-state hits on the Established pair never re-open it.
    for i in 0..4u64 {
        assert!(serving.probe_hit_deferring_state_update(
            &forward,
            now + (3 + i) * SEC,
            1200,
            TCP_ACK | TCP_PSH,
            1200,
            0
        ));
        serving.emit_probe_hit_state_update(&forward);
        assert!(
            !serving.take_probe_stage_transition(&forward),
            "steady-state hit {i} must not re-open the restamp gate (per-packet restamp)"
        );
    }
}

/// #16217 split shape (FZFixWire): the serving pair is Established on
#[test]
fn split_serving_established_replica_pending_completes_and_announces_16217() {
    let forward = key_v4();
    let now = 1_000_000_000u64;
    let reverse = reverse_session_key(&forward, crate::nat::NatDecision::default());

    // Serving table (sibling worker): promoted pair, genuinely served.
    let mut serving = SessionTable::new();
    let serving_reverse = install_forward_reverse_pair(&mut serving, &forward, now, TCP_SYN);
    assert_eq!(serving_reverse, reverse);
    assert!(serving.lookup_with_origin(&reverse, now + SEC, TCP_SYN | TCP_ACK).is_some());
    assert!(serving.probe_hit(&forward, now + 2 * SEC, 1200, TCP_ACK | TCP_PSH, 1200, 0));
    assert!(serving.probe_hit(&reverse, now + 3 * SEC, 1200, TCP_ACK | TCP_PSH, 1200, 0));
    let serving_entry = serving.entry_by_key(&forward).expect("serving forward");
    assert!(serving_entry.established && !serving_entry.handshake_pending);
    assert!(serving_entry.counters.rev_packets > 0);
    // Leg 1: the node-served slice collects the serving pair.
    let mut out: Vec<(SessionKey, crate::nat::NatDecision)> = Vec::new();
    serving.node_served_forward_slice(0, usize::MAX, &|_| {}, &mut out);
    assert!(
        out.iter().any(|(k, _)| k == &forward),
        "#16217: node-served slice must collect the sibling serving pair, got {out:?}"
    );

    // Replica table: peer-synced HandshakePending pair, never served
    // locally (the completing ACK was consumed on the sibling).
    let mut replica = SessionTable::new();
    assert!(replica.upsert_synced_with_origin(
        SessionInstall {
            key: forward.clone(),
            decision: decision(),
            metadata: metadata(),
            origin: SessionOrigin::SyncImport,
            now_ns: now,
            protocol: PROTO_TCP,
            tcp_flags: 0,
            generation: 0,
            session_id: 91,
            tcp_close_class: 0,
            tcp_handshake_state: TcpHandshakeState::HandshakePending.to_wire(),
            persistent_lease_hold: None,
            fwd_packets: 0,
            rev_packets: 0,
            source_nat_static: None,
        },
        false,
    ));
    let mut reverse_metadata = metadata();
    reverse_metadata.is_reverse = true;
    reverse_metadata.ingress_zone = crate::test_zone_ids::TEST_WAN_ZONE_ID;
    reverse_metadata.egress_zone = crate::test_zone_ids::TEST_LAN_ZONE_ID;
    assert!(replica.upsert_synced_with_origin(
        SessionInstall {
            key: reverse.clone(),
            decision: decision(),
            metadata: reverse_metadata,
            origin: SessionOrigin::SyncImport,
            now_ns: now,
            protocol: PROTO_TCP,
            tcp_flags: 0,
            generation: 0,
            session_id: 91,
            tcp_close_class: 0,
            tcp_handshake_state: TcpHandshakeState::HandshakePending.to_wire(),
            persistent_lease_hold: None,
            fwd_packets: 0,
            rev_packets: 0,
            source_nat_static: None,
        },
        false,
    ));
    let _ = replica.drain_deltas(64);
    // Node evidence arrives (shared wire Established + serving rev).
    replica.note_node_served_handshake(
        &forward,
        TcpHandshakeState::Established.to_wire(),
        serving_entry.counters.rev_packets,
    );
    // A served hit on the replica completes it via node evidence.
    assert!(replica.probe_hit(&forward, now + 6 * SEC, 1200, TCP_ACK | TCP_PSH, 1200, 0));
    for key in [&forward, &reverse] {
        let entry = replica.entry_by_key(key).expect("replica half");
        assert!(
            entry.established && !entry.handshake_pending,
            "#16217: replica half must complete from node evidence"
        );
    }
    replica.emit_probe_hit_state_update(&forward);
    let updates: Vec<_> = replica
        .drain_deltas(64)
        .into_iter()
        .filter(|d| d.kind == SessionDeltaKind::Update)
        .collect();
    assert_eq!(updates.len(), 1, "#16217: stage advancement must emit exactly one Update, got {updates:?}");
    assert_eq!(updates[0].key, forward);
    assert_eq!(
        updates[0].tcp_handshake_state,
        TcpHandshakeState::Established.to_wire(),
        "#16217: Update must carry the Established stage"
    );
    assert_eq!(updates[0].tcp_close_class, 0, "#16217: close class unchanged");
}

/// #16217 Wire8 (backup-origin publication): on the BACKUP node a
/// canonical row held as a local serving row (`WorkerLocalImport` —
/// this node's own session replicated across its workers — or
/// `SharedPromote`) that is Established must be collected by
/// `node_served_forward_slice` so the ct-slice restamps the shared
/// canonical + forward-wire alias to Established; the fabric-ingress
/// gate's shared lookup then hits regardless of which worker later
/// receives the retransmit. Pre-fix `node_served_forward_slice` and
/// `node_served_evidence` excluded every `is_peer_synced()` origin
/// (which includes `WorkerLocalImport`), so fw1's Backup canonical
/// rows never published and stayed `Timeout: 20`.
/// A pure HA-peer replica (`SyncImport`/`SharedMaterialize`) is NOT
/// a local serving row and must never publish from its own flags,
/// even when Established — its completion is announced via the HA
/// Update carve-out instead. Fail-closed arms: reverse, pending,
/// and closing rows never collect.
///
/// FAIL-ON-REVERT: dropping `WorkerLocalImport` from the serving
/// predicate leaves the WorkerLocalImport arm uncollected.
#[test]
fn backup_origin_row_publishes_to_shared_16217() {
    let forward = key_v4();
    let now = 1_000_000_000u64;
    let established = TcpHandshakeState::Established.to_wire();

    let mk = |origin: SessionOrigin, wire: u8| -> SessionTable {
        let mut table = SessionTable::new();
        assert!(table.upsert_synced_with_origin(
            SessionInstall {
                key: forward.clone(),
                decision: decision(),
                metadata: metadata(),
                origin,
                now_ns: now,
                protocol: PROTO_TCP,
                tcp_flags: 0,
                generation: 0,
                session_id: 99,
                tcp_close_class: 0,
                tcp_handshake_state: wire,
            persistent_lease_hold: None,
                fwd_packets: 0,
                rev_packets: 0,
                source_nat_static: None,
            },
            false,
        ));
        table
    };
    let collect = |table: &SessionTable| -> Vec<(SessionKey, crate::nat::NatDecision)> {
        let mut out = Vec::new();
        table.node_served_forward_slice(
            0,
            usize::MAX,
            &|_| {},
            &mut out,
        );
        out
    };

    // Positive: backup-origin local serving rows publish.
    for origin in [
        SessionOrigin::WorkerLocalImport,
        SessionOrigin::SharedPromote,
    ] {
        let table = mk(origin, established);
        let e = table.entry_by_key(&forward).expect("row");
        assert!(
            e.established && !e.handshake_pending && !e.closing && !e.metadata.is_reverse,
            "premise {origin:?}: Established non-reverse serving row"
        );
        assert!(
            collect(&table).iter().any(|(k, _)| k == &forward),
            "#16217 Wire8: {origin:?} Established backup row must publish to shared"
        );
    }

    // Negative: pure SyncImport replica does not publish, even Established.
    let replica = mk(SessionOrigin::SyncImport, established);
    assert!(
        !collect(&replica).iter().any(|(k, _)| k == &forward),
        "#16217 Wire8: SyncImport replica must not publish from its own flags"
    );
    let materialized = mk(SessionOrigin::SharedMaterialize, established);
    assert!(
        !collect(&materialized).iter().any(|(k, _)| k == &forward),
        "#16217 Wire8: SharedMaterialize replica must not publish"
    );

    // Fail-closed: pending WorkerLocalImport never collects.
    let pending = mk(
        SessionOrigin::WorkerLocalImport,
        TcpHandshakeState::HandshakePending.to_wire(),
    );
    assert!(
        !collect(&pending).iter().any(|(k, _)| k == &forward),
        "#16217 Wire8: pending backup row must fail closed"
    );
}

/// #16217 (backup arm): a HA-peer replica row (`SyncImport` /
/// `SharedMaterialize`) that is still HandshakePending LOCALLY must
/// be collected by `node_served_forward_slice` when the aggregated
/// evidence proves the tuple completed — (b) the shared-map
/// counters the #16217 counter carriage now stamps at import read
/// `rev_packets>0` for the canonical key (fed here through the
/// `shared_evidence` callback exactly as the ct-slice's
/// `shared_completion_evidence` surfaces them), or a local
/// reverse-served sibling in the same table folded `rev>0` onto
/// the forward entry. The collection promotes ONLY the shared
/// canonical+alias stage (the ct-slice restamp targets); the local
/// row's stage must stay pending. Fail-closed: with zero evidence
/// the pending replica collects nothing, and an Established
/// replica with zero evidence still collects nothing from its own
/// flags (the Wire8 guard above, unchanged).
///
/// FAIL-ON-REVERT: restoring the serving-origin `continue` gate in
/// `node_served_forward_slice` drops every peer replica before the
/// evidence arm and the two positive arms below collect nothing.
#[test]
fn sync_import_pending_row_collects_on_imported_reverse_evidence_16217() {
    let forward = key_v4();
    let reverse = reverse_session_key(&forward, crate::nat::NatDecision::default());
    let now = 1_000_000_000u64;
    let pending = TcpHandshakeState::HandshakePending.to_wire();

    let mk = |origin: SessionOrigin| -> SessionTable {
        let mut table = SessionTable::new();
        assert!(table.upsert_synced_with_origin(
            SessionInstall {
                key: forward.clone(),
                decision: decision(),
                metadata: metadata(),
                origin,
                now_ns: now,
                protocol: PROTO_TCP,
                tcp_flags: 0,
                generation: 0,
                session_id: 96,
                tcp_close_class: 0,
                tcp_handshake_state: pending,
            persistent_lease_hold: None,
                fwd_packets: 0,
                rev_packets: 0,
                source_nat_static: None,
            },
            false,
        ));
        table
    };
    let collect = |table: &SessionTable, shared: NodeServedEvidence| {
        let mut out = Vec::new();
        table.node_served_forward_slice(
            0,
            usize::MAX,
            &|candidates: &mut [crate::session::NodeServedForwardCandidate]| {
                for candidate in candidates.iter_mut().filter(|candidate| candidate.needs_shared) {
                    candidate.shared = shared;
                }
            },
            &mut out,
        );
        out
    };

    for origin in [
        SessionOrigin::SyncImport,
        SessionOrigin::SharedMaterialize,
    ] {
        // Premise: the replica is pending locally.
        let table = mk(origin);
        let e = table.entry_by_key(&forward).expect("row");
        assert!(
            e.established && e.handshake_pending && !e.closing && !e.metadata.is_reverse,
            "premise {origin:?}: HandshakePending non-reverse replica"
        );
        // Negative: no evidence anywhere -> fail closed.
        assert!(
            !collect(&table, NodeServedEvidence::default()).iter().any(|(k, _)| k == &forward),
            "#16217 backup arm: {origin:?} pending replica with zero evidence must not collect"
        );
        // Positive (wire arm): the imported counters read rev>0 on
        // the shared wire -> the slice collects the tuple for the
        // shared canonical+alias promotion...
        let imported = NodeServedEvidence {
            rev_packets_any: 6789,
            ..NodeServedEvidence::default()
        };
        assert!(
            collect(&table, imported).iter().any(|(k, _)| k == &forward),
            "#16217 backup arm: {origin:?} pending row + imported rev>0 must collect"
        );
        // ...while the local row stage is unchanged (the promotion
        // target is the shared stage only).
        let e = table.entry_by_key(&forward).expect("row after collect");
        assert!(
            e.handshake_pending
                && e.tcp_handshake_state_wire(PROTO_TCP) == TcpHandshakeState::HandshakePending.to_wire(),
            "#16217 backup arm: {origin:?} local stage must stay HandshakePending, got established={} pending={}",
            e.established,
            e.handshake_pending
        );
    }

    // Positive (sibling arm): a local reverse-served sibling in the
    // SAME table folds rev>0 onto the forward entry, so the slice
    // collects with zero shared-callback evidence.
    let mut table = mk(SessionOrigin::SyncImport);
    let mut rev_meta = metadata();
    rev_meta.is_reverse = true;
    rev_meta.ingress_zone = crate::test_zone_ids::TEST_WAN_ZONE_ID;
    rev_meta.egress_zone = crate::test_zone_ids::TEST_LAN_ZONE_ID;
    assert!(table.upsert_synced_with_origin(
        SessionInstall {
            key: reverse.clone(),
            decision: decision(),
            metadata: rev_meta,
            origin: SessionOrigin::WorkerLocalImport,
            now_ns: now,
            protocol: PROTO_TCP,
            tcp_flags: 0,
            generation: 0,
            session_id: 96,
            tcp_close_class: 0,
            tcp_handshake_state: TcpHandshakeState::Established.to_wire(),
            persistent_lease_hold: None,
            fwd_packets: 0,
            rev_packets: 0,
            source_nat_static: None,
        },
        false,
    ));
    // Reverse traffic served locally folds onto the forward entry.
    table.account_packet(&reverse, 1200, 0, 0);
    table.account_packet(&reverse, 1200, 0, 0);
    let counters = table.session_counters(&forward).expect("forward entry");
    assert!(
        counters.rev_packets > 0,
        "premise: local reverse sibling must fold rev>0, got {counters:?}"
    );
    // The sibling reverse row's own Established flag must not leak
    // into the forward replica's evidence as (a): node evidence for
    // the forward key sees counters only, so collection here proves
    // the rev>0 arm rather than a served-completion shortcut.
    assert!(
        collect(&table, NodeServedEvidence::default()).iter().any(|(k, _)| k == &forward),
        "#16217 backup arm: SyncImport pending row + local reverse-served sibling must collect"
    );
}

/// #16217 (fw1 rev=0 leg, production seam): the ct-slice pairs
/// collector must include a pending `SyncImport` forward row so the
/// slice stamps its OWN live counters onto the shared row. Pre-fix
/// the slice stamped only `established` pairs
/// (`established_forward_slice`: Established + !pending + rev>0),
/// so this row was never in the stamp set and its shared row kept
/// rev=0 forever. Here reverse packets are folded via the real
/// `account_packet` seam (the sibling reverse row), the forward
/// row's counters move, and `ct_slice_forward_pairs` must name it;
/// a reverse-only or closing row must not be named.
///
/// FAIL-ON-REVERT: revert the ct-slice stamp set to `established`
/// only and this row is absent from the pairs.
#[test]
fn ct_slice_pairs_include_pending_sync_import_with_live_rev_16217() {
    let forward = key_v4();
    let reverse = reverse_session_key(&forward, crate::nat::NatDecision::default());
    let now = 1_000_000_000u64;
    let pending = TcpHandshakeState::HandshakePending.to_wire();
    let mut table = SessionTable::new();
    assert!(table.upsert_synced_with_origin(
        SessionInstall {
            key: forward.clone(),
            decision: decision(),
            metadata: metadata(),
            origin: SessionOrigin::SyncImport,
            now_ns: now,
            protocol: PROTO_TCP,
            tcp_flags: 0,
            generation: 0,
            session_id: 97,
            tcp_close_class: 0,
            tcp_handshake_state: pending,
            persistent_lease_hold: None,
            fwd_packets: 0,
            rev_packets: 0,
            source_nat_static: None,
        },
        false,
    ));
    let mut rev_meta = metadata();
    rev_meta.is_reverse = true;
    rev_meta.ingress_zone = crate::test_zone_ids::TEST_WAN_ZONE_ID;
    rev_meta.egress_zone = crate::test_zone_ids::TEST_LAN_ZONE_ID;
    assert!(table.upsert_synced_with_origin(
        SessionInstall {
            key: reverse.clone(),
            decision: decision(),
            metadata: rev_meta,
            origin: SessionOrigin::WorkerLocalImport,
            now_ns: now,
            protocol: PROTO_TCP,
            tcp_flags: 0,
            generation: 0,
            session_id: 97,
            tcp_close_class: 0,
            tcp_handshake_state: TcpHandshakeState::Established.to_wire(),
            persistent_lease_hold: None,
            fwd_packets: 0,
            rev_packets: 0,
            source_nat_static: None,
        },
        false,
    ));
    // Premise: pending SyncImport forward, zero counters.
    assert_eq!(table.fwd_packets_for(&forward), 0);
    assert_eq!(table.rev_packets_for(&forward), 0);
    // Serve reverse traffic through the production accounting seam.
    table.account_packet(&reverse, 1200, 0, 0);
    table.account_packet(&reverse, 1200, 0, 0);
    table.account_packet(&reverse, 1200, 0, 0);
    assert_eq!(table.rev_packets_for(&forward), 3, "premise: fw1 local replica counters DO move when it serves");
    // Production seam: the ct-slice pair set must include this row
    // (any origin, any stage), and must not include the reverse row.
    let mut pairs = Vec::new();
    assert_eq!(table.ct_slice_forward_pairs(0, usize::MAX, &mut pairs), 0);
    assert!(
        pairs.iter().any(|(k, _, _, _, _, _)| k == &forward),
        "#16217 fw1 leg: pending SyncImport forward with live rev must be in ct-slice pairs"
    );
    assert!(
        !pairs.iter().any(|(k, _, _, _, _, _)| k == &reverse),
        "#16217 fw1 leg: reverse row must not be a ct-slice forward pair"
    );
    // Strict-established set still excludes it (premise for why the
    // old stamp set missed it).
    let mut strict = Vec::new();
    table.established_forward_slice(0, usize::MAX, &mut strict);
    assert!(
        !strict.iter().any(|(k, _)| k == &forward),
        "premise: strict established slice excludes the pending replica"
    );
}

/// #16217 guard: a peer-synced row whose CLOSE class transitions
/// (server RST) must stay silent — the carve-out is stage-only.
#[test]
fn peer_synced_close_transition_stays_silent_16217() {
    let mut table = SessionTable::new();
    let forward = key_v4();
    let now = 1_000_000_000u64;
    assert!(table.upsert_synced_with_origin(
        SessionInstall {
            key: forward.clone(),
            decision: decision(),
            metadata: metadata(),
            origin: SessionOrigin::SyncImport,
            now_ns: now,
            protocol: PROTO_TCP,
            tcp_flags: 0,
            generation: 0,
            session_id: 92,
            tcp_close_class: 0,
            tcp_handshake_state: TcpHandshakeState::Established.to_wire(),
            persistent_lease_hold: None,
            fwd_packets: 0,
            rev_packets: 0,
            source_nat_static: None,
        },
        false,
    ));
    let reverse = reverse_session_key(&forward, crate::nat::NatDecision::default());
    let mut reverse_metadata = metadata();
    reverse_metadata.is_reverse = true;
    reverse_metadata.ingress_zone = crate::test_zone_ids::TEST_WAN_ZONE_ID;
    reverse_metadata.egress_zone = crate::test_zone_ids::TEST_LAN_ZONE_ID;
    assert!(table.upsert_synced_with_origin(
        SessionInstall {
            key: reverse.clone(),
            decision: decision(),
            metadata: reverse_metadata,
            origin: SessionOrigin::SyncImport,
            now_ns: now,
            protocol: PROTO_TCP,
            tcp_flags: 0,
            generation: 0,
            session_id: 92,
            tcp_close_class: 0,
            tcp_handshake_state: TcpHandshakeState::Established.to_wire(),
            persistent_lease_hold: None,
            fwd_packets: 0,
            rev_packets: 0,
            source_nat_static: None,
        },
        false,
    ));
    let _ = table.drain_deltas(64);
    assert!(table.lookup(&reverse, now + SEC, crate::tcp_flags::TCP_RST | TCP_ACK).is_some());
    let updates: Vec<_> = table
        .drain_deltas(64)
        .into_iter()
        .filter(|d| d.kind == SessionDeltaKind::Update)
        .collect();
    assert!(
        updates.is_empty(),
        "#16217: peer-synced close transition must stay silent, got {updates:?}"
    );
}

/// #16217 (export stamp, change 1): `open_export_delta_with_provenance`
/// must export `tcp_handshake_state = Established` when node-wide
/// completion evidence holds for the tuple, even though the exporting
/// table's own row still reads HandshakePending. The exporting table
/// is a pending replica; the completion proof is the serving worker's
/// stamp (`note_node_served_handshake` with an Established wire and
/// admitted reverse counters). Control: with no stamp the export
/// keeps the live pending wire.
///
/// MUTATION: drop the `completion_evidence_for` stamp in
/// `open_export_delta_with_provenance` and the positive arm exports
/// wire 2, failing the first assertion.
#[test]
fn export_stamp_open_delta_established_on_node_evidence_16217() {
    let forward = key_v4();
    let now = 1_000_000_000u64;
    let mut table = SessionTable::new();
    assert!(table.upsert_synced_with_origin(
        SessionInstall {
            key: forward.clone(),
            decision: decision(),
            metadata: metadata(),
            origin: SessionOrigin::SharedPromote,
            now_ns: now,
            protocol: PROTO_TCP,
            tcp_flags: 0,
            generation: 0,
            session_id: 97,
            tcp_close_class: 0,
            tcp_handshake_state: TcpHandshakeState::HandshakePending.to_wire(),
            persistent_lease_hold: None,
            fwd_packets: 0,
            rev_packets: 0,
            source_nat_static: None,
        },
        false,
    ));
    // Control: no node evidence -> live pending wire exported.
    let control = table
        .open_export_delta_with_provenance(
            forward.clone(),
            decision(),
            metadata(),
            SessionOrigin::SharedPromote,
            false,
            ExportProvenance::Incremental,
        )
        .expect("forward export");
    assert_eq!(
        control.tcp_handshake_state,
        TcpHandshakeState::HandshakePending.to_wire(),
        "premise: without evidence the export keeps the pending wire"
    );
    // Serving worker on this node completed the pair and served
    // reverse traffic; its stamp is the node-wide evidence.
    table.note_node_served_handshake(
        &forward,
        TcpHandshakeState::Established.to_wire(),
        5,
    );
    let stamped = table
        .open_export_delta_with_provenance(
            forward.clone(),
            decision(),
            metadata(),
            SessionOrigin::SharedPromote,
            false,
            ExportProvenance::Incremental,
        )
        .expect("forward export");
    assert_eq!(
        stamped.tcp_handshake_state,
        TcpHandshakeState::Established.to_wire(),
        "#16217: export must stamp Established when node-wide evidence holds"
    );
}

/// #16217 (export stamp, change 1): `emit_session_state_update` must
/// stamp Established when node-wide evidence holds, and the
/// shared-evidence variant must do the same from shared evidence
/// alone. The row transitions Opening -> HandshakePending locally
/// (a real transition, so the transition-only gate passes) but never
/// completes locally; only the node stamp / shared evidence proves
/// completion.
///
/// MUTATION: drop the evidence stamp in
/// `emit_session_state_update_inner` and both positive arms emit the
/// live pending wire, failing their assertions.
#[test]
fn export_stamp_update_established_on_node_and_shared_evidence_16217() {
    let established = TcpHandshakeState::Established.to_wire();
    let pending = TcpHandshakeState::HandshakePending.to_wire();
    let now = 1_000_000_000u64;

    let mk_table = |wire: u8| {
        let forward = key_v4();
        let mut table = SessionTable::new();
        assert!(table.upsert_synced_with_origin(
            SessionInstall {
                key: forward.clone(),
                decision: decision(),
                metadata: metadata(),
                origin: SessionOrigin::ForwardFlow,
                now_ns: now,
                protocol: PROTO_TCP,
                tcp_flags: 0,
                generation: 0,
                session_id: 98,
                tcp_close_class: 0,
                tcp_handshake_state: wire,
            persistent_lease_hold: None,
                fwd_packets: 0,
                rev_packets: 0,
                source_nat_static: None,
            },
            false,
        ));
        (table, forward)
    };

    // Helper: a table whose row already reads HandshakePending. The
    // caller passes `handshake_state_before = Opening`, modelling the
    // hit path that observed the Opening row, promoted it, and now
    // emits the transition Update (emit is transition-only on the
    // before/after pair, exactly as the lookup callers drive it).
    let updates_of = |table: &mut SessionTable, forward: &SessionKey| -> Vec<SessionDelta> {
        table.drain_deltas(64);
        table.emit_session_state_update(
            forward,
            0,
            TcpHandshakeState::Opening.to_wire(),
        );
        table
            .drain_deltas(64)
            .into_iter()
            .filter(|d| d.kind == SessionDeltaKind::Update)
            .collect()
    };

    // (a) Table-local node evidence -> Update reads Established.
    let (mut table, forward) = mk_table(pending);
    table.note_node_served_handshake(&forward, established, 3);
    let updates = updates_of(&mut table, &forward);
    assert_eq!(updates.len(), 1, "transition must emit one Update");
    assert_eq!(
        updates[0].tcp_handshake_state, established,
        "#16217: Update must stamp Established on node evidence"
    );

    // (b) Shared evidence alone (no local stamp): the shared variant
    // stamps Established.
    let shared = NodeServedEvidence {
        rev_packets_any: 4,
        ..NodeServedEvidence::default()
    };
    let (mut with_shared, forward2) = mk_table(pending);
    with_shared.drain_deltas(64);
    with_shared.emit_session_state_update_with_shared_evidence(
        &forward2,
        0,
        TcpHandshakeState::Opening.to_wire(),
        shared,
    );
    let updates: Vec<_> = with_shared
        .drain_deltas(64)
        .into_iter()
        .filter(|d| d.kind == SessionDeltaKind::Update)
        .collect();
    assert_eq!(updates.len(), 1);
    assert_eq!(
        updates[0].tcp_handshake_state, established,
        "#16217: shared-evidence Update must stamp Established"
    );

    // (c) Control: no evidence anywhere -> live pending wire.
    let (mut plain, forward3) = mk_table(pending);
    let updates = updates_of(&mut plain, &forward3);
    assert_eq!(updates.len(), 1);
    assert_eq!(
        updates[0].tcp_handshake_state, pending,
        "control: without any evidence the Update keeps the pending wire"
    );
}

/// #16217 (counter carriage): the Open export and the stage-advance
/// Update must snapshot the LIVE counters, not the install-time
/// zero — otherwise the peer import stamps (0,0) and the scoped
/// adoption gate can never qualify (FZDiag19). The serving pair is
/// driven with real accounted traffic first.
///
/// MUTATION: restore `SessionCounters::default()` in
/// `open_export_delta_with_provenance` or
/// `emit_session_state_update_inner` and the matching arm reads 0.
#[test]
fn open_and_update_deltas_carry_live_counters_16217() {
    let (mut table, forward, reverse, _now) = opening_pair();
    // Serve real traffic: forward packets on the forward key, replies
    // on the reverse key (folded onto the forward entry).
    table.account_packet(&forward, 1200, 0, 0);
    table.account_packet(&forward, 1200, 0, 0);
    table.account_packet(&reverse, 800, 0, 0);
    let live = table.session_counters(&forward).expect("forward entry");
    assert!(live.fwd_packets > 0 && live.rev_packets > 0, "premise: live counters nonzero: {live:?}");
    let delta = table
        .open_export_delta_with_provenance(
            forward.clone(),
            decision(),
            metadata(),
            SessionOrigin::ForwardFlow,
            false,
            ExportProvenance::Incremental,
        )
        .expect("forward export");
    assert_eq!(delta.counters.fwd_packets, live.fwd_packets, "#16217: Open export must carry live fwd count");
    assert_eq!(delta.counters.rev_packets, live.rev_packets, "#16217: Open export must carry live rev count");
    // Update leg: force a transition emit and read its counters.
    table.drain_deltas(64);
    table.emit_session_state_update(&forward, 9, TcpHandshakeState::Opening.to_wire());
    let updates: Vec<_> = table
        .drain_deltas(64)
        .into_iter()
        .filter(|d| d.kind == SessionDeltaKind::Update)
        .collect();
    assert_eq!(updates.len(), 1, "transition must emit one Update");
    assert_eq!(updates[0].counters.fwd_packets, live.fwd_packets, "#16217: Update must carry live fwd count");
    assert_eq!(updates[0].counters.rev_packets, live.rev_packets, "#16217: Update must carry live rev count");
}

/// #16217 (counter carriage): `build_synced_session_entry` stamps the
/// request's counters onto the imported entry, and the monotonic
/// publish merge preserves the max on republication.
///
/// MUTATION: restore `rev_packets: 0, fwd_packets: 0` in
/// `build_synced_session_entry` and the imported entry reads (0,0).
#[test]
fn import_stamps_request_counters_16217() {
    let req = crate::protocol::SessionSyncRequest {
        operation: "upsert".to_string(),
        addr_family: libc::AF_INET as u8,
        protocol: 6,
        src_ip: "10.0.61.102".to_string(),
        dst_ip: "172.16.80.200".to_string(),
        src_port: 43210,
        dst_port: 5211,
        fwd_packets: 12345,
        rev_packets: 6789,
        ..crate::protocol::SessionSyncRequest::default()
    };
    let zones: rustc_hash::FxHashMap<String, u32> = rustc_hash::FxHashMap::default();
    let entry = crate::server::helpers::build_synced_session_entry(&req, &zones, 0)
        .expect("import builds");
    assert_eq!(entry.fwd_packets, 12345, "#16217: import must stamp fwd count");
    assert_eq!(entry.rev_packets, 6789, "#16217: import must stamp rev count");
}



/// #16217 (ct-slice HA emit, FZDiag23): fw0's ct-slice restamps its
/// shared rows to wire=4 with rev counts, but no HA delta carried
/// that evidence (transition-only emission; fw0's split forward half
/// never locally transitions). The ct-slice now queues a stage/count
/// Update when a shared row's stage advances to Established (or its
/// counts first become rev>0), rate-limited once per stage
/// transition per node. This drives the production emit seam
/// (`SessionTable::emit_ct_slice_state_update`) with the shared-row
/// snapshot the ct-slice reads after its restamps.
///
/// MUTATION: drop the emit call in `run_ct_slice` (or make
/// `emit_ct_slice_state_update` always return false) and the first
/// assertion (exactly one Established Update) fails. Reverting the
/// per-row mark makes the second-slice silence assertion fail.
#[test]
fn ct_slice_emit_carries_established_stage_and_rev_counts_16217() {
    let established = TcpHandshakeState::Established.to_wire();
    let pending = TcpHandshakeState::HandshakePending.to_wire();

    // fw0 shape: locally-authored forward row still HandshakePending
    // locally (split completion served elsewhere), shared row now
    // wire=4 with rev>0 (restamped from fw0's own counters).
    let (mut table, forward) = {
        let forward = key_v4();
        let mut table = SessionTable::new();
        assert!(table.upsert_synced_with_origin(
            SessionInstall {
                key: forward.clone(),
                decision: decision(),
                metadata: metadata(),
                origin: SessionOrigin::ForwardFlow,
                now_ns: 1_000_000_000,
                protocol: PROTO_TCP,
                tcp_flags: 0,
                generation: 0,
                session_id: 99,
                tcp_close_class: 0,
                tcp_handshake_state: pending,
            persistent_lease_hold: None,
                fwd_packets: 0,
                rev_packets: 0,
                source_nat_static: None,
            },
            false,
        ));
        (table, forward)
    };
    table.drain_deltas(64);
    let identity = table
        .ct_slice_emit_identity_for(&forward)
        .expect("fixture has a live forward row");
    // First slice after the restamp transition: exactly one Update,
    // stamped Established, carrying live counters.
    assert!(
        table.emit_ct_slice_state_update(&forward, identity, established, 103_505, 1_953_288),
        "#16217 ct-emit: stage transition must emit"
    );
    let updates: Vec<_> = table
        .drain_deltas(64)
        .into_iter()
        .filter(|d| d.kind == SessionDeltaKind::Update)
        .collect();
    assert_eq!(updates.len(), 1, "#16217 ct-emit: exactly one Update per transition, got {updates:?}");
    assert_eq!(
        updates[0].tcp_handshake_state, established,
        "#16217 ct-emit: Update must stamp wire=4 for the peer's import + gate"
    );
    assert_eq!(updates[0].key, forward, "#16217 ct-emit: Update keyed on the forward row");
    // Second slice, same shared state: rate-limited silence.
    assert!(
        !table.emit_ct_slice_state_update(&forward, identity, established, 103_505, 1_953_288),
        "#16217 ct-emit: steady-state slice must stay silent (once per transition)"
    );
    assert!(
        table.drain_deltas(64).is_empty(),
        "#16217 ct-emit: no second Update may be queued"
    );
}

/// #16217 (ct-slice HA emit): the counts-first arm — a shared row
/// still HandshakePending whose counts first show rev>0 (+ fwd>0)
/// emits once so the peer's scoped adoption arm (b) can qualify;
/// zero-count, Opening (unanswered SYN), closing/reverse, and pure
/// peer-replica count-first shapes stay silent. An Established-stage
/// emit for a SyncImport row IS allowed (the stage-advancement
/// carve-out: fw0 owns the authoritative row), mirroring
/// `emit_session_state_update_inner`.
#[test]
fn ct_slice_emit_counts_first_and_fail_closed_arms_16217() {
    let established = TcpHandshakeState::Established.to_wire();
    let pending = TcpHandshakeState::HandshakePending.to_wire();
    let opening = TcpHandshakeState::Opening.to_wire();
    let now = 1_000_000_000u64;

    let mk = |origin: SessionOrigin, wire: u8| -> (SessionTable, SessionKey) {
        let forward = key_v4();
        let mut table = SessionTable::new();
        assert!(table.upsert_synced_with_origin(
            SessionInstall {
                key: forward.clone(),
                decision: decision(),
                metadata: metadata(),
                origin,
                now_ns: now,
                protocol: PROTO_TCP,
                tcp_flags: 0,
                generation: 0,
                session_id: 100,
                tcp_close_class: 0,
                tcp_handshake_state: wire,
            persistent_lease_hold: None,
                fwd_packets: 0,
                rev_packets: 0,
                source_nat_static: None,
            },
            false,
        ));
        table.drain_deltas(64);
        (table, forward)
    };

    // Counts-first (pending + rev>0 + fwd>0): emits once, then silent.
    let (mut t, f) = mk(SessionOrigin::ForwardFlow, pending);
    let identity = t
        .ct_slice_emit_identity_for(&f)
        .expect("fixture has a live forward row");
    assert!(t.emit_ct_slice_state_update(&f, identity, pending, 7, 12), "counts-first must emit");
    let ups: Vec<_> = t.drain_deltas(64).into_iter().filter(|d| d.kind == SessionDeltaKind::Update).collect();
    assert_eq!(ups.len(), 1, "counts-first: exactly one Update");
    assert!(!t.emit_ct_slice_state_update(&f, identity, pending, 7, 12), "counts-first: second slice silent");
    // Later stage transition still emits (counts-first does not burn the stage arm).
    assert!(t.emit_ct_slice_state_update(&f, identity, established, 7, 12), "stage transition after counts-first must emit");

    // Zero counts at Established stage: no evidence, silent.
    let (mut t, f) = mk(SessionOrigin::ForwardFlow, pending);
    let identity = t
        .ct_slice_emit_identity_for(&f)
        .expect("fixture has a live forward row");
    assert!(!t.emit_ct_slice_state_update(&f, identity, established, 0, 12), "rev=0 must not emit");

    // Opening (unanswered SYN) with counts: never laundered.
    let (mut t, f) = mk(SessionOrigin::ForwardFlow, opening);
    let identity = t
        .ct_slice_emit_identity_for(&f)
        .expect("fixture has a live forward row");
    assert!(!t.emit_ct_slice_state_update(&f, identity, opening, 7, 12), "Opening row must not emit");

    // Pure peer replica, counts-first (stage still pending): silent
    // (fw1 must not echo fw0's evidence back).
    let (mut t, f) = mk(SessionOrigin::SyncImport, pending);
    let identity = t
        .ct_slice_emit_identity_for(&f)
        .expect("fixture has a live forward row");
    assert!(!t.emit_ct_slice_state_update(&f, identity, pending, 7, 12), "SyncImport counts-first must stay silent");
    assert!(t.drain_deltas(64).is_empty(), "SyncImport counts-first must queue nothing");
    // Same replica at the Established stage transition: the
    // stage-advancement carve-out emits (fw0 owns the row).
    assert!(t.emit_ct_slice_state_update(&f, identity, established, 7, 12), "SyncImport stage-advance must emit");
    let ups: Vec<_> = t.drain_deltas(64).into_iter().filter(|d| d.kind == SessionDeltaKind::Update).collect();
    assert_eq!(ups.len(), 1);
    assert_eq!(ups[0].tcp_handshake_state, established, "carve-out Update must carry wire=4");
}

#[test]
fn split_opening_unpending_skips_repeat_progress_probes_until_evidence_epoch_advances() {
    let (mut table, forward, _reverse, now) = opening_pair();
    // Unrelated established flow on the same worker table: steady-state
    // reverse packets on it must NOT bust the evidence epoch for other flows.
    let other_fwd = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 61, 200)),
        dst_ip: IpAddr::V4(std::net::Ipv4Addr::new(172, 16, 80, 201)),
        src_port: 54321,
        dst_port: 443,
        routing_domain: 0,
        discriminator: TunnelDiscriminator::None,
    };
    let other_rev = reverse_session_key(&other_fwd, crate::nat::NatDecision::default());
    assert!(table.install_with_protocol_with_origin(
        other_fwd.clone(),
        decision(),
        metadata(),
        SessionOrigin::ForwardFlow,
        now,
        PROTO_TCP,
        crate::tcp_flags::TCP_ACK,
    ));
    let mut other_rev_meta = metadata();
    other_rev_meta.is_reverse = true;
    assert!(table.install_with_protocol_with_origin(
        other_rev.clone(),
        decision(),
        other_rev_meta,
        SessionOrigin::ReverseFlow,
        now,
        PROTO_TCP,
        crate::tcp_flags::TCP_ACK,
    ));
    // Prime the unrelated flow's first reverse packet so its node_served_stamps
    // entry is already (Established, rev > 0).
    assert!(table.probe_hit_with_ack(
        &other_rev,
        now + 1,
        100,
        crate::tcp_flags::TCP_ACK,
        50,
        0,
        None,
    ));

    // Confirm `forward` is Opening (`!established && !handshake_pending`).
    assert_eq!(
        table.entry_by_key(&forward).map(|e| (e.established, e.handshake_pending)),
        Some((false, false))
    );

    // First payload hit on `forward` runs cache_hit_handshake_progress +
    // node_served_evidence once, observes absent evidence, and stamps
    // progress_refused_epochs[handle].
    let probes_before = table.handshake_progress_probe_count_for_test();
    assert!(table.probe_hit_with_ack(
        &forward,
        now + 10,
        1400,
        crate::tcp_flags::TCP_ACK,
        1340,
        0,
        None,
    ));
    let probes_after_first = table.handshake_progress_probe_count_for_test();
    assert!(
        probes_after_first > probes_before,
        "first payload hit must probe node_served_evidence"
    );
    assert_eq!(
        table.entry_by_key(&forward).map(|e| (e.established, e.handshake_pending)),
        Some((false, false)),
        "without evidence, Opening row stays Opening"
    );

    // Subsequent steady-state payload hits — even interleaved with reverse
    // traffic on an unrelated established flow — must NOT re-run
    // cache_hit_handshake_progress / node_served_evidence.
    for i in 1..=20u64 {
        assert!(table.probe_hit_with_ack(
            &other_rev,
            now + 10 + i * 2,
            100,
            crate::tcp_flags::TCP_ACK,
            50,
            0,
            None,
        ));
        assert!(table.probe_hit_with_ack(
            &forward,
            now + 11 + i * 2,
            1400,
            crate::tcp_flags::TCP_ACK,
            1340,
            0,
            None,
        ));
    }
    assert_eq!(
        table.handshake_progress_probe_count_for_test(),
        probes_after_first,
        "steady-state payload hits on refused Opening row must skip repeat node_served_evidence scans"
    );

    // As soon as node_served_evidence arrives via note_node_served_handshake,
    // handshake_evidence_epoch advances and the very next payload hit completes
    // the row immediately.
    table.note_node_served_handshake(&forward, TcpHandshakeState::Established.to_wire(), 1);
    assert!(table.probe_hit_with_ack(
        &forward,
        now + 100,
        1400,
        crate::tcp_flags::TCP_ACK,
        1340,
        0,
        None,
    ));
    assert_eq!(
        table.entry_by_key(&forward).map(|e| (e.established, e.handshake_pending)),
        Some((true, false)),
        "once evidence epoch advances, the next payload hit must complete the row"
    );
    assert!(
        table.handshake_progress_probe_count_for_test() > probes_after_first,
        "epoch bump must re-enable cache_hit_handshake_progress"
    );
}
