//! #16042 / #19228: classic handshake promotion/completion validates the
//! segment's ack against the companion SYN ACK interval
//! `[ISN + 1, ISN + 1 + payload]` (collapsing to exact `ISN + 1` for a bare
//! SYN, and permitting RFC 7413 §4.2 TFO fallback `ISN + 1` through full SYN
//! payload acceptance `ISN + 1 + P` without shrinking on bare-SYN retransmits).
//! The #16223 companion-progress completion added by #18528 uses the bounded
//! window from `ISN + 1` through the further-ahead of `ISN + 1 + payload` and
//! the observed companion send end, allowing legitimate ACK advance only over
//! bytes actually sent.
//!
//! An ACK outside its accepted window must never promote a pair off the
//! opening window; unknown evidence (HA import with no observed SYN/send end,
//! unparsed ack) fails OPEN, still bounded by the opening window — never
//! fail-closed, so a failover import's first completing segment can complete.
//!
//! NAT: the companion is resolved through `reverse_session_key`, so a
//! translated pair validates against the alias companion's ISN.
//! Wraparound: ISN `u32::MAX` expects ack 0.
//! SYN-ACK-first: the completing segment is a reverse non-SYN ACK
//! acking the SYN-ACK's ISN.
//!
//! FAIL-ON-REVERT: removing the `ack_valid` conjunct from any gate
//! turns the corresponding bad-ack test RED.

use super::tests::{decision, install_forward_reverse_pair, key_v4, metadata};
use super::*;
use crate::tcp_flags::{TCP_ACK, TCP_PSH, TCP_SYN};

const SEC: u64 = 1_000_000_000;
const CLIENT_ISN: u32 = 1000;
const SERVER_ISN: u32 = 5000;

/// Install a SYN-first pair and note the client SYN (ISN 1000), so the
/// reverse half carries the client ISN a SYN-ACK must ack (1001).
fn syn_pair() -> (SessionTable, SessionKey, SessionKey, u64) {
    let mut table = SessionTable::new();
    let forward = key_v4();
    let now = 1_000_000_000u64;
    let reverse = install_forward_reverse_pair(&mut table, &forward, now, TCP_SYN);
    table.note_tcp_seq(&forward, CLIENT_ISN, 0, 4096, 0, TCP_SYN, 0);
    (table, forward, reverse, now)
}

/// Drive a reverse SYN-ACK (server ISN 5000) with the given ack through
/// the ack-carrying lookup; returns both halves' (established, pending).
fn syn_ack_via_lookup(table: &mut SessionTable, reverse: &SessionKey, now: u64, ack: u32) {
    table.note_tcp_seq(reverse, SERVER_ISN, ack, 4096, 0, TCP_SYN | TCP_ACK, 0);
    assert!(
        table
            .lookup_with_origin_with_ack(reverse, now, TCP_SYN | TCP_ACK, 0, Some(ack))
            .is_some(),
        "SYN-ACK hit must resolve"
    );
}

fn assert_opening(table: &SessionTable, key: &SessionKey, label: &str) {
    let e = table.entry_by_key(key).expect("half");
    assert!(
        !e.established || e.handshake_pending,
        "#16042: {label} must stay on the opening window (established={}, pending={})",
        e.established, e.handshake_pending
    );
    assert_eq!(
        e.expires_after_ns, table.timeouts.tcp_opening_ns,
        "#16042: {label} must keep the opening expiry"
    );
}

fn assert_established(table: &SessionTable, key: &SessionKey, label: &str) {
    let e = table.entry_by_key(key).expect("half");
    assert!(
        e.established && !e.handshake_pending && !e.syn_ack_first,
        "#16042: {label} must be established and not pending"
    );
    assert_eq!(
        e.expires_after_ns, table.timeouts.tcp_established_ns,
        "#16042: {label} must be on the established window"
    );
}

// ---------------------------------------------------------------- lookup SYN-ACK

#[test]
fn bad_ack_syn_ack_does_not_promote_lookup_16042() {
    let (mut table, forward, reverse, now) = syn_pair();
    syn_ack_via_lookup(&mut table, &reverse, now + SEC, CLIENT_ISN + 999);
    for (label, key) in [("forward", &forward), ("reverse", &reverse)] {
        assert_opening(&table, key, label);
        let e = table.entry_by_key(key).unwrap();
        assert!(!e.established, "#16042: bad-ack SYN-ACK promoted {label}");
    }
}

#[test]
fn correct_ack_syn_ack_promotes_but_stays_pending_lookup_16042() {
    let (mut table, forward, reverse, now) = syn_pair();
    syn_ack_via_lookup(&mut table, &reverse, now + SEC, CLIENT_ISN + 1);
    for (label, key) in [("forward", &forward), ("reverse", &reverse)] {
        let e = table.entry_by_key(key).expect("half");
        assert!(
            e.established && e.handshake_pending,
            "#16042: correct SYN-ACK must promote but stay pending ({label})"
        );
        assert_eq!(e.expires_after_ns, table.timeouts.tcp_opening_ns);
    }
}

// ------------------------------------------------------- lookup completing-ACK

#[test]
fn bad_ack_completing_ack_does_not_complete_lookup_16042() {
    let (mut table, forward, reverse, now) = syn_pair();
    syn_ack_via_lookup(&mut table, &reverse, now + SEC, CLIENT_ISN + 1);
    // Completing ACK must ack SERVER_ISN+1 = 5001; send a wrong ack.
    assert!(table
        .lookup_with_origin_with_ack(&forward, now + 2 * SEC, TCP_ACK | TCP_PSH, 100, Some(SERVER_ISN + 77))
        .is_some());
    for (label, key) in [("forward", &forward), ("reverse", &reverse)] {
        assert_opening(&table, key, label);
    }
    // The correct ack then completes.
    assert!(table
        .lookup_with_origin_with_ack(&forward, now + 3 * SEC, TCP_ACK | TCP_PSH, 100, Some(SERVER_ISN + 1))
        .is_some());
    for (label, key) in [("forward", &forward), ("reverse", &reverse)] {
        assert_established(&table, key, label);
    }
}

#[test]
fn wraparound_isn_completing_ack_16042() {
    // Server ISN = u32::MAX → expected ack wraps to 0.
    let mut table = SessionTable::new();
    let forward = key_v4();
    let now = 1_000_000_000u64;
    let reverse = install_forward_reverse_pair(&mut table, &forward, now, TCP_SYN);
    table.note_tcp_seq(&forward, CLIENT_ISN, 0, 4096, 0, TCP_SYN, 0);
    table.note_tcp_seq(&reverse, u32::MAX, CLIENT_ISN + 1, 4096, 0, TCP_SYN | TCP_ACK, 0);
    assert!(table
        .lookup_with_origin_with_ack(&reverse, now + SEC, TCP_SYN | TCP_ACK, 0, Some(CLIENT_ISN + 1))
        .is_some());
    // Wrong ack (1, the non-wrapping successor) must not complete.
    assert!(table
        .lookup_with_origin_with_ack(&forward, now + 2 * SEC, TCP_ACK, 0, Some(1))
        .is_some());
    assert_opening(&table, &forward, "forward");
    // Ack 0 is the wrapping-correct completing ack.
    assert!(table
        .lookup_with_origin_with_ack(&forward, now + 3 * SEC, TCP_ACK, 0, Some(0))
        .is_some());
    assert_established(&table, &forward, "forward");
    assert_established(&table, &reverse, "reverse");
}

// ------------------------------------------------------------ SYN-ACK-first

#[test]
fn syn_ack_first_bad_ack_does_not_complete_16042() {
    let mut table = SessionTable::new();
    let forward = key_v4();
    let now = 1_000_000_000u64;
    // Installed from the SYN-ACK itself (installing direction = forward
    // key here mirrors install_forward_reverse_pair with SYN|ACK flags).
    let reverse = install_forward_reverse_pair(&mut table, &forward, now, TCP_SYN | TCP_ACK);
    // Seed both halves with the SYN-ACK ISN, as the poll install does.
    table.seed_tcp_isn(&forward, SERVER_ISN, 0, TCP_SYN | TCP_ACK);
    for key in [&forward, &reverse] {
        let e = table.entry_by_key(key).unwrap();
        assert!(!e.established && e.handshake_pending && e.syn_ack_first, "premise SYN-ACK-first pending");
    }
    // Completing segment: reverse non-SYN ACK acking SERVER_ISN+1.
    assert!(table
        .lookup_with_origin_with_ack(&reverse, now + SEC, TCP_ACK, 0, Some(SERVER_ISN + 55))
        .is_some());
    for (label, key) in [("forward", &forward), ("reverse", &reverse)] {
        let e = table.entry_by_key(key).unwrap();
        assert!(e.handshake_pending && e.syn_ack_first, "#16042: bad ack completed SYN-ACK-first ({label})");
        assert_eq!(e.expires_after_ns, table.timeouts.tcp_opening_ns);
    }
    assert!(table
        .lookup_with_origin_with_ack(&reverse, now + 2 * SEC, TCP_ACK, 0, Some(SERVER_ISN + 1))
        .is_some());
    assert_established(&table, &forward, "forward");
    assert_established(&table, &reverse, "reverse");
}

// ---------------------------------------------------------------- cached-hit

#[test]
fn bad_ack_does_not_complete_cached_hit_16042() {
    let (mut table, forward, reverse, now) = syn_pair();
    syn_ack_via_lookup(&mut table, &reverse, now + SEC, CLIENT_ISN + 1);
    // Cached-hit path (probe_hit) with a wrong ack.
    assert!(table.probe_hit_with_ack(&forward, now + 2 * SEC, 100, TCP_ACK | TCP_PSH, 100, 0, Some(SERVER_ISN + 9)));
    for (label, key) in [("forward", &forward), ("reverse", &reverse)] {
        assert_opening(&table, key, label);
    }
    // Deferring variant with a wrong ack also must not complete.
    assert!(table.probe_hit_deferring_state_update_with_ack(
        &forward,
        now + 3 * SEC,
        100,
        TCP_ACK | TCP_PSH,
        100,
        0,
        Some(1),
    ));
    assert_opening(&table, &forward, "forward");
    // Correct ack via the fused probe completes both halves.
    assert!(table.probe_hit_with_ack(&forward, now + 4 * SEC, 100, TCP_ACK | TCP_PSH, 100, 0, Some(SERVER_ISN + 1)));
    assert_established(&table, &forward, "forward");
    assert_established(&table, &reverse, "reverse");
}

#[test]
fn bad_ack_does_not_complete_keepalive_16042() {
    let (mut table, forward, reverse, now) = syn_pair();
    syn_ack_via_lookup(&mut table, &reverse, now + SEC, CLIENT_ISN + 1);
    assert!(table.touch_if_stale_with_ack(&forward, now + 2 * SEC, TCP_ACK | TCP_PSH, 100, Some(42)));
    for (label, key) in [("forward", &forward), ("reverse", &reverse)] {
        assert_opening(&table, key, label);
    }
    assert!(table.touch_if_stale_with_ack(&forward, now + 3 * SEC, TCP_ACK | TCP_PSH, 100, Some(SERVER_ISN + 1)));
    assert_established(&table, &forward, "forward");
    assert_established(&table, &reverse, "reverse");
}

/// #18528: a valid client ACK may advance past the server SYN end when
/// server data has already been observed on this table. The companion
/// arm accepts that ACK only up through the observed server send end.
#[test]
fn companion_completion_accepts_ack_through_observed_send_end_18528() {
    let (mut table, forward, reverse, now) = syn_pair();
    syn_ack_via_lookup(&mut table, &reverse, now + SEC, CLIENT_ISN + 1);
    // Server data advances its observed send end to SERVER_ISN + 101.
    table.note_tcp_seq(
        &reverse,
        SERVER_ISN + 1,
        CLIENT_ISN + 1,
        4096,
        100,
        TCP_ACK,
        0,
    );
    assert!(
        table
            .lookup_with_origin_with_ack(
                &forward,
                now + 2 * SEC,
                TCP_ACK | TCP_PSH,
                100,
                Some(SERVER_ISN + 50),
            )
            .is_some()
    );
    assert_established(&table, &forward, "forward");
    assert_established(&table, &reverse, "reverse");
}

#[test]
fn companion_ack_window_rejects_outside_observed_send_end_18528() {
    let (mut table, forward, reverse, now) = syn_pair();
    syn_ack_via_lookup(&mut table, &reverse, now + SEC, CLIENT_ISN + 1);
    table.note_tcp_seq(
        &reverse,
        SERVER_ISN + 1,
        CLIENT_ISN + 1,
        4096,
        100,
        TCP_ACK,
        0,
    );

    // The inclusive window is [SERVER_ISN + 1, SERVER_ISN + 101].
    for bad_ack in [SERVER_ISN, SERVER_ISN + 102] {
        assert!(table
            .lookup_with_origin_with_ack(
                &forward,
                now + 2 * SEC,
                TCP_ACK | TCP_PSH,
                100,
                Some(bad_ack),
            )
            .is_some());
        assert_opening(&table, &forward, "out-of-window companion DATA ACK");
    }
    assert!(table
        .lookup_with_origin_with_ack(
            &forward,
            now + 3 * SEC,
            TCP_ACK | TCP_PSH,
            100,
            Some(SERVER_ISN + 101),
        )
        .is_some());
    assert_established(&table, &forward, "forward");
    assert_established(&table, &reverse, "reverse");
}


#[test]
fn companion_window_accepts_advanced_ack_on_cache_and_keepalive_18528() {
    for cached in [true, false] {
        let (mut table, forward, reverse, now) = syn_pair();
        syn_ack_via_lookup(&mut table, &reverse, now + SEC, CLIENT_ISN + 1);
        table.note_tcp_seq(
            &reverse,
            SERVER_ISN + 1,
            CLIENT_ISN + 1,
            4096,
            100,
            TCP_ACK,
            0,
        );
        let now = now + 2 * SEC;
        let completed = if cached {
            table.probe_hit_with_ack(
                &forward,
                now,
                100,
                TCP_ACK | TCP_PSH,
                100,
                0,
                Some(SERVER_ISN + 50),
            )
        } else {
            table.touch_if_stale_with_ack(
                &forward,
                now,
                TCP_ACK | TCP_PSH,
                100,
                Some(SERVER_ISN + 50),
            )
        };
        assert!(completed, "cache={cached}: live pair must be served");
        assert_established(&table, &forward, "forward");
        assert_established(&table, &reverse, "reverse");
    }
}

#[test]
fn companion_ack_window_wraps_tcp_serial_space_18528() {
    let mut table = SessionTable::new();
    let forward = key_v4();
    let now = 1_000_000_000u64;
    let reverse = install_forward_reverse_pair(&mut table, &forward, now, TCP_SYN);
    table.note_tcp_seq(&forward, CLIENT_ISN, 0, 4096, 0, TCP_SYN, 0);
    // The server SYN end wraps from u32::MAX to zero.
    table.note_tcp_seq(&reverse, u32::MAX, CLIENT_ISN + 1, 4096, 0, TCP_SYN | TCP_ACK, 0);
    assert!(table
        .lookup_with_origin_with_ack(
            &reverse,
            now + SEC,
            TCP_SYN | TCP_ACK,
            0,
            Some(CLIENT_ISN + 1),
        )
        .is_some());
    table.note_tcp_seq(&reverse, 0, CLIENT_ISN + 1, 4096, 10, TCP_ACK, 0);
    // The ACK immediately before zero is outside the lower edge.
    assert!(table
        .lookup_with_origin_with_ack(
            &forward,
            now + 2 * SEC,
            TCP_ACK | TCP_PSH,
            10,
            Some(u32::MAX),
        )
        .is_some());
    assert_opening(&table, &forward, "forward");
    // ACK 5 is within the wrapped [0, 10] interval.
    assert!(table
        .lookup_with_origin_with_ack(
            &forward,
            now + 3 * SEC,
            TCP_ACK | TCP_PSH,
            10,
            Some(5),
        )
        .is_some());
    assert_established(&table, &forward, "forward");
    assert_established(&table, &reverse, "reverse");
}

// ------------------------------------------------------------- update paths

fn update_req<'a>(key: &'a SessionKey, meta: SessionMetadata, flags: u8, ack: Option<u32>, now: u64) -> SessionUpdate<'a> {
    SessionUpdate {
        key,
        decision: decision(),
        metadata: meta,
        origin: SessionOrigin::ForwardFlow,
        now_ns: now,
        protocol: PROTO_TCP,
        tcp_flags: flags,
        ack,
    }
}

#[test]
fn bad_ack_syn_ack_does_not_promote_update_16042() {
    let (mut table, forward, reverse, now) = syn_pair();
    let mut rev_meta = metadata();
    rev_meta.is_reverse = true;
    // update_session SYN-ACK twin with a wrong ack.
    assert!(table.update_session(update_req(&reverse, rev_meta.clone(), TCP_SYN | TCP_ACK, Some(CLIENT_ISN + 31), now + SEC), false));
    for (label, key) in [("forward", &forward), ("reverse", &reverse)] {
        let e = table.entry_by_key(key).unwrap();
        assert!(!e.established, "#16042: bad-ack SYN-ACK promoted via update ({label})");
        assert_eq!(e.expires_after_ns, table.timeouts.tcp_opening_ns);
    }
    // Correct ack promotes (pending) via the same twin.
    table.note_tcp_seq(&reverse, SERVER_ISN, CLIENT_ISN + 1, 4096, 0, TCP_SYN | TCP_ACK, 0);
    assert!(table.update_session(update_req(&reverse, rev_meta, TCP_SYN | TCP_ACK, Some(CLIENT_ISN + 1), now + 2 * SEC), false));
    let e = table.entry_by_key(&reverse).unwrap();
    assert!(e.established && e.handshake_pending, "#16042: correct SYN-ACK must promote via update");
    // Completing ACK with wrong ack must not complete; correct must.
    assert!(table.update_session(update_req(&forward, metadata(), TCP_ACK, Some(9), now + 3 * SEC), false));
    assert_opening(&table, &forward, "forward");
    assert!(table.update_session(update_req(&forward, metadata(), TCP_ACK, Some(SERVER_ISN + 1), now + 4 * SEC), false));
    assert_established(&table, &forward, "forward");
    assert_established(&table, &reverse, "reverse");
}

#[test]
fn bad_ack_does_not_complete_promote_synced_16042() {
    let (mut table, forward, reverse, now) = syn_pair();
    syn_ack_via_lookup(&mut table, &reverse, now + SEC, CLIENT_ISN + 1);
    // promote_synced_with_origin is update_session(req, false): wrong ack.
    assert!(table.promote_synced_with_origin(update_req(&forward, metadata(), TCP_ACK, Some(1234), now + 2 * SEC)));
    assert_opening(&table, &forward, "forward");
    assert!(table.promote_synced_with_origin(update_req(&forward, metadata(), TCP_ACK, Some(SERVER_ISN + 1), now + 3 * SEC)));
    assert_established(&table, &forward, "forward");
    assert_established(&table, &reverse, "reverse");
}

// ------------------------------------------------------- NAT alias companion

#[test]
fn nat_alias_companion_ack_validated_16042() {
    // SNAT: forward decision rewrites src to 203.0.113.7:40001, so the
    // reverse companion key is the translated alias, not the plain swap.
    let mut table = SessionTable::new();
    let forward = key_v4();
    let now = 1_000_000_000u64;
    let mut nat = crate::nat::NatDecision::default();
    nat.rewrite_src = Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 7)));
    nat.rewrite_src_port = Some(40001);
    let mut fwd_decision = decision();
    fwd_decision.nat = nat;
    assert!(table.install_with_protocol(forward.clone(), fwd_decision, metadata(), now, PROTO_TCP, TCP_SYN));
    let reverse = reverse_session_key(&forward, nat);
    // SNAT companion: dst is the translated source the reply targets.
    assert_eq!(reverse.dst_ip, std::net::IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 7)), "premise: alias dst is the SNAT address");
    assert_eq!(reverse.dst_port, 40001, "premise: alias dst port is the SNAT port");
    let mut rev_meta = metadata();
    rev_meta.is_reverse = true;
    let mut rev_decision = decision();
    rev_decision.nat = nat.reverse(forward.src_ip, forward.dst_ip, forward.src_port, forward.dst_port);
    assert!(table.install_with_protocol(reverse.clone(), rev_decision, rev_meta, now, PROTO_TCP, TCP_SYN));
    let _ = table.drain_deltas(16);
    // Seed + note through the alias keys exactly as the poll path does.
    table.seed_tcp_isn(&forward, CLIENT_ISN, 0, TCP_SYN);
    table.note_tcp_seq(&forward, CLIENT_ISN, 0, 4096, 0, TCP_SYN, 0);
    assert_eq!(
        table.handshake_expected_ack(&reverse),
        Some(CLIENT_ISN + 1),
        "#16042: NAT alias reverse hit must expect client ISN+1"
    );
    // Bad-ack SYN-ACK on the alias reverse key must not promote.
    assert!(table
        .lookup_with_origin_with_ack(&reverse, now + SEC, TCP_SYN | TCP_ACK, 0, Some(777))
        .is_some());
    assert!(!table.entry_by_key(&reverse).unwrap().established, "#16042: bad-ack promoted NAT pair");
    // Note the real SYN-ACK seq, then the correct ack promotes.
    table.note_tcp_seq(&reverse, SERVER_ISN, CLIENT_ISN + 1, 4096, 0, TCP_SYN | TCP_ACK, 0);
    assert!(table
        .lookup_with_origin_with_ack(&reverse, now + 2 * SEC, TCP_SYN | TCP_ACK, 0, Some(CLIENT_ISN + 1))
        .is_some());
    assert!(table.entry_by_key(&reverse).unwrap().established);
    // Completing ACK on the forward key validates against server ISN.
    assert_eq!(table.handshake_expected_ack(&forward), Some(SERVER_ISN + 1));
    assert!(table
        .lookup_with_origin_with_ack(&forward, now + 3 * SEC, TCP_ACK, 0, Some(5))
        .is_some());
    assert_opening(&table, &forward, "forward");
    assert!(table
        .lookup_with_origin_with_ack(&forward, now + 4 * SEC, TCP_ACK, 0, Some(SERVER_ISN + 1))
        .is_some());
    assert_established(&table, &forward, "forward");
}

// ------------------------------------------- HA import unknown-evidence

#[test]
fn ha_import_unknown_evidence_fails_open_16042() {
    // An HA import carries no ISN (`tcp_peer_ack_range() == None` on both halves).
    // Its first completing segment — here with ANY ack, because no
    // expectation exists — must still complete (fail-open), never get
    // stuck pending because evidence is unknown.
    let mut table = SessionTable::new();
    let forward = key_v4();
    let now = 1_000_000_000u64;
    for (key, is_rev) in [(&forward, false), (&reverse_of(&forward), true)] {
        let key = key.clone();
        let mut meta = metadata();
        meta.is_reverse = is_rev;
        assert!(table.upsert_synced_with_origin(
            SessionInstall {
                key,
                decision: decision(),
                metadata: meta,
                source_nat_static: None,
                origin: SessionOrigin::SyncImport,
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
            },
            false,
        ));
    }
    let reverse = reverse_of(&forward);
    assert_eq!(table.handshake_expected_ack(&forward), None, "premise: import has unknown evidence");
    // A completing ACK with an arbitrary ack completes (fail-open).
    assert!(table
        .lookup_with_origin_with_ack(&forward, now + SEC, TCP_ACK | TCP_PSH, 10, Some(0xDEAD_BEEF))
        .is_some());
    assert_established(&table, &forward, "forward");
    assert_established(&table, &reverse, "reverse");
    // And the unparsed-ack (None) form completes too.
    let (mut table2, forward2, reverse2, now2) = syn_pair();
    syn_ack_via_lookup(&mut table2, &reverse2, now2 + SEC, CLIENT_ISN + 1);
    assert!(table2.lookup_with_origin(&forward2, now2 + 2 * SEC, TCP_ACK).is_some());
    assert_established(&table2, &forward2, "forward2");
}

fn reverse_of(forward: &SessionKey) -> SessionKey {
    reverse_session_key(forward, crate::nat::NatDecision::default())
}

// ------------------------------------------------------------- deferred Owner

#[test]
fn bad_ack_deferred_owner_replay_does_not_complete_16042() {
    let (mut table, forward, reverse, now) = syn_pair();
    syn_ack_via_lookup(&mut table, &reverse, now + SEC, CLIENT_ISN + 1);
    // Read-only deferred probe, then Owner replay with a wrong ack.
    let _ = table.lookup_with_origin_deferring_authority_with_ack(&forward, now + 2 * SEC, TCP_ACK, 0, Some(31337));
    table.apply_deferred_owner_hit_with_ack(&forward, now + 2 * SEC, TCP_ACK, 0, Some(31337));
    assert_opening(&table, &forward, "forward");
    table.apply_deferred_owner_hit_with_ack(&forward, now + 3 * SEC, TCP_ACK, 0, Some(SERVER_ISN + 1));
    assert_established(&table, &forward, "forward");
    assert_established(&table, &reverse, "reverse");
}

// -------------------------------------------- #19228: SYN payload (RFC 7413)

/// Install a SYN+data pair (`CLIENT_ISN`, `payload_len`) and seed its SYN ACK
/// interval `[CLIENT_ISN + 1, CLIENT_ISN + 1 + payload_len]`, mirroring
/// `seed_forward_tcp_epilogue` on session miss.
fn syn_payload_pair(
    client_isn: u32,
    payload_len: u32,
) -> (SessionTable, SessionKey, SessionKey, u64) {
    let mut table = SessionTable::new();
    let forward = key_v4();
    let now = 1_000_000_000u64;
    let reverse = install_forward_reverse_pair(&mut table, &forward, now, TCP_SYN);
    table.seed_tcp_isn(&forward, client_isn, payload_len, TCP_SYN);
    (table, forward, reverse, now)
}

#[test]
fn syn_with_payload_accepts_tfo_fallback_and_full_ack_and_rejects_outside_19228() {
    // RFC 7413 §4.2: a client SYN carrying 100 payload bytes has valid SYN-ACK
    // ack interval [ISN + 1, ISN + 1 + 100] = [1001, 1101].
    //   - ISN + 1 (1001): TFO fallback (server dropped SYN data) -> MUST promote
    //   - ISN + 50 (1050): partial SYN-data ack -> MUST promote
    //   - ISN + 101 (1101): full SYN-data ack -> MUST promote
    //   - ISN (1000), ISN + 102 (1102), ISN - 1 (999), random -> MUST reject
    for accepted_ack in [CLIENT_ISN + 1, CLIENT_ISN + 50, CLIENT_ISN + 101] {
        let (mut table, forward, reverse, now) = syn_payload_pair(CLIENT_ISN, 100);
        assert!(
            table.pressure_shed_unreplied.contains_key(&forward),
            "#19228 premise: pure Opening SYN+data flow starts in pressure-shed set"
        );
        assert_eq!(
            table.handshake_expected_ack_range(&reverse),
            Some(HandshakeAckRange {
                start: CLIENT_ISN + 1,
                span: 100,
            }),
            "#19228: reverse hit must see SYN ACK interval [ISN+1, ISN+1+P]"
        );
        assert_eq!(table.handshake_expected_ack(&reverse), Some(CLIENT_ISN + 101));

        // Out-of-interval ACKs must NEVER promote the pair.
        for bad_ack in [
            CLIENT_ISN,
            CLIENT_ISN.wrapping_sub(1),
            CLIENT_ISN + 102,
            CLIENT_ISN + 999,
        ] {
            assert!(
                table
                    .lookup_with_origin_with_ack(
                        &reverse,
                        now + SEC,
                        TCP_SYN | TCP_ACK,
                        0,
                        Some(bad_ack),
                    )
                    .is_some()
            );
            for (label, key) in [("forward", &forward), ("reverse", &reverse)] {
                let e = table.entry_by_key(key).unwrap();
                assert!(
                    !e.established && !e.handshake_pending,
                    "#19228: out-of-range SYN-ACK ack={bad_ack} promoted {label}"
                );
                assert_eq!(e.expires_after_ns, table.timeouts.tcp_opening_ns);
            }
        }

        // In-interval SYN-ACK promotes both halves into handshake_pending.
        assert!(
            table
                .lookup_with_origin_with_ack(
                    &reverse,
                    now + 2 * SEC,
                    TCP_SYN | TCP_ACK,
                    0,
                    Some(accepted_ack),
                )
                .is_some()
        );
        table.note_tcp_seq(
            &reverse,
            SERVER_ISN,
            accepted_ack,
            4096,
            0,
            TCP_SYN | TCP_ACK,
            0,
        );
        for (label, key) in [("forward", &forward), ("reverse", &reverse)] {
            let e = table.entry_by_key(key).unwrap();
            assert!(
                e.established && e.handshake_pending,
                "#19228: SYN-ACK ack={accepted_ack} must promote {label} to pending"
            );
        }

        // Completing ACK must still validate exact server bare-SYN end (SERVER_ISN + 1).
        assert!(
            table
                .lookup_with_origin_with_ack(
                    &forward,
                    now + 3 * SEC,
                    TCP_ACK,
                    0,
                    Some(SERVER_ISN + 2),
                )
                .is_some()
        );
        assert_opening(&table, &forward, "wrong server completing ACK");

        assert!(
            table
                .lookup_with_origin_with_ack(
                    &forward,
                    now + 4 * SEC,
                    TCP_ACK,
                    0,
                    Some(SERVER_ISN + 1),
                )
                .is_some()
        );
        assert_established(&table, &forward, "forward");
        assert_established(&table, &reverse, "reverse");
        assert!(
            !table.pressure_shed_unreplied.contains_key(&forward),
            "#19228: established TFO flow (ack={accepted_ack}) must leave pressure-shed set"
        );
    }

    // `update_session` twin enforces the exact same [ISN+1, ISN+1+P] interval.
    for (ack, should_promote) in [
        (CLIENT_ISN, false),
        (CLIENT_ISN + 102, false),
        (CLIENT_ISN + 1, true),
        (CLIENT_ISN + 101, true),
    ] {
        let (mut table, _forward, reverse, now) = syn_payload_pair(CLIENT_ISN, 100);
        let mut rev_meta = metadata();
        rev_meta.is_reverse = true;
        assert!(table.update_session(
            update_req(&reverse, rev_meta, TCP_SYN | TCP_ACK, Some(ack), now + SEC),
            false,
        ));
        let e = table.entry_by_key(&reverse).unwrap();
        assert_eq!(
            e.established, should_promote,
            "#19228: update_session ack={ack} expected promoted={should_promote}"
        );
    }
}

#[test]
fn syn_with_payload_bare_syn_retransmit_preserves_ack_upper_end_19228() {
    // RFC 7413 §4.1.3: client sends SYN+data (ISN, P=100), server accepts TFO
    // data and replies with SYN-ACK(ack=ISN+101) which is lost, client then
    // retransmits a bare SYN (ISN, P=0). The bare-SYN retransmit must NOT
    // shrink the recorded upper end down to ISN+1.
    for seed_only in [true, false] {
        for synack_ack in [CLIENT_ISN + 101, CLIENT_ISN + 1] {
            let (mut table, forward, reverse, now) = syn_payload_pair(CLIENT_ISN, 100);
            if !seed_only {
                table.note_tcp_seq(&forward, CLIENT_ISN, 0, 4096, 100, TCP_SYN, 0);
            }
            // Bare-SYN retransmit with same ISN and payload_len = 0.
            table.note_tcp_seq(&forward, CLIENT_ISN, 0, 4096, 0, TCP_SYN, 0);
            assert_eq!(
                table.handshake_expected_ack_range(&reverse),
                Some(HandshakeAckRange {
                    start: CLIENT_ISN + 1,
                    span: 100,
                }),
                "#19228 (seed_only={seed_only}): bare-SYN retransmit must preserve span=100"
            );

            // Out-of-interval ACKs still rejected.
            for bad_ack in [CLIENT_ISN, CLIENT_ISN + 102] {
                assert!(
                    table
                        .lookup_with_origin_with_ack(
                            &reverse,
                            now + SEC,
                            TCP_SYN | TCP_ACK,
                            0,
                            Some(bad_ack),
                        )
                        .is_some()
                );
                assert!(!table.entry_by_key(&reverse).unwrap().established);
            }

            // Both ISN+101 (original TFO accept) and ISN+1 (fallback) promote.
            assert!(
                table
                    .lookup_with_origin_with_ack(
                        &reverse,
                        now + 2 * SEC,
                        TCP_SYN | TCP_ACK,
                        0,
                        Some(synack_ack),
                    )
                    .is_some()
            );
            assert!(
                table.entry_by_key(&reverse).unwrap().established,
                "#19228: seed_only={seed_only} synack_ack={synack_ack} must promote after bare-SYN retransmit"
            );
        }
    }

    // Subtle guard: even if SERVER_ISN happens to equal CLIENT_ISN — BOTH
    // without WSOPT and WITH bilateral RFC 7323 WSOPT — the server's first
    // bare SYN-ACK on `reverse` must overwrite the client's install-time seed
    // cleanly (span = 0) instead of inheriting the client's SYN payload span.
    for with_wsopt in [false, true] {
        let (mut table, forward, reverse, now) = syn_payload_pair(CLIENT_ISN, 100);
        if with_wsopt {
            table.seed_tcp_window_scale(&forward, Some(7));
        }
        assert!(
            table
                .lookup_with_origin_with_ack(
                    &reverse,
                    now + SEC,
                    TCP_SYN | TCP_ACK,
                    0,
                    Some(CLIENT_ISN + 1),
                )
                .is_some()
        );
        table.note_tcp_seq_scaled(
            &reverse,
            CLIENT_ISN,
            CLIENT_ISN + 1,
            4096,
            with_wsopt.then_some(7),
            0,
            TCP_SYN | TCP_ACK,
            0,
        );
        assert_eq!(
            table.handshake_expected_ack_range(&forward),
            Some(HandshakeAckRange::exact(CLIENT_ISN + 1)),
            "#19228 (wsopt={with_wsopt}): server's first bare SYN-ACK must not inherit client's SYN span even when SERVER_ISN == CLIENT_ISN"
        );
        if with_wsopt {
            assert!(
                table.entry_by_key(&forward).unwrap().tcp_ws_negotiated
                    && table.entry_by_key(&reverse).unwrap().tcp_ws_negotiated,
                "#19228: bilateral WSOPT negotiation must still succeed when entry note runs before seed_tcp_window_scale"
            );
        }
        assert!(
            table
                .lookup_with_origin_with_ack(
                    &forward,
                    now + 2 * SEC,
                    TCP_ACK,
                    0,
                    Some(CLIENT_ISN + 50),
                )
                .is_some()
        );
        assert_opening(&table, &forward, "forward with bogus completing ACK");
        assert!(
            table
                .lookup_with_origin_with_ack(
                    &forward,
                    now + 3 * SEC,
                    TCP_ACK,
                    0,
                    Some(CLIENT_ISN + 1),
                )
                .is_some()
        );
        assert_established(&table, &forward, "forward");
    }
}

#[test]
fn syn_with_payload_span_sentinel_clamp_and_retransmit_matrix_19228() {
    // 1. Sentinel safety: `u16::MAX` (65_535) and `u32::MAX` payload lengths
    //    must clamp to `TCP_PEER_ACK_MAX_SPAN` (65_534), NEVER collide with
    //    `TCP_PEER_ACK_SPAN_NONE` (fail-open `None`), and still reject ACKs
    //    outside `[ISN + 1, ISN + 1 + 65_534]`.
    for raw_payload in [u32::from(u16::MAX), u32::MAX] {
        let range = HandshakeAckRange::from_syn(CLIENT_ISN, raw_payload);
        assert_eq!(range.start, CLIENT_ISN + 1);
        assert_eq!(range.span, TCP_PEER_ACK_MAX_SPAN);

        let (mut table, _forward, reverse, now) = syn_payload_pair(CLIENT_ISN, raw_payload);
        assert_eq!(
            table.handshake_expected_ack_range(&reverse),
            Some(HandshakeAckRange {
                start: CLIENT_ISN + 1,
                span: TCP_PEER_ACK_MAX_SPAN,
            }),
            "#19228: payload={raw_payload} must clamp to TCP_PEER_ACK_MAX_SPAN, never fail-open None"
        );
        for bad_ack in [
            CLIENT_ISN,
            CLIENT_ISN + 1 + u32::from(TCP_PEER_ACK_MAX_SPAN) + 1,
        ] {
            assert!(
                table
                    .lookup_with_origin_with_ack(
                        &reverse,
                        now + SEC,
                        TCP_SYN | TCP_ACK,
                        0,
                        Some(bad_ack),
                    )
                    .is_some()
            );
            assert!(
                !table.entry_by_key(&reverse).unwrap().established,
                "#19228: clamped range must reject bad_ack={bad_ack}"
            );
        }
        assert!(
            table
                .lookup_with_origin_with_ack(
                    &reverse,
                    now + 2 * SEC,
                    TCP_SYN | TCP_ACK,
                    0,
                    Some(CLIENT_ISN + 1 + u32::from(TCP_PEER_ACK_MAX_SPAN)),
                )
                .is_some()
        );
        assert!(table.entry_by_key(&reverse).unwrap().established);
    }

    // 2. Direct `set_tcp_peer_ack_range` with `span: u16::MAX` also clamps to
    //    `TCP_PEER_ACK_MAX_SPAN` and never reads back as `None`.
    {
        let (mut table, forward, _reverse, _now) = syn_payload_pair(CLIENT_ISN, 0);
        let entry = table.entry_by_key_mut(&forward).unwrap();
        entry.set_tcp_peer_ack_range(Some(HandshakeAckRange {
            start: CLIENT_ISN + 1,
            span: u16::MAX,
        }));
        assert_eq!(
            entry.tcp_peer_ack_range(),
            Some(HandshakeAckRange {
                start: CLIENT_ISN + 1,
                span: TCP_PEER_ACK_MAX_SPAN,
            }),
            "#19228: set_tcp_peer_ack_range must clamp u16::MAX away from NONE sentinel"
        );
    }

    // 3. Unseeded forward entry (`start = 0, span = TCP_PEER_ACK_SPAN_NONE`)
    //    receiving a bare SYN with `ISN = u32::MAX` (`incoming.start == 0`)
    //    must record exact `HandshakeAckRange::exact(0)` (`span == 0`), NOT
    //    merge with `TCP_PEER_ACK_SPAN_NONE`.
    {
        let mut table = SessionTable::new();
        let forward = key_v4();
        let now = 1_000_000_000u64;
        let reverse = install_forward_reverse_pair(&mut table, &forward, now, TCP_SYN);
        assert_eq!(table.handshake_expected_ack_range(&reverse), None);
        table.note_tcp_seq(&forward, u32::MAX, 0, 4096, 0, TCP_SYN, 0);
        assert_eq!(
            table.handshake_expected_ack_range(&reverse),
            Some(HandshakeAckRange::exact(0)),
            "#19228: unseeded ISN=u32::MAX bare SYN must record exact(0), not sentinel span"
        );
        for bad_ack in [1u32, u32::MAX] {
            assert!(
                table
                    .lookup_with_origin_with_ack(
                        &reverse,
                        now + SEC,
                        TCP_SYN | TCP_ACK,
                        0,
                        Some(bad_ack),
                    )
                    .is_some()
            );
            assert!(!table.entry_by_key(&reverse).unwrap().established);
        }
        assert!(
            table
                .lookup_with_origin_with_ack(&reverse, now + 2 * SEC, TCP_SYN | TCP_ACK, 0, Some(0))
                .is_some()
        );
        assert!(table.entry_by_key(&reverse).unwrap().established);
    }

    // 4. Non-zero shorter/longer same-ISN SYN retransmits:
    //    P=100 -> P=40 preserves 100; P=40 -> P=100 widens to 100.
    for (first_p, second_p) in [(100u32, 40u32), (40u32, 100u32)] {
        let (mut table, forward, reverse, _now) = syn_payload_pair(CLIENT_ISN, first_p);
        table.note_tcp_seq(&forward, CLIENT_ISN, 0, 4096, second_p, TCP_SYN, 0);
        assert_eq!(
            table.handshake_expected_ack_range(&reverse),
            Some(HandshakeAckRange {
                start: CLIENT_ISN + 1,
                span: 100,
            }),
            "#19228: same-ISN retransmit {first_p} -> {second_p} must retain max span 100"
        );
    }
}

#[test]
fn syn_with_payload_serial_wraparound_19228() {
    // Client SYN+data spanning u32::MAX wraparound:
    // ISN = u32::MAX - 50, payload = 100 -> valid interval [u32::MAX - 49, 50].
    let isn = u32::MAX - 50;
    let start = isn.wrapping_add(1); // u32::MAX - 49
    let end = start.wrapping_add(100); // 50
    for valid_ack in [start, 0u32, end] {
        let (mut table, forward, reverse, now) = syn_payload_pair(isn, 100);
        // Bare-SYN retransmit across wraparound preserves the wrapped span.
        table.note_tcp_seq(&forward, isn, 0, 4096, 0, TCP_SYN, 0);

        for bad_ack in [isn, end.wrapping_add(1)] {
            assert!(
                table
                    .lookup_with_origin_with_ack(
                        &reverse,
                        now + SEC,
                        TCP_SYN | TCP_ACK,
                        0,
                        Some(bad_ack),
                    )
                    .is_some()
            );
            assert!(
                !table.entry_by_key(&reverse).unwrap().established,
                "#19228 wraparound: bad_ack={bad_ack} must not promote"
            );
        }

        assert!(
            table
                .lookup_with_origin_with_ack(
                    &reverse,
                    now + 2 * SEC,
                    TCP_SYN | TCP_ACK,
                    0,
                    Some(valid_ack),
                )
                .is_some()
        );
        assert!(
            table.entry_by_key(&reverse).unwrap().established,
            "#19228 wraparound: valid_ack={valid_ack} must promote"
        );
    }
}

#[test]
fn syn_with_payload_handshake_relay_interval_and_retransmit_19228() {
    // Cross-worker Promoted relay (`handshake_relay.rs`) must validate
    // `relay.synack_ack` against the author's `[ISN + 1, ISN + 1 + payload]`
    // interval, accept both TFO fallback (ISN+1) and full payload (ISN+1+P),
    // preserve the wider end across bare-SYN retransmits, and reject outside.
    for (isn, retransmit_bare, valid_ack) in [
        (CLIENT_ISN, false, CLIENT_ISN + 1),
        (CLIENT_ISN, false, CLIENT_ISN + 101),
        (CLIENT_ISN, true, CLIENT_ISN + 101),
        (CLIENT_ISN, true, CLIENT_ISN + 1),
        (u32::MAX - 50, true, 0u32),
        (u32::MAX - 50, true, 50u32),
    ] {
        let (mut table, forward, reverse, now) = syn_payload_pair(isn, 100);
        if retransmit_bare {
            table.note_tcp_seq(&forward, isn, 0, 4096, 0, TCP_SYN, 0);
        }
        let session_id = table.entry_by_key(&forward).unwrap().session_id;
        let end = isn.wrapping_add(1).wrapping_add(100);

        for bad_ack in [isn, end.wrapping_add(1)] {
            let bad_relay = HandshakeRelay {
                forward_key: forward.clone(),
                reverse_key: reverse.clone(),
                session_id,
                stage: HandshakeRelayStage::Promoted,
                target_worker: None,
                synack_ack: Some(bad_ack),
                server_ack_end: Some(SERVER_ISN + 1),
                close_bits: 0,
                emit_ha_update: false,
            };
            assert!(
                !table.apply_handshake_relay(&bad_relay, now + SEC),
                "#19228 relay: out-of-interval synack_ack={bad_ack} must be rejected"
            );
            assert!(!table.entry_by_key(&forward).unwrap().established);
        }

        let good_relay = HandshakeRelay {
            forward_key: forward.clone(),
            reverse_key: reverse.clone(),
            session_id,
            stage: HandshakeRelayStage::Promoted,
            target_worker: None,
            synack_ack: Some(valid_ack),
            server_ack_end: Some(SERVER_ISN + 1),
            close_bits: 0,
            emit_ha_update: false,
        };
        assert!(
            table.apply_handshake_relay(&good_relay, now + 2 * SEC),
            "#19228 relay: in-interval synack_ack={valid_ack} (retransmit={retransmit_bare}) must promote"
        );
        let fwd = table.entry_by_key(&forward).unwrap();
        let rev = table.entry_by_key(&reverse).unwrap();
        assert!(fwd.established && fwd.handshake_pending);
        assert!(rev.established && rev.handshake_pending);

        // Completing ACK still requires exact SERVER_ISN + 1.
        assert!(
            table
                .lookup_with_origin_with_ack(
                    &forward,
                    now + 3 * SEC,
                    TCP_ACK,
                    0,
                    Some(SERVER_ISN + 1),
                )
                .is_some()
        );
        assert_established(&table, &forward, "forward");
        assert_established(&table, &reverse, "reverse");
    }
}

#[test]
fn syn_with_payload_cache_hit_handshake_progress_interval_19228() {
    // `cache_hit_handshake_progress` (#16223/#18528) must enforce the SYN
    // payload interval [ISN + 1, max(ISN + 1 + P, tcp_rcv_nxt)] for both:
    //   (a) seed-only companion (!tcp_seq_seen)
    //   (b) noted companion after SYN+data + bare-SYN retransmit (tcp_seq_seen)
    //   (c) reverse server payload acking CLIENT_ISN + 1 after TFO fallback
    for mode in ["seed_only", "noted_with_bare_retransmit", "reverse_tfo_fallback"] {
        for (ack, should_complete) in [
            (CLIENT_ISN, false),
            (CLIENT_ISN + 102, false),
            ((CLIENT_ISN + 1).wrapping_add(0x8000_0000), false),
            (CLIENT_ISN + 1, true),
            (CLIENT_ISN + 50, true),
            (CLIENT_ISN + 101, true),
        ] {
            let (mut table, forward, reverse, now) = syn_payload_pair(CLIENT_ISN, 100);
            if mode == "noted_with_bare_retransmit" {
                // Seeded with payload=100, then ONLY bare-SYN retransmit noted:
                // tcp_seq_seen=true and tcp_rcv_nxt=CLIENT_ISN+1 < syn_end=CLIENT_ISN+101.
                table.note_tcp_seq(&forward, CLIENT_ISN, 0, 4096, 0, TCP_SYN, 0);
            } else if mode == "reverse_tfo_fallback" {
                table.note_tcp_seq(&forward, CLIENT_ISN, 0, 4096, 100, TCP_SYN, 0);
            }
            // Promote the pair via TFO fallback SYN-ACK on reverse (both halves
            // become established=true, handshake_pending=true, last_seen advanced).
            assert!(
                table
                    .lookup_with_origin_with_ack(
                        &reverse,
                        now + SEC,
                        TCP_SYN | TCP_ACK,
                        0,
                        Some(CLIENT_ISN + 1),
                    )
                    .is_some()
            );
            // Reverse payload segment (PSH|ACK) does NOT match the classic
            // forward-only completion arm, so it exercises
            // `cache_hit_handshake_progress` against companion `forward`!
            assert!(table.probe_hit_with_ack(
                &reverse,
                now + 2 * SEC,
                100,
                TCP_ACK | TCP_PSH,
                100,
                0,
                Some(ack),
            ));
            let fwd = table.entry_by_key(&forward).unwrap();
            let rev = table.entry_by_key(&reverse).unwrap();
            let completed = fwd.established && !fwd.handshake_pending && !rev.handshake_pending;
            assert_eq!(
                completed, should_complete,
                "#19228 cache_hit_handshake_progress mode={mode} ack={ack}: expected completed={should_complete}"
            );
        }
    }

    // Antipode edge case: when `upper == range.start` (bare SYN, `span == 0`),
    // `ack = range.start.wrapping_add(0x8000_0000)` must be rejected (the old
    // signed `tcp_seq_after` check returned false in both directions at
    // `i32::MIN`).
    let (mut table, forward, reverse, now) = syn_pair();
    syn_ack_via_lookup(&mut table, &reverse, now + SEC, CLIENT_ISN + 1);
    let antipode = (SERVER_ISN + 1).wrapping_add(0x8000_0000);
    assert!(table.probe_hit_with_ack(
        &forward,
        now + 2 * SEC,
        100,
        TCP_ACK | TCP_PSH,
        100,
        0,
        Some(antipode),
    ));
    assert_opening(&table, &forward, "antipode 0x8000_0000 ACK must not complete");
}

// --------------------------------------- fold: rejected SYN-ACK no launder

#[test]
fn rejected_syn_ack_does_not_overwrite_isn_evidence_16042() {
    // On a pure Opening pair before promotion, a bad-ack SYN-ACK (attacker
    // seq 9999) is refused by the lookup gate. Production still calls
    // `note_tcp_seq_scaled` for Owner packets surviving the input filter, so
    // this test notes the refused SYN-ACK too: it must NOT launder completion
    // because the pair never enters `handshake_pending`, and the legitimate
    // SYN-ACK overwrites the reverse range on promotion.
    let (mut table, forward, reverse, now) = syn_pair();
    // Refused SYN-ACK: wrong ack, attacker-chosen seq.
    assert!(table
        .lookup_with_origin_with_ack(&reverse, now + SEC, TCP_SYN | TCP_ACK, 0, Some(4242))
        .is_some());
    table.note_tcp_seq(&reverse, 9999, 4242, 4096, 0, TCP_SYN | TCP_ACK, 0);
    assert!(!table.entry_by_key(&reverse).unwrap().established);
    assert!(!table.entry_by_key(&forward).unwrap().handshake_pending);
    // Completing ACK acking the ATTACKER's seq+1 cannot complete an unpromoted pair.
    assert!(table
        .lookup_with_origin_with_ack(&forward, now + SEC + 1, TCP_ACK, 0, Some(10000))
        .is_some());
    assert_opening(&table, &forward, "forward");
    // Legitimate SYN-ACK promotes with the correct ack and overwrites reverse ISN.
    syn_ack_via_lookup(&mut table, &reverse, now + 2 * SEC, CLIENT_ISN + 1);
    assert!(table.entry_by_key(&reverse).unwrap().established);
    // Completing ACK acking the ATTACKER's seq+1 still must not complete.
    assert!(table
        .lookup_with_origin_with_ack(&forward, now + 3 * SEC, TCP_ACK, 0, Some(10000))
        .is_some());
    assert_opening(&table, &forward, "forward");
    // The legitimate server end completes.
    assert!(table
        .lookup_with_origin_with_ack(&forward, now + 4 * SEC, TCP_ACK, 0, Some(SERVER_ISN + 1))
        .is_some());
    assert_established(&table, &forward, "forward");
}

// --------------------------------------- fold: pending-only companion probe

#[test]
fn established_pair_skips_companion_resolution_16042() {
    // Once completed (not pending), `handshake_expected_ack` must return
    // None WITHOUT resolving the companion — the hot path pays no probe.
    // Observable contract: even with companion evidence present, an
    // established entry reports no expectation, and cache hits still work.
    let (mut table, forward, reverse, now) = syn_pair();
    syn_ack_via_lookup(&mut table, &reverse, now + SEC, CLIENT_ISN + 1);
    assert!(table
        .lookup_with_origin_with_ack(&forward, now + 2 * SEC, TCP_ACK, 0, Some(SERVER_ISN + 1))
        .is_some());
    assert_established(&table, &forward, "forward");
    assert_eq!(table.handshake_expected_ack(&forward), None, "#16042 fold: established must skip companion resolution");
    assert_eq!(table.handshake_expected_ack(&reverse), None);
    // Cache-hit path still serves the established flow with any ack.
    assert!(table.probe_hit_with_ack(&forward, now + 3 * SEC, 64, TCP_ACK, 0, 0, Some(777)));
    assert!(table.touch_if_stale_with_ack(&forward, now + 4 * SEC, TCP_ACK, 0, Some(888)));
}
