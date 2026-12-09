use super::tests::{install_forward_reverse_pair, key_v4};
use super::*;
use crate::tcp_flags::{TCP_ACK, TCP_FIN, TCP_RST, TCP_SYN};

#[test]
fn in_window_rst_valid_blind_rst_invalid_15753() {
    let forward = key_v4();
    let mut table = SessionTable::new();
    let t0 = 10_000_000_000u64;
    // Mid-stream established pickup (`TCP_ACK`): tests forward seq tracking
    // before any reverse ACK is observed, then reverse ACK delivery.
    let reverse = install_forward_reverse_pair(&mut table, &forward, t0, TCP_ACK);
    table.note_tcp_seq(&forward, 1001, 0, 4096, 100, TCP_ACK, 0);
    // #16040: send-end rcv_nxt is 1101 after 100 payload bytes, but the
    // endpoint rcv_nxt is only what the reverse direction ACKed. Until
    // the companion ACK is noted the RST verdict is Unknown.
    assert_eq!(table.tcp_closing_seq_verdict(&forward, 1101, TCP_RST), SeqVerdict::Unknown, "no endpoint ACK observed yet");
    // Reverse ACK of the 100 bytes.
    table.note_tcp_seq(&reverse, 5001, 1101, 4096, 0, TCP_ACK, 0);
    assert_eq!(table.entry_by_key(&forward).unwrap().tcp_peer_rcv_nxt, 1101);
    // In-window FIN stays valid; exact endpoint RST is the only RST
    // that may close.
    assert_eq!(table.tcp_closing_seq_verdict(&forward, 1050, TCP_FIN), SeqVerdict::Valid);
    assert_eq!(table.tcp_closing_seq_verdict(&forward, 1050, TCP_RST), SeqVerdict::Invalid, "in-window non-exact RST must not close");
    assert_eq!(table.tcp_closing_seq_verdict(&forward, 1101, TCP_RST), SeqVerdict::Valid, "exact RST must close");
    assert_eq!(table.tcp_closing_seq_verdict(&forward, 0, TCP_RST), SeqVerdict::Invalid, "blind seq=0 must not close");
    assert_eq!(table.tcp_closing_seq_verdict(&forward, 0, TCP_FIN), SeqVerdict::Valid, "FIN seq=0 inside advertised window is accepted (window check, #15753)");
    // Entry must not be closing from verdict alone (poll drops invalid).
    let e = table.entry_by_key(&forward).unwrap();
    assert!(!e.closing);
}

#[test]
fn pptp_data_seq_verdict_in_out_unknown_16037() {
    let forward = key_v4();
    let mut table = SessionTable::new();
    let t0 = 10_000_000_000u64;
    let reverse = install_forward_reverse_pair(&mut table, &forward, t0, TCP_SYN);
    // No seq noted yet (HA-synced import shape, tcp_seq_seen=false):
    // Unknown, and the caller must learn nothing — even though the
    // segment carries payload. Sequence state can only bind a
    // segment once the stream has been tracked here.
    assert_eq!(
        table.tcp_data_seq_verdict(&forward, 1001, 10),
        SeqVerdict::Unknown,
        "synced unknown-seq must not teach"
    );
    assert_eq!(
        table.tcp_data_seq_verdict(&forward, 1001, 0),
        SeqVerdict::Unknown,
        "no state and no payload must not teach"
    );
    table.note_tcp_seq(&forward, 1000, 0, 4096, 0, TCP_SYN, 0);
    // Complete handshake so established data segments are accepted (#19325).
    assert!(table
        .lookup_with_origin_with_ack(&reverse, t0 + 1_000_000, TCP_SYN | TCP_ACK, 0, Some(1001))
        .is_some());
    table.note_tcp_seq(&reverse, 5000, 1001, 4096, 0, TCP_SYN | TCP_ACK, 0);
    assert!(table
        .lookup_with_origin_with_ack(&forward, t0 + 2_000_000, TCP_ACK, 0, Some(5001))
        .is_some());
    // SYN advanced rcv_nxt to 1001; receiver window 4096.
    assert_eq!(
        table.tcp_data_seq_verdict(&forward, 1001, 100),
        SeqVerdict::Valid,
        "in-window OCR segment must teach"
    );
    assert_eq!(
        table.tcp_data_seq_verdict(&forward, 50_000, 100),
        SeqVerdict::Invalid,
        "out-of-window OCR must not teach"
    );
    assert_eq!(
        table.tcp_data_seq_verdict(&forward, 1001u32.wrapping_sub(5000), 100),
        SeqVerdict::Invalid,
        "far-behind segment must not teach"
    );
    // Advance with a legitimate 100-byte segment: rcv_nxt 1101.
    table.note_tcp_seq(&forward, 1001, 5001, 4096, 100, TCP_ACK, 0);
    assert_eq!(
        table.tcp_data_seq_verdict(&forward, 1001, 100),
        SeqVerdict::Valid,
        "retransmission inside receiver window stays teachable"
    );
    assert_eq!(
        table.tcp_data_seq_verdict(&forward, 1101, 32),
        SeqVerdict::Valid,
        "next in-window segment stays teachable"
    );
    // A long segment spilling past the window end is not teachable as a whole.
    assert_eq!(
        table.tcp_data_seq_verdict(&forward, 5000, 200),
        SeqVerdict::Invalid
    );
}

/// #16037 production-site guard: the poll descriptor must snapshot the
/// teach verdict BEFORE it notes this segment, and the capture arm
/// must consume that snapshot. A verdict taken after
/// `note_tcp_seq_scaled` for the same segment would validate an
/// out-of-window payload against its own mutated `rcv_nxt` — the
/// fold defect this guards. This reads the production source as a fast
/// structural pin in `session` tests; `poll_binding_process_descriptor` itself
/// is drivable end to end in `afxdp` tests via `txn_run_descriptor*`
/// (#10522, #13769, #17292).
#[test]
fn pptp_teach_verdict_is_snapshotted_before_the_note_16037() {
    let poll = include_str!("../afxdp/poll_descriptor/mod.rs");
    let snapshot_at = poll
        .find("pending_pptp_data_seq_verdict = Some(sessions.tcp_data_seq_verdict(")
        .expect("poll must snapshot the teach verdict pre-note");
    let note_at = poll
        .find("sessions.note_tcp_seq_scaled(")
        .expect("poll must note seq at the Owner site");
    assert!(
        snapshot_at < note_at,
        "teach verdict must be computed before this segment is noted"
    );
    // The capture arm must not re-derive the verdict post-note.
    let capture_at = poll
        .find("capture_pptp_control_segment_at_epoch(")
        .expect("capture site");
    assert!(
        !poll[capture_at.saturating_sub(800)..capture_at].contains("tcp_data_seq_verdict("),
        "capture arm must not recompute the verdict after the note"
    );
}

#[test]
fn scaled_window_and_receiver_window_verdict_15947() {
    // #15947 (H29-02 arms 1-2): SYN WSOPT scale 7 + window 8192 (scaled
    // 1,048,576) under maximum-window 256K, then a legitimate FIN beyond
    // +65535. Pre-fix the tracked window was the raw u16 (8192) checked
    // against the sender's own window, so the verdict logic could not
    // honour the scaled receiver window.
    let forward = key_v4();
    let mut table = SessionTable::new();
    let t0 = 10_000_000_000u64;
    let reverse = install_forward_reverse_pair(&mut table, &forward, t0, TCP_SYN);
    // Forward SYN: seq 1000, unscaled window 8192, scale 7.
    table.note_tcp_seq_scaled(&forward, 1000, 0, 8192, Some(7), 0, TCP_SYN, 256 * 1024);
    // Reverse SYN-ACK: promotes to HandshakePending and advertises window 8192 at scale 7 too.
    assert!(table
        .lookup_with_origin_with_ack(&reverse, t0 + 1_000_000, TCP_SYN | TCP_ACK, 0, Some(1001))
        .is_some());
    table.note_tcp_seq_scaled(&reverse, 5000, 1001, 8192, Some(7), 0, TCP_SYN | TCP_ACK, 256 * 1024);
    // Completing forward ACK with 100 bytes data -> rcv_nxt 1101.
    assert!(table
        .lookup_with_origin_with_ack(&forward, t0 + 2_000_000, TCP_ACK, 100, Some(5001))
        .is_some());
    table.note_tcp_seq_scaled(&forward, 1001, 5001, 8192, None, 100, TCP_ACK, 256 * 1024);
    let fwd_entry = table.entry_by_key(&forward).unwrap();
    // Non-SYN windows are scaled (8192 << 7 = 1,048,576), capped at 256K.
    assert_eq!(fwd_entry.tcp_rcv_wnd, 256 * 1024, "scaled window must honour maximum-window above 64K");
    // The receiver (reverse) entry's tracked window governs: it noted
    // only its SYN-ACK (window field never scaled per RFC 7323), so a
    // seq 100k behind rcv_nxt is outside it — the sender's own scaled
    // 256K window must NOT rescue it. Pre-fix the verdict used the
    // sender entry's own window and returned Valid here.
    let behind_100k = 1101u32.wrapping_sub(100_000);
    assert_eq!(
        table.tcp_closing_seq_verdict(&forward, behind_100k, TCP_FIN),
        SeqVerdict::Invalid,
        "receiver window (unscaled SYN-ACK field) governs, not the sender's scaled window"
    );
    assert_eq!(table.tcp_closing_seq_verdict(&forward, 1050, TCP_FIN), SeqVerdict::Valid);
    // Grow the receiver window with a non-SYN segment at scale: window
    // 8192 << 7 capped at the 64K default (max_window=0).
    table.note_tcp_seq_scaled(&reverse, 5001, 1101, 8192, None, 0, TCP_ACK, 0);
    assert_eq!(
        table.tcp_closing_seq_verdict(&forward, 1101u32.wrapping_sub(50_000), TCP_FIN),
        SeqVerdict::Valid,
        "scaled receiver window (64K cap) admits 50k-behind closing seq"
    );
    assert_eq!(
        table.tcp_closing_seq_verdict(&forward, behind_100k, TCP_FIN),
        SeqVerdict::Invalid,
        "100k behind exceeds the 64K-capped receiver window"
    );
    // Asymmetric windows: shrink the receiver (reverse) window to 10
    // (raw field 10 at scale 7 = 1280, still < 5000): a seq 5000 behind
    // must be Invalid even though the sender's own window is 256K.
    table.note_tcp_seq_scaled(&reverse, 5001, 1101, 10, None, 0, TCP_ACK, 0);
    assert_eq!(
        table.tcp_closing_seq_verdict(&forward, 1101u32.wrapping_sub(5000), TCP_FIN),
        SeqVerdict::Invalid,
        "verdict must use the receiver (companion) window, not the sender's own"
    );
    let _ = TCP_RST;
}

#[test]
fn seed_tcp_window_scale_from_initial_syn_15947() {
    // The ordinary first SYN installs; seeding its parsed WSOPT is what
    // lets a later non-SYN segment use the negotiated scale without a
    // session-hit note having manually supplied Some(scale) again.
    let forward = key_v4();
    let mut table = SessionTable::new();
    let t0 = 10_000_000_000u64;
    let reverse = install_forward_reverse_pair(&mut table, &forward, t0, TCP_SYN);
    table.seed_tcp_window_scale(&forward, Some(7));
    assert_eq!(
        table.entry_by_key(&forward).unwrap().tcp_window_scale,
        Some(7)
    );
    // Bilateral offer is required before the seed drives scaling; this
    // seed-only cell records the offer and its later unscaled behaviour
    // is covered by unilateral_wsopt_not_applied_15947.
    assert!(!table.entry_by_key(&forward).unwrap().tcp_ws_negotiated);
    assert!(table
        .lookup_with_origin_with_ack(&reverse, t0 + 1_000_000, TCP_SYN | TCP_ACK, 0, Some(1001))
        .is_some());
    assert!(table
        .lookup_with_origin_with_ack(&forward, t0 + 2_000_000, TCP_ACK, 0, Some(5001))
        .is_some());
    table.note_tcp_seq_scaled(
        &forward,
        1001,
        5001,
        8192,
        None,
        0,
        TCP_ACK,
        256 * 1024,
    );
    assert_eq!(
        table.entry_by_key(&forward).unwrap().tcp_rcv_wnd,
        8192,
        "unilateral seed must not scale later windows"
    );
}

#[test]
fn unilateral_wsopt_not_applied_15947() {
    // RFC 7323 requires both SYNs to offer WSOPT. One-sided offer keeps
    // later windows unscaled; both-sided offer scales to the cap.
    let build = |both: bool| {
        let forward = key_v4();
        let mut table = SessionTable::new();
        let t0 = 10_000_000_000u64;
        let reverse = install_forward_reverse_pair(&mut table, &forward, t0, TCP_SYN);
        table.seed_tcp_window_scale(&forward, Some(7));
        if both {
            table.seed_tcp_window_scale(&reverse, Some(7));
        }
        assert!(table
            .lookup_with_origin_with_ack(&reverse, t0 + 1_000_000, TCP_SYN | TCP_ACK, 0, Some(1001))
            .is_some());
        assert!(table
            .lookup_with_origin_with_ack(&forward, t0 + 2_000_000, TCP_ACK, 0, Some(5001))
            .is_some());
        table.note_tcp_seq(&forward, 1001, 5001, 8192, 0, TCP_ACK, 256 * 1024);
        table.entry_by_key(&forward).unwrap().tcp_rcv_wnd
    };
    assert_eq!(build(false), 8192, "unilateral WSOPT must not scale");
    assert_eq!(build(true), 256 * 1024, "bilateral WSOPT scales to cap");
}

#[test]
fn rst_requires_exact_seq_16040() {
    // #16040 (S2-03 leg2 + fold): the exact RST target is the
    // ENDPOINT's rcv_nxt as ACKed by the companion direction, not the
    // firewall-observed send-end. Here the client sends SYN(1000) +
    // 100 bytes (send-end 1101) and the server ACKs all of it, so
    // endpoint rcv_nxt == 1101 and only seq==1101 may close.
    let forward = key_v4();
    let mut table = SessionTable::new();
    let t0 = 10_000_000_000u64;
    let reverse = install_forward_reverse_pair(&mut table, &forward, t0, TCP_SYN);
    table.note_tcp_seq(&forward, 1000, 0, 4096, 0, TCP_SYN, 0);
    assert!(table
        .lookup_with_origin_with_ack(&reverse, t0 + 1_000_000, TCP_SYN | TCP_ACK, 0, Some(1001))
        .is_some());
    table.note_tcp_seq(&reverse, 5000, 1001, 4096, 0, TCP_SYN | TCP_ACK, 0);
    assert!(table
        .lookup_with_origin_with_ack(&forward, t0 + 2_000_000, TCP_ACK, 100, Some(5001))
        .is_some());
    table.note_tcp_seq(&forward, 1001, 5001, 4096, 100, TCP_ACK, 0);
    table.note_tcp_seq(&reverse, 5001, 1101, 4096, 0, TCP_ACK, 0);
    assert_eq!(table.entry_by_key(&forward).unwrap().tcp_rcv_nxt, 1101);
    assert_eq!(table.entry_by_key(&forward).unwrap().tcp_peer_rcv_nxt, 1101);
    assert_eq!(table.tcp_closing_seq_verdict(&forward, 1100, TCP_RST), SeqVerdict::Invalid, "one-behind RST must not close");
    assert_eq!(table.tcp_closing_seq_verdict(&forward, 1050, TCP_RST), SeqVerdict::Invalid, "in-window RST must not close");
    assert_eq!(table.tcp_closing_seq_verdict(&forward, 1102, TCP_RST), SeqVerdict::Invalid, "one-ahead RST must not close");
    assert_eq!(table.tcp_closing_seq_verdict(&forward, 1050, TCP_RST | TCP_FIN), SeqVerdict::Invalid, "RST|FIN is driven by the RST bit");
    assert_eq!(table.tcp_closing_seq_verdict(&forward, 1101, TCP_RST), SeqVerdict::Valid, "exact RST must close");
    assert_eq!(table.tcp_closing_seq_verdict(&forward, 1101, TCP_RST | TCP_ACK), SeqVerdict::Valid);
    // FIN behaviour per fix spec: in-window retained, exact also valid.
    assert_eq!(table.tcp_closing_seq_verdict(&forward, 1050, TCP_FIN), SeqVerdict::Valid, "in-window FIN retained");
    assert_eq!(table.tcp_closing_seq_verdict(&forward, 1101, TCP_FIN), SeqVerdict::Valid);
    assert_eq!(table.tcp_closing_seq_verdict(&forward, 1102, TCP_FIN), SeqVerdict::Invalid, "FIN ahead of the advertised window rejected");
}

#[test]
fn rst_exact_uses_endpoint_rcv_nxt_not_send_end_16040() {
    // #16040 fold (production-path regression): downstream loss.
    // The client sends 100 bytes (firewall send-end 1101) but only
    // the first 50 are delivered/ACKed (endpoint rcv_nxt 1051); the
    // rest are lost downstream of the firewall. A legitimate RST at
    // the endpoint's rcv_nxt (1051) must close; an RST at the
    // firewall's send-end (1101) — which the endpoint never received
    // up to — must NOT. Exact-vs-send-end got both backwards.
    let forward = key_v4();
    let mut table = SessionTable::new();
    let t0 = 10_000_000_000u64;
    let reverse = install_forward_reverse_pair(&mut table, &forward, t0, TCP_SYN);
    table.note_tcp_seq(&forward, 1000, 0, 4096, 0, TCP_SYN, 0);
    assert!(table
        .lookup_with_origin_with_ack(&reverse, t0 + 1_000_000, TCP_SYN | TCP_ACK, 0, Some(1001))
        .is_some());
    table.note_tcp_seq(&reverse, 5000, 1001, 4096, 0, TCP_SYN | TCP_ACK, 0);
    assert!(table
        .lookup_with_origin_with_ack(&forward, t0 + 2_000_000, TCP_ACK, 100, Some(5001))
        .is_some());
    table.note_tcp_seq(&forward, 1001, 5001, 4096, 100, TCP_ACK, 0);
    // Only 50 of the 100 bytes ACKed (cumulative ACK 1051).
    table.note_tcp_seq(&reverse, 5001, 1051, 4096, 0, TCP_ACK, 0);
    let fwd = table.entry_by_key(&forward).unwrap();
    assert_eq!(fwd.tcp_rcv_nxt, 1101, "send-end counts downstream-lost bytes");
    assert_eq!(fwd.tcp_peer_rcv_nxt, 1051, "endpoint rcv_nxt counts delivered bytes only");
    assert_eq!(table.tcp_closing_seq_verdict(&forward, 1051, TCP_RST), SeqVerdict::Valid, "ACK-derived RST (downstream-loss recovery) must close");
    assert_eq!(table.tcp_closing_seq_verdict(&forward, 1101, TCP_RST), SeqVerdict::Invalid, "send-end RST the endpoint never reached must not close");
    assert_eq!(table.tcp_closing_seq_verdict(&forward, 1050, TCP_RST), SeqVerdict::Invalid);
    // Retransmission later delivers the rest; the endpoint ACK
    // advances and the new exact target moves with it (high-water:
    // a duplicate old ACK must not rewind it).
    table.note_tcp_seq(&reverse, 5001, 1051, 4096, 0, TCP_ACK, 0);
    table.note_tcp_seq(&reverse, 5001, 1101, 4096, 0, TCP_ACK, 0);
    assert_eq!(table.entry_by_key(&forward).unwrap().tcp_peer_rcv_nxt, 1101);
    assert_eq!(table.tcp_closing_seq_verdict(&forward, 1101, TCP_RST), SeqVerdict::Valid);
    assert_eq!(table.tcp_closing_seq_verdict(&forward, 1051, TCP_RST), SeqVerdict::Invalid, "stale endpoint position no longer exact");
}

#[test]
fn dropped_probe_hit_rolls_back_tcp_seq_and_ack_19211() {
    let forward = key_v4();
    let mut table = SessionTable::new();
    let t0 = 10_000_000_000u64;
    let reverse = install_forward_reverse_pair(&mut table, &forward, t0, TCP_SYN);
    // Complete handshake so both halves are steady-state established.
    assert!(table
        .lookup_with_origin_with_ack(&reverse, t0 + 1_000_000, TCP_SYN | TCP_ACK, 0, Some(1001))
        .is_some());
    table.note_tcp_seq(&reverse, 5000, 1001, 4096, 0, TCP_SYN | TCP_ACK, 0);
    assert!(table
        .lookup_with_origin_with_ack(&forward, t0 + 2_000_000, TCP_ACK, 0, Some(5001))
        .is_some());
    table.note_tcp_seq(&forward, 1001, 5001, 4096, 0, TCP_ACK, 0);

    // Server sends 4000 bytes so reverse.tcp_rcv_nxt = 9001, making client ack=9001 valid.
    table.note_tcp_seq(&reverse, 5001, 1001, 4096, 4000, TCP_ACK | crate::tcp_flags::TCP_PSH, 0);
    assert_eq!(table.entry_by_key(&reverse).unwrap().tcp_rcv_nxt, 9001);

    // A droppable forward cache hit advances forward seq/ack, then gets rolled back.
    let mut wire = None;
    let verdict = table.probe_hit_deferring_state_update_with_seq_verdict_lazy(
        &forward,
        PROBE_ANY_INCARNATION,
        t0 + 3_000_000,
        1466,
        TCP_ACK | crate::tcp_flags::TCP_PSH,
        1400,
        0,
        || None,
        true,
        Some(TcpHitSeq {
            seq: 1001,
            ack: 9001,
            window: 8192,
            max_window: 0,
        }),
        &mut wire,
    );
    assert!(verdict.is_live());
    assert_eq!(table.entry_by_key(&forward).unwrap().tcp_rcv_nxt, 2401);
    assert_eq!(table.tcp_closing_seq_verdict(&reverse, 9001, TCP_RST), SeqVerdict::Valid);

    table.rollback_dropped_probe_hit(&forward, 1466, TCP_ACK | crate::tcp_flags::TCP_PSH);
    assert_eq!(
        table.entry_by_key(&forward).unwrap().tcp_rcv_nxt,
        1001,
        "dropped forward cache hit must roll back tcp_rcv_nxt"
    );
    assert_eq!(
        table.tcp_closing_seq_verdict(&reverse, 9001, TCP_RST),
        SeqVerdict::Invalid,
        "dropped forward cache hit must roll back tcp_ack_high"
    );
    assert_eq!(
        table.tcp_closing_seq_verdict(&reverse, 5001, TCP_RST),
        SeqVerdict::Valid,
        "pre-drop endpoint rcv_nxt must be restored"
    );

    // Client sends 1400 bytes (admitted) so forward.tcp_rcv_nxt = 2401, making reverse ack=2401 valid.
    table.note_tcp_seq(&forward, 1001, 5001, 4096, 1400, TCP_ACK | crate::tcp_flags::TCP_PSH, 0);
    assert_eq!(table.entry_by_key(&forward).unwrap().tcp_rcv_nxt, 2401);

    // Same for a droppable reverse cache hit updating forward.tcp_peer_rcv_nxt.
    let mut rev_wire = None;
    let rev_verdict = table.probe_hit_deferring_state_update_with_seq_verdict_lazy(
        &reverse,
        PROBE_ANY_INCARNATION,
        t0 + 4_000_000,
        66,
        TCP_ACK,
        0,
        0,
        || None,
        true,
        Some(TcpHitSeq {
            seq: 9001,
            ack: 2401,
            window: 8192,
            max_window: 0,
        }),
        &mut rev_wire,
    );
    assert!(rev_verdict.is_live());
    assert_eq!(table.entry_by_key(&forward).unwrap().tcp_peer_rcv_nxt, 2401);

    table.rollback_dropped_probe_hit(&reverse, 66, TCP_ACK);
    assert_eq!(
        table.entry_by_key(&forward).unwrap().tcp_peer_rcv_nxt,
        1001,
        "dropped reverse cache hit must roll back forward.tcp_peer_rcv_nxt"
    );
    assert_eq!(
        table.tcp_closing_seq_verdict(&forward, 2401, TCP_RST),
        SeqVerdict::Invalid,
        "dropped reverse cache hit must not advance RST target"
    );
    assert_eq!(
        table.tcp_closing_seq_verdict(&forward, 1001, TCP_RST),
        SeqVerdict::Valid,
        "pre-drop forward RST target must be restored"
    );
}

#[test]
fn split_worker_cached_hits_keep_per_worker_fin_current_and_rst_unknown_19211() {
    let forward = key_v4();
    let t0 = 10_000_000_000u64;

    // Worker A: authoritative table serving forward direction only.
    let mut worker_a = SessionTable::new();
    let reverse = install_forward_reverse_pair(&mut worker_a, &forward, t0, TCP_SYN);
    worker_a.seed_tcp_isn(&forward, 1000, 0, TCP_SYN);

    // Worker B: replica table serving reverse direction only.
    let mut worker_b = SessionTable::new();
    let synced_fwd = worker_a.synced_entry_for(&forward).expect("synced fwd");
    let synced_rev = worker_a.synced_entry_for(&reverse).expect("synced rev");
    let install_replica = |key: SessionKey, synced: crate::afxdp::SyncedSessionEntry| SessionInstall {
        key,
        decision: synced.decision,
        metadata: synced.metadata,
        source_nat_static: synced.source_nat_static,
        origin: SessionOrigin::WorkerLocalImport,
        now_ns: t0,
        protocol: PROTO_TCP,
        tcp_flags: TCP_SYN,
        generation: 0,
        session_id: synced.session_id,
        tcp_close_class: 0,
        tcp_handshake_state: TcpHandshakeState::Opening.to_wire(),
        persistent_lease_hold: None,
        fwd_packets: 0,
        rev_packets: 0,
    };
    assert!(worker_b.upsert_synced_with_origin(install_replica(forward.clone(), synced_fwd), true));
    worker_b.seed_tcp_isn(&forward, 1000, 0, TCP_SYN);
    assert!(worker_b.upsert_synced_with_origin(install_replica(reverse.clone(), synced_rev), true));

    // Server SYN-ACK lands on Worker B -> promotes B and relays Promoted to A.
    assert!(worker_b
        .lookup_with_origin_with_ack(&reverse, t0 + 1_000_000, TCP_SYN | TCP_ACK, 0, Some(1001))
        .is_some());
    worker_b.note_tcp_seq(&reverse, 5000, 1001, 4096, 0, TCP_SYN | TCP_ACK, 0);
    let mut relays = Vec::new();
    worker_b.drain_handshake_relays_into(&mut relays);
    for relay in relays.drain(..) {
        worker_a.apply_handshake_relay(&relay, t0 + 1_500_000);
    }

    // Client 3rd ACK lands on Worker A -> completes A and relays Completed to B.
    assert!(worker_a
        .lookup_with_origin_with_ack(&forward, t0 + 2_000_000, TCP_ACK, 0, Some(5001))
        .is_some());
    worker_a.note_tcp_seq(&forward, 1001, 5001, 4096, 0, TCP_ACK, 0);
    worker_a.drain_handshake_relays_into(&mut relays);
    for relay in relays.drain(..) {
        worker_b.apply_handshake_relay(&relay, t0 + 2_500_000);
    }

    // Forward cached data (100_000 bytes) served on Worker A only.
    let mut wire = None;
    assert!(worker_a
        .probe_hit_deferring_state_update_with_seq_verdict_lazy(
            &forward,
            PROBE_ANY_INCARNATION,
            t0 + 3_000_000,
            1466,
            TCP_ACK | crate::tcp_flags::TCP_PSH,
            100_000,
            0,
            || None,
            false,
            Some(TcpHitSeq {
                seq: 1001,
                ack: 5001,
                window: 4096,
                max_window: 0,
            }),
            &mut wire,
        )
        .is_live());

    // Reverse cached data (80_000 bytes) served on Worker B only.
    let mut rev_wire = None;
    assert!(worker_b
        .probe_hit_deferring_state_update_with_seq_verdict_lazy(
            &reverse,
            PROBE_ANY_INCARNATION,
            t0 + 4_000_000,
            1466,
            TCP_ACK | crate::tcp_flags::TCP_PSH,
            80_000,
            0,
            || None,
            false,
            Some(TcpHitSeq {
                seq: 5001,
                ack: 101_001,
                window: 4096,
                max_window: 0,
            }),
            &mut rev_wire,
        )
        .is_live());

    // Worker A validates forward FIN against its updated rcv_nxt (101_001);
    // off-window forward FIN is rejected; forward RST is Unknown (never saw server ACK).
    assert_eq!(worker_a.tcp_closing_seq_verdict(&forward, 101_001, TCP_FIN), SeqVerdict::Valid);
    assert_eq!(worker_a.tcp_closing_seq_verdict(&forward, 1001, TCP_FIN), SeqVerdict::Invalid);
    assert_eq!(worker_a.tcp_closing_seq_verdict(&forward, 101_001, TCP_RST), SeqVerdict::Unknown);

    // Worker B validates reverse FIN against its updated rcv_nxt (85_001);
    // off-window reverse FIN is rejected; reverse RST is Unknown (never saw client ACK).
    assert_eq!(worker_b.tcp_closing_seq_verdict(&reverse, 85_001, TCP_FIN), SeqVerdict::Valid);
    assert_eq!(worker_b.tcp_closing_seq_verdict(&reverse, 5001, TCP_FIN), SeqVerdict::Invalid);
    assert_eq!(worker_b.tcp_closing_seq_verdict(&reverse, 85_001, TCP_RST), SeqVerdict::Unknown);

    // Cross-worker FIN/RST (forward FIN/RST arriving on Worker B where forward.tcp_seq_seen == false)
    // fails open to Unknown rather than falsely dropping.
    assert_eq!(worker_b.tcp_closing_seq_verdict(&forward, 101_001, TCP_FIN), SeqVerdict::Unknown);
    assert_eq!(worker_b.tcp_closing_seq_verdict(&forward, 101_001, TCP_RST), SeqVerdict::Unknown);
}

#[test]
fn forward_cached_acks_past_2gib_wraparound_rst_valid_19211() {
    // Seat 1 MAJOR #1: advance reverse data + forward cached ACKs past 2^31
    // bytes (~2.4 GiB) in < 2^31 steps while `reverse.tcp_peer_rcv_nxt` stays
    // frozen at `S_ISN + 1`. `tcp_closing_seq_verdict(&reverse, cur, TCP_RST)`
    // must treat `forward.tcp_ack_high` as authoritative instead of inverting
    // `tcp_seq_after(forward.tcp_ack_high, reverse.tcp_peer_rcv_nxt)`.
    let forward = key_v4();
    let mut table = SessionTable::new();
    let t0 = 10_000_000_000u64;
    let reverse = install_forward_reverse_pair(&mut table, &forward, t0, TCP_SYN);
    let c_isn = 1000u32;
    let s_isn = 5000u32;
    assert!(table
        .lookup_with_origin_with_ack(&reverse, t0 + 1_000_000, TCP_SYN | TCP_ACK, 0, Some(c_isn + 1))
        .is_some());
    table.note_tcp_seq(&reverse, s_isn, c_isn + 1, 65_535, 0, TCP_SYN | TCP_ACK, 0);
    assert!(table
        .lookup_with_origin_with_ack(&forward, t0 + 2_000_000, TCP_ACK, 0, Some(s_isn + 1))
        .is_some());
    table.note_tcp_seq(&forward, c_isn + 1, s_isn + 1, 65_535, 0, TCP_ACK, 0);

    let step = 60_000u32;
    let steps = 40_000u32; // 40_000 * 60_000 = 2_400_000_000 > 2^31
    let mut s_seq = s_isn.wrapping_add(1);
    let mut wire = None;
    for i in 0..steps {
        let now = t0 + 3_000_000 + u64::from(i) * 1_000;
        assert!(table
            .probe_hit_deferring_state_update_with_seq_verdict_lazy(
                &reverse,
                PROBE_ANY_INCARNATION,
                now,
                66,
                TCP_ACK | crate::tcp_flags::TCP_PSH,
                step,
                0,
                || None,
                false,
                Some(TcpHitSeq {
                    seq: s_seq,
                    ack: c_isn + 1,
                    window: 65_535,
                    max_window: 0,
                }),
                &mut wire,
            )
            .is_live());
        s_seq = s_seq.wrapping_add(step);
        assert!(table
            .probe_hit_deferring_state_update_with_seq_verdict_lazy(
                &forward,
                PROBE_ANY_INCARNATION,
                now + 500,
                66,
                TCP_ACK,
                0,
                0,
                || None,
                false,
                Some(TcpHitSeq {
                    seq: c_isn + 1,
                    ack: s_seq,
                    window: 65_535,
                    max_window: 0,
                }),
                &mut wire,
            )
            .is_live());
    }

    // Premise: `reverse.tcp_peer_rcv_nxt` is still frozen at `s_isn + 1`, and
    // serial arithmetic `tcp_seq_after(s_seq, s_isn + 1)` has wrapped to false.
    assert_eq!(table.entry_by_key(&reverse).unwrap().tcp_peer_rcv_nxt, s_isn + 1);
    assert!(
        !tcp_seq_after(s_seq, s_isn + 1),
        "premise: cumulative transfer exceeded 2^31 bytes"
    );

    assert_eq!(
        table.tcp_closing_seq_verdict(&reverse, s_seq, TCP_RST),
        SeqVerdict::Valid,
        "server RST after >2 GiB cached forward ACKs must remain Valid"
    );
    assert_eq!(
        table.tcp_closing_seq_verdict(&reverse, s_isn + 1, TCP_RST),
        SeqVerdict::Invalid,
        "stale pre-cache server RST must remain Invalid"
    );

    // Slow-path `note_tcp_seq_scaled` on forward must also sync `reverse.tcp_peer_rcv_nxt`
    // past the 2 GiB wraparound without inverting against stale `s_isn + 1`.
    table.note_tcp_seq(&forward, c_isn + 1, s_seq, 65_535, 0, TCP_FIN | TCP_ACK, 0);
    assert_eq!(
        table.entry_by_key(&reverse).unwrap().tcp_peer_rcv_nxt,
        s_seq,
        "slow-path note must sync companion tcp_peer_rcv_nxt past 2 GiB wraparound"
    );
}

#[test]
fn off_path_spoofed_ack_cannot_poison_seq_or_ack_19211() {
    // Seat 1 MAJOR #2: 2-packet off-path spoofed ACK attack (trying both X and
    // X ^ 0x8000_0000, plus in-window seq with off-window or unsent ack) must
    // not poison tcp_rcv_nxt / tcp_ack_high / tcp_peer_rcv_nxt or defeat #16040.
    let forward = key_v4();
    let mut table = SessionTable::new();
    let t0 = 10_000_000_000u64;
    let reverse = install_forward_reverse_pair(&mut table, &forward, t0, TCP_SYN);
    let c_isn = 1000u32;
    let s_isn = 5000u32;
    assert!(table
        .lookup_with_origin_with_ack(&reverse, t0 + 1_000_000, TCP_SYN | TCP_ACK, 0, Some(c_isn + 1))
        .is_some());
    table.note_tcp_seq(&reverse, s_isn, c_isn + 1, 4096, 0, TCP_SYN | TCP_ACK, 0);
    assert!(table
        .lookup_with_origin_with_ack(&forward, t0 + 2_000_000, TCP_ACK, 0, Some(s_isn + 1))
        .is_some());
    table.note_tcp_seq(&forward, c_isn + 1, s_isn + 1, 4096, 0, TCP_ACK, 0);

    let spoof_x = 0x1234_5678u32;
    let spoof_flip = spoof_x ^ 0x8000_0000;
    let mut wire = None;

    // 1. Two off-window spoofed forward ACKs (X and X ^ 0x8000_0000) with window=0.
    for (idx, bad) in [spoof_x, spoof_flip].into_iter().enumerate() {
        assert!(table
            .probe_hit_deferring_state_update_with_seq_verdict_lazy(
                &forward,
                PROBE_ANY_INCARNATION,
                t0 + 3_000_000 + idx as u64 * 1_000,
                66,
                TCP_ACK,
                100,
                0,
                || None,
                false,
                Some(TcpHitSeq {
                    seq: bad,
                    ack: bad,
                    window: 0,
                    max_window: 0,
                }),
                &mut wire,
            )
            .is_live());
        // Same spoofed pair on reverse.
        assert!(table
            .probe_hit_deferring_state_update_with_seq_verdict_lazy(
                &reverse,
                PROBE_ANY_INCARNATION,
                t0 + 3_500_000 + idx as u64 * 1_000,
                66,
                TCP_ACK,
                100,
                0,
                || None,
                false,
                Some(TcpHitSeq {
                    seq: bad,
                    ack: bad,
                    window: 0,
                    max_window: 0,
                }),
                &mut wire,
            )
            .is_live());
    }

    assert_eq!(table.entry_by_key(&forward).unwrap().tcp_rcv_nxt, c_isn + 1);
    assert_eq!(table.entry_by_key(&forward).unwrap().tcp_rcv_wnd, 4096);
    assert_eq!(table.entry_by_key(&forward).unwrap().tcp_peer_rcv_nxt, c_isn + 1);
    assert_eq!(table.entry_by_key(&reverse).unwrap().tcp_rcv_nxt, s_isn + 1);
    assert_eq!(table.entry_by_key(&reverse).unwrap().tcp_rcv_wnd, 4096);
    assert_eq!(table.entry_by_key(&reverse).unwrap().tcp_peer_rcv_nxt, s_isn + 1);

    for bad in [spoof_x, spoof_flip, spoof_x + 100, spoof_flip + 100] {
        assert_eq!(table.tcp_closing_seq_verdict(&forward, bad, TCP_RST), SeqVerdict::Invalid);
        assert_eq!(table.tcp_closing_seq_verdict(&forward, bad, TCP_FIN), SeqVerdict::Invalid);
        assert_eq!(table.tcp_closing_seq_verdict(&reverse, bad, TCP_RST), SeqVerdict::Invalid);
        assert_eq!(table.tcp_closing_seq_verdict(&reverse, bad, TCP_FIN), SeqVerdict::Invalid);
    }

    // 2. In-window seq with ACK claiming unsent bytes (within max_jump, past companion tcp_rcv_nxt):
    //    must never advance RST target past what the companion actually sent.
    let unsent_c_ack = (s_isn + 1).wrapping_add(20_000);
    let unsent_s_ack = (c_isn + 1).wrapping_add(20_000);
    assert!(table
        .probe_hit_deferring_state_update_with_seq_verdict_lazy(
            &forward,
            PROBE_ANY_INCARNATION,
            t0 + 4_000_000,
            66,
            TCP_ACK,
            0,
            0,
            || None,
            false,
            Some(TcpHitSeq {
                seq: c_isn + 1,
                ack: unsent_c_ack,
                window: 4096,
                max_window: 0,
            }),
            &mut wire,
        )
        .is_live());
    assert!(table
        .probe_hit_deferring_state_update_with_seq_verdict_lazy(
            &reverse,
            PROBE_ANY_INCARNATION,
            t0 + 4_100_000,
            66,
            TCP_ACK,
            0,
            0,
            || None,
            false,
            Some(TcpHitSeq {
                seq: s_isn + 1,
                ack: unsent_s_ack,
                window: 4096,
                max_window: 0,
            }),
            &mut wire,
        )
        .is_live());
    assert_eq!(
        table.tcp_closing_seq_verdict(&reverse, unsent_c_ack, TCP_RST),
        SeqVerdict::Invalid,
        "unsent forward ack must not authorize forged server RST"
    );
    assert_eq!(
        table.tcp_closing_seq_verdict(&forward, unsent_s_ack, TCP_RST),
        SeqVerdict::Invalid,
        "unsent reverse ack must not authorize forged client RST"
    );
    // Legitimate endpoints' closing segments remain Valid.
    assert_eq!(table.tcp_closing_seq_verdict(&forward, c_isn + 1, TCP_RST), SeqVerdict::Valid);
    assert_eq!(table.tcp_closing_seq_verdict(&forward, c_isn + 1, TCP_FIN), SeqVerdict::Valid);
    assert_eq!(table.tcp_closing_seq_verdict(&reverse, s_isn + 1, TCP_RST), SeqVerdict::Valid);
    assert_eq!(table.tcp_closing_seq_verdict(&reverse, s_isn + 1, TCP_FIN), SeqVerdict::Valid);

    // 3. R2 Seat 2 Finding 1: client sends 4000 bytes (`forward.tcp_rcv_nxt = 5001`),
    //    then a spoofed reverse cache hit arrives with an OUT-OF-WINDOW `seq` (`spoof_x`)
    //    carrying an IN-RANGE `ack` (`5001`). `note_tcp_seq_cache_hit` must return false
    //    so `reverse_fold` does NOT mirror that `ack` into `forward.tcp_peer_rcv_nxt`.
    table.note_tcp_seq(&forward, c_isn + 1, s_isn + 1, 4096, 4000, TCP_ACK | crate::tcp_flags::TCP_PSH, 0);
    assert_eq!(table.entry_by_key(&forward).unwrap().tcp_rcv_nxt, c_isn + 4001);
    assert!(table
        .probe_hit_deferring_state_update_with_seq_verdict_lazy(
            &reverse,
            PROBE_ANY_INCARNATION,
            t0 + 4_200_000,
            66,
            TCP_ACK,
            0,
            0,
            || None,
            false,
            Some(TcpHitSeq {
                seq: spoof_x,
                ack: c_isn + 4001,
                window: 4096,
                max_window: 0,
            }),
            &mut wire,
        )
        .is_live());
    assert_eq!(
        table.entry_by_key(&forward).unwrap().tcp_peer_rcv_nxt,
        c_isn + 1,
        "out-of-window reverse cache hit must not mirror its ack into forward.tcp_peer_rcv_nxt"
    );
    assert_eq!(
        table.tcp_closing_seq_verdict(&forward, c_isn + 4001, TCP_RST),
        SeqVerdict::Invalid,
        "out-of-window reverse hit must not advance client RST target"
    );
    assert_eq!(table.tcp_closing_seq_verdict(&forward, c_isn + 1, TCP_RST), SeqVerdict::Valid);
}

#[test]
fn split_rg_sync_reimport_preserves_forward_ack_high_for_reverse_rst_19211() {
    // Seat 3 Finding #1: split-RG SyncLiveness re-import of `forward` over a
    // live `SharedPromote` `reverse` must preserve `forward.tcp_ack_high` (and
    // fold it into `reverse.tcp_peer_rcv_nxt`) for the same incarnation, while
    // a new incarnation (`different session_id`) must NOT inherit it.
    let forward = key_v4();
    let mut table = SessionTable::new();
    let t0 = 10_000_000_000u64;
    let reverse = install_forward_reverse_pair(&mut table, &forward, t0, TCP_SYN);
    let synced_fwd = table.synced_entry_for(&forward).expect("synced fwd");
    let synced_rev = table.synced_entry_for(&reverse).expect("synced rev");
    let sid = synced_fwd.session_id;
    assert_ne!(sid, 0);

    // Replace both halves with peer-synced/SharedPromote shape under same session_id.
    let make_import = |key: SessionKey,
                       synced: &crate::afxdp::SyncedSessionEntry,
                       origin: SessionOrigin,
                       session_id: u64,
                       now_ns: u64| SessionInstall {
        key,
        decision: synced.decision,
        metadata: synced.metadata.clone(),
        source_nat_static: synced.source_nat_static,
        origin,
        now_ns,
        protocol: PROTO_TCP,
        tcp_flags: TCP_ACK,
        generation: 0,
        session_id,
        tcp_close_class: 0,
        tcp_handshake_state: TcpHandshakeState::Established.to_wire(),
        persistent_lease_hold: None,
        fwd_packets: 1,
        rev_packets: 1,
    };
    assert!(table.upsert_synced_with_origin(
        make_import(forward.clone(), &synced_fwd, SessionOrigin::SyncImport, sid, t0 + 1_000_000),
        true,
    ));
    assert!(table.upsert_synced_with_origin(
        make_import(reverse.clone(), &synced_rev, SessionOrigin::SharedPromote, sid, t0 + 1_000_000),
        true,
    ));

    // Seed established seq/ack + server data (4000 bytes -> reverse.tcp_rcv_nxt = 9001)
    // and client ACK via forward cache hit (forward.tcp_ack_high = 9001).
    table.note_tcp_seq(&reverse, 5001, 1001, 8192, 0, TCP_ACK, 0);
    table.note_tcp_seq(&forward, 1001, 5001, 8192, 0, TCP_ACK, 0);
    table.note_tcp_seq(&reverse, 5001, 1001, 8192, 4000, TCP_ACK | crate::tcp_flags::TCP_PSH, 0);
    let mut wire = None;
    assert!(table
        .probe_hit_deferring_state_update_with_seq_verdict_lazy(
            &forward,
            PROBE_ANY_INCARNATION,
            t0 + 2_000_000,
            66,
            TCP_ACK,
            0,
            0,
            || None,
            false,
            Some(TcpHitSeq {
                seq: 1001,
                ack: 9001,
                window: 8192,
                max_window: 0,
            }),
            &mut wire,
        )
        .is_live());
    assert_eq!(table.entry_by_key(&reverse).unwrap().tcp_peer_rcv_nxt, 5001);

    // Split-RG SyncLiveness re-import replaces `forward` with the SAME session_id.
    assert!(table.upsert_synced_with_origin(
        make_import(forward.clone(), &synced_fwd, SessionOrigin::SyncImport, sid, t0 + 5_000_000),
        true,
    ));
    assert_eq!(table.entry_by_key(&forward).unwrap().tcp_ack_high, 9001);
    assert!(table.entry_by_key(&forward).unwrap().tcp_ack_high_seen);
    assert_eq!(table.entry_by_key(&reverse).unwrap().tcp_peer_rcv_nxt, 9001);
    assert_eq!(
        table.tcp_closing_seq_verdict(&reverse, 9001, TCP_RST),
        SeqVerdict::Valid,
        "legitimate server RST must remain Valid after split-RG forward SyncLiveness re-import"
    );
    assert_eq!(
        table.tcp_closing_seq_verdict(&reverse, 5001, TCP_RST),
        SeqVerdict::Invalid,
        "stale pre-cache server RST must stay Invalid"
    );

    // A DIFFERENT incarnation (`sid + 1`) reusing the 5-tuple must NOT inherit old tcp_ack_high.
    assert!(table.upsert_synced_with_origin(
        make_import(forward.clone(), &synced_fwd, SessionOrigin::SyncImport, sid + 1, t0 + 6_000_000),
        true,
    ));
    assert!(!table.entry_by_key(&forward).unwrap().tcp_ack_high_seen);

    // R2 Seat 2 Finding 2: re-importing a single-direction replica (no companion in table)
    // with `tcp_ack_high_seen == true` must use a quiet companion check and NOT bump
    // `#7919` `lookup_miss_no_handle`.
    let mut single_dir = SessionTable::new();
    assert!(single_dir.upsert_synced_with_origin(
        make_import(forward.clone(), &synced_fwd, SessionOrigin::SyncImport, sid, t0 + 1_000_000),
        true,
    ));
    assert!(single_dir
        .probe_hit_deferring_state_update_with_seq_verdict_lazy(
            &forward,
            PROBE_ANY_INCARNATION,
            t0 + 2_000_000,
            66,
            TCP_ACK,
            0,
            0,
            || None,
            false,
            Some(TcpHitSeq {
                seq: 1001,
                ack: 9001,
                window: 8192,
                max_window: 0,
            }),
            &mut wire,
        )
        .is_live());
    assert!(single_dir.entry_by_key(&forward).unwrap().tcp_ack_high_seen);
    let misses_before = single_dir.lookup_miss_counts();
    assert!(single_dir.upsert_synced_with_origin(
        make_import(forward.clone(), &synced_fwd, SessionOrigin::SyncImport, sid, t0 + 3_000_000),
        true,
    ));
    assert_eq!(
        single_dir.lookup_miss_counts(),
        misses_before,
        "#7919: single-direction re-import companion fold must stay quiet (no lookup_miss_no_handle bump)"
    );
    assert_eq!(single_dir.entry_by_key(&forward).unwrap().tcp_ack_high, 9001);
}

#[test]
fn handshake_pending_wrong_ack_does_not_poison_and_valid_completion_advances_and_rolls_back_19211() {
    // Seat 3 Finding #3: #16042 incomplete handshake interaction.
    let forward = key_v4();
    let mut table = SessionTable::new();
    let t0 = 10_000_000_000u64;
    let reverse = install_forward_reverse_pair(&mut table, &forward, t0, TCP_SYN);
    table.seed_tcp_isn(&forward, 1000, 0, TCP_SYN);
    assert!(table
        .lookup_with_origin_with_ack(&reverse, t0 + 1_000_000, TCP_SYN | TCP_ACK, 0, Some(1001))
        .is_some());
    table.note_tcp_seq(&reverse, 5000, 1001, 8192, 0, TCP_SYN | TCP_ACK, 0);
    assert!(table.entry_by_key(&forward).unwrap().handshake_pending);
    assert!(!table.entry_by_key(&forward).unwrap().tcp_seq_seen);

    // 1. Wrong-ACK cache hit while HandshakePending must NOT complete or poison seq/ack state.
    let mut wire = None;
    assert!(table
        .probe_hit_deferring_state_update_with_seq_verdict_lazy(
            &forward,
            PROBE_ANY_INCARNATION,
            t0 + 2_000_000,
            1466,
            TCP_ACK | crate::tcp_flags::TCP_PSH,
            1400,
            0,
            || Some(5002), // wrong ACK (expected 5001)
            false,
            Some(TcpHitSeq {
                seq: 1001,
                ack: 5002,
                window: 8192,
                max_window: 0,
            }),
            &mut wire,
        )
        .is_live());
    let fwd = table.entry_by_key(&forward).unwrap();
    assert!(fwd.handshake_pending, "wrong ACK must keep session pending");
    assert!(!fwd.tcp_seq_seen, "wrong ACK must not set tcp_seq_seen");
    assert!(!fwd.tcp_ack_high_seen, "wrong ACK must not set tcp_ack_high_seen");

    // 2. Valid completing droppable cache hit advances seq/ack, and rollback restores both.
    assert!(table
        .probe_hit_deferring_state_update_with_seq_verdict_lazy(
            &forward,
            PROBE_ANY_INCARNATION,
            t0 + 3_000_000,
            1466,
            TCP_ACK | crate::tcp_flags::TCP_PSH,
            1400,
            0,
            || Some(5001), // exact expected ACK
            true,
            Some(TcpHitSeq {
                seq: 1001,
                ack: 5001,
                window: 8192,
                max_window: 0,
            }),
            &mut wire,
        )
        .is_live());
    let fwd = table.entry_by_key(&forward).unwrap();
    assert!(fwd.established && !fwd.handshake_pending);
    assert_eq!(fwd.tcp_rcv_nxt, 2401);
    assert!(fwd.tcp_seq_seen);
    assert_eq!(fwd.tcp_ack_high, 5001);

    table.rollback_dropped_probe_hit(&forward, 1466, TCP_ACK | crate::tcp_flags::TCP_PSH);
    let fwd = table.entry_by_key(&forward).unwrap();
    assert!(fwd.handshake_pending, "rollback must restore HandshakePending");
    assert!(!fwd.tcp_seq_seen, "rollback must restore tcp_seq_seen=false");
    assert!(!fwd.tcp_ack_high_seen, "rollback must restore tcp_ack_high_seen=false");

    // 3. Admitted valid completing cache hit advances seq/ack and allows subsequent FIN.
    assert!(table
        .probe_hit_deferring_state_update_with_seq_verdict_lazy(
            &forward,
            PROBE_ANY_INCARNATION,
            t0 + 4_000_000,
            1466,
            TCP_ACK | crate::tcp_flags::TCP_PSH,
            1400,
            0,
            || Some(5001),
            false,
            Some(TcpHitSeq {
                seq: 1001,
                ack: 5001,
                window: 8192,
                max_window: 0,
            }),
            &mut wire,
        )
        .is_live());
    table.emit_probe_hit_state_update(&forward);
    assert_eq!(table.tcp_closing_seq_verdict(&forward, 2401, TCP_FIN), SeqVerdict::Valid);
    assert_eq!(table.tcp_closing_seq_verdict(&reverse, 5001, TCP_RST), SeqVerdict::Valid);
}

#[test]
fn offpath_syn_ack_and_syn_cannot_reanchor_established_session_19325() {
    // #19325: once a TCP session pair is Established (handshake complete),
    // Owner-zone forged SYN|ACK (out-of-window, half-space flip, or even
    // in-window) and bare SYN MUST NOT advance `tcp_rcv_nxt`, overwrite
    // `tcp_rcv_wnd` / `tcp_window_scale` / `tcp_ws_negotiated` /
    // `tcp_peer_ack_*`, or advance `tcp_ack_high` / `companion.tcp_peer_rcv_nxt`.
    let forward = key_v4();
    let mut table = SessionTable::new();
    let t0 = 10_000_000_000u64;
    let reverse = install_forward_reverse_pair(&mut table, &forward, t0, TCP_SYN);
    let client_isn = 10_000u32;
    let server_isn = 50_000u32;
    table.seed_tcp_isn(&forward, client_isn, 0, TCP_SYN);
    table.note_tcp_seq(&forward, client_isn, 0, 4096, 0, TCP_SYN, 0);
    assert!(table
        .lookup_with_origin_with_ack(&reverse, t0 + 1_000_000, TCP_SYN | TCP_ACK, 0, Some(client_isn + 1))
        .is_some());
    table.note_tcp_seq(&reverse, server_isn, client_isn + 1, 4096, 0, TCP_SYN | TCP_ACK, 0);
    assert!(table
        .lookup_with_origin_with_ack(&forward, t0 + 2_000_000, TCP_ACK, 0, Some(server_isn + 1))
        .is_some());
    table.note_tcp_seq(&forward, client_isn + 1, server_isn + 1, 4096, 0, TCP_ACK, 0);

    let fwd_before = table.entry_by_key(&forward).unwrap();
    assert!(fwd_before.established && !fwd_before.handshake_pending);
    assert_eq!(fwd_before.tcp_rcv_nxt, client_isn + 1);
    assert_eq!(fwd_before.tcp_rcv_wnd, 4096);
    assert_eq!(fwd_before.tcp_peer_rcv_nxt, client_isn + 1);
    assert_eq!(fwd_before.tcp_window_scale, None);
    assert!(!fwd_before.tcp_ws_negotiated);

    // Blind off-path attack on forward: out-of-window SYN|ACK (+0x1000_0000),
    // half-space flip (^ 0x8000_0000), in-window SYN|ACK, and bare SYN.
    let probe_seq = client_isn.wrapping_add(0x1000_0000);
    let flip_seq = probe_seq ^ 0x8000_0000;
    for (seq, ack, flags) in [
        (probe_seq, server_isn.wrapping_add(0x1000_0000), TCP_SYN | TCP_ACK),
        (flip_seq, server_isn.wrapping_add(0x1000_0000) ^ 0x8000_0000, TCP_SYN | TCP_ACK),
        (client_isn + 50, server_isn + 50, TCP_SYN | TCP_ACK),
        (probe_seq, 0, TCP_SYN),
        (flip_seq, 0, TCP_SYN),
    ] {
        table.note_tcp_seq_scaled(&forward, seq, ack, 0, Some(14), 0, flags, 0);
        table.note_tcp_seq_scaled(&reverse, seq, ack, 0, Some(14), 0, flags, 0);
    }

    let fwd = table.entry_by_key(&forward).unwrap();
    let rev = table.entry_by_key(&reverse).unwrap();
    assert_eq!(fwd.tcp_rcv_nxt, client_isn + 1, "forged SYN/SYN|ACK must not advance forward tcp_rcv_nxt");
    assert_eq!(fwd.tcp_rcv_wnd, 4096, "forged SYN/SYN|ACK must not overwrite forward tcp_rcv_wnd");
    assert_eq!(fwd.tcp_ack_high, server_isn + 1, "forged SYN/SYN|ACK must not advance forward tcp_ack_high");
    assert_eq!(fwd.tcp_peer_rcv_nxt, client_isn + 1, "forged SYN/SYN|ACK must not poison forward tcp_peer_rcv_nxt");
    assert_eq!(fwd.tcp_window_scale, None, "forged SYN/SYN|ACK must not inject WSOPT scale");
    assert!(!fwd.tcp_ws_negotiated, "forged SYN/SYN|ACK must not negotiate WSOPT");

    assert_eq!(rev.tcp_rcv_nxt, server_isn + 1, "forged SYN/SYN|ACK must not advance reverse tcp_rcv_nxt");
    assert_eq!(rev.tcp_rcv_wnd, 4096, "forged SYN/SYN|ACK must not overwrite reverse tcp_rcv_wnd");
    assert_eq!(rev.tcp_ack_high, client_isn + 1, "forged SYN/SYN|ACK must not advance reverse tcp_ack_high");
    assert_eq!(rev.tcp_peer_rcv_nxt, server_isn + 1, "forged SYN/SYN|ACK must not poison reverse tcp_peer_rcv_nxt");
    assert_eq!(rev.tcp_window_scale, None);
    assert!(!rev.tcp_ws_negotiated);

    // Forged FINs at planted targets must be Invalid; genuine FIN/RST stay Valid.
    for forged_fin_seq in [probe_seq.wrapping_add(1), flip_seq.wrapping_add(1)] {
        assert_eq!(
            table.tcp_closing_seq_verdict(&forward, forged_fin_seq, TCP_FIN | TCP_ACK),
            SeqVerdict::Invalid,
            "forged FIN at planted SYN|ACK target must be Invalid"
        );
        assert_eq!(
            table.tcp_closing_seq_verdict(&reverse, forged_fin_seq, TCP_FIN | TCP_ACK),
            SeqVerdict::Invalid
        );
    }
    assert_eq!(table.tcp_closing_seq_verdict(&forward, client_isn + 1, TCP_FIN | TCP_ACK), SeqVerdict::Valid);
    assert_eq!(table.tcp_closing_seq_verdict(&forward, client_isn + 1, TCP_RST | TCP_ACK), SeqVerdict::Valid);
    assert_eq!(table.tcp_closing_seq_verdict(&reverse, server_isn + 1, TCP_FIN | TCP_ACK), SeqVerdict::Valid);
    assert_eq!(table.tcp_closing_seq_verdict(&reverse, server_isn + 1, TCP_RST | TCP_ACK), SeqVerdict::Valid);
}

#[test]
fn offpath_slow_path_non_syn_segments_cannot_reanchor_or_poison_19325() {
    // #19325: slow-path non-SYN segments (`PSH|ACK`, `URG|ACK`, `ECE|ACK`, `ACK`)
    // with out-of-window `seq` or out-of-window `ack` must not advance
    // `tcp_rcv_nxt`, shrink `tcp_rcv_wnd`, or poison `tcp_ack_high` /
    // `companion.tcp_peer_rcv_nxt`.
    use crate::tcp_flags::{TCP_ECE, TCP_PSH, TCP_URG};

    let forward = key_v4();
    let mut table = SessionTable::new();
    let t0 = 10_000_000_000u64;
    let reverse = install_forward_reverse_pair(&mut table, &forward, t0, TCP_SYN);
    let client_isn = 10_000u32;
    let server_isn = 50_000u32;
    table.seed_tcp_isn(&forward, client_isn, 0, TCP_SYN);
    table.note_tcp_seq(&forward, client_isn, 0, 4096, 0, TCP_SYN, 0);
    assert!(table
        .lookup_with_origin_with_ack(&reverse, t0 + 1_000_000, TCP_SYN | TCP_ACK, 0, Some(client_isn + 1))
        .is_some());
    table.note_tcp_seq(&reverse, server_isn, client_isn + 1, 4096, 0, TCP_SYN | TCP_ACK, 0);
    assert!(table
        .lookup_with_origin_with_ack(&forward, t0 + 2_000_000, TCP_ACK, 0, Some(server_isn + 1))
        .is_some());
    table.note_tcp_seq(&forward, client_isn + 1, server_isn + 1, 4096, 0, TCP_ACK, 0);

    let probe_seq = client_isn.wrapping_add(0x1000_0000);
    let flip_seq = probe_seq ^ 0x8000_0000;
    let antipode_seq = (client_isn + 1).wrapping_add(0x8000_0000);

    for (flags, bad_seq) in [
        (TCP_PSH | TCP_ACK, probe_seq),
        (TCP_PSH | TCP_ACK, flip_seq),
        (TCP_URG | TCP_ACK, probe_seq),
        (TCP_ECE | TCP_ACK, flip_seq),
        (TCP_ACK, antipode_seq),
    ] {
        table.note_tcp_seq(&forward, bad_seq, server_isn + 1, 0, 100, flags, 0);
    }

    // In-window seq with wildly out-of-window ACK (+0x1000_0000 and -0x1000_0000) and win=0:
    // must not shrink tcp_rcv_wnd, advance tcp_ack_high, or poison companion.tcp_peer_rcv_nxt.
    for bad_ack in [
        (server_isn + 1).wrapping_add(0x1000_0000),
        (server_isn + 1).wrapping_sub(0x1000_0000),
    ] {
        table.note_tcp_seq(&forward, client_isn + 1, bad_ack, 0, 0, TCP_PSH | TCP_ACK, 0);
    }

    // In-window seq with unsent ACK (within max_jump, past reverse.tcp_rcv_nxt).
    let unsent_ack = (server_isn + 1).wrapping_add(20_000);
    table.note_tcp_seq(&forward, client_isn + 1, unsent_ack, 4096, 0, TCP_ACK, 0);

    let fwd = table.entry_by_key(&forward).unwrap();
    let rev = table.entry_by_key(&reverse).unwrap();
    assert_eq!(fwd.tcp_rcv_nxt, client_isn + 1, "off-window slow-path segments must not advance tcp_rcv_nxt");
    assert_eq!(fwd.tcp_rcv_wnd, 4096, "off-window slow-path segments must not shrink tcp_rcv_wnd");
    assert_eq!(fwd.tcp_ack_high, server_isn + 1, "unsent/off-window ack must not advance tcp_ack_high");
    assert_eq!(rev.tcp_peer_rcv_nxt, server_isn + 1, "unsent/off-window ack must not advance companion tcp_peer_rcv_nxt");

    assert_eq!(table.tcp_closing_seq_verdict(&forward, probe_seq + 100, TCP_FIN | TCP_ACK), SeqVerdict::Invalid);
    assert_eq!(table.tcp_closing_seq_verdict(&reverse, unsent_ack, TCP_RST | TCP_ACK), SeqVerdict::Invalid);

    // Legitimate in-window slow-path data + peer ACK + FIN + RST continue to work.
    table.note_tcp_seq(&forward, client_isn + 1, server_isn + 1, 4096, 1400, TCP_PSH | TCP_ACK, 0);
    assert_eq!(table.entry_by_key(&forward).unwrap().tcp_rcv_nxt, client_isn + 1401);
    table.note_tcp_seq(&reverse, server_isn + 1, client_isn + 1401, 4096, 0, TCP_ACK, 0);
    assert_eq!(table.tcp_closing_seq_verdict(&forward, client_isn + 1401, TCP_FIN | TCP_ACK), SeqVerdict::Valid);
    assert_eq!(table.tcp_closing_seq_verdict(&forward, client_isn + 1401, TCP_RST | TCP_ACK), SeqVerdict::Valid);
}

#[test]
fn incomplete_handshake_bad_syn_ack_and_bad_ack_cannot_poison_19325() {
    // #19325: during Opening and HandshakePending, bad-ack SYN|ACK, forged
    // different-ISN SYN / SYN|ACK, and bad-ack completing ACK must not poison
    // sequence/window/WSOPT state, while legitimate retransmits and completion
    // succeed cleanly.
    let forward = key_v4();
    let mut table = SessionTable::new();
    let t0 = 10_000_000_000u64;
    let reverse = install_forward_reverse_pair(&mut table, &forward, t0, TCP_SYN);
    let client_isn = 10_000u32;
    let server_isn = 50_000u32;
    table.seed_tcp_window_scale(&forward, Some(7));
    table.seed_tcp_isn(&forward, client_isn, 0, TCP_SYN);

    // 1. Opening: forged bad-ack SYN|ACK on reverse with attacker ISN and WSOPT.
    table.note_tcp_seq_scaled(
        &reverse,
        server_isn.wrapping_add(0x1000_0000),
        client_isn + 999,
        0,
        Some(14),
        0,
        TCP_SYN | TCP_ACK,
        0,
    );
    let rev = table.entry_by_key(&reverse).unwrap();
    assert!(!rev.tcp_seq_seen, "bad-ack SYN|ACK during Opening must not set tcp_seq_seen");
    assert_eq!(rev.tcp_window_scale, None, "bad-ack SYN|ACK must not inject WSOPT");
    assert!(!rev.tcp_ws_negotiated, "bad-ack SYN|ACK must not negotiate WSOPT");

    // 2. Opening: forged different-ISN bare SYN and forged SYN|ACK on forward.
    table.note_tcp_seq_scaled(
        &forward,
        client_isn.wrapping_add(0x1000_0000),
        0,
        0,
        Some(14),
        0,
        TCP_SYN,
        0,
    );
    table.note_tcp_seq_scaled(
        &forward,
        client_isn,
        server_isn + 1,
        0,
        Some(14),
        0,
        TCP_SYN | TCP_ACK,
        0,
    );
    assert!(!table.entry_by_key(&forward).unwrap().tcp_seq_seen);
    assert_eq!(table.entry_by_key(&forward).unwrap().tcp_window_scale, Some(7));

    // 3. Legitimate client SYN retransmit (same ISN) is accepted.
    table.note_tcp_seq_scaled(&forward, client_isn, 0, 8192, Some(7), 0, TCP_SYN, 256 * 1024);
    assert_eq!(table.entry_by_key(&forward).unwrap().tcp_rcv_nxt, client_isn + 1);

    // 4. Legitimate server SYN|ACK promotes to HandshakePending and negotiates WSOPT.
    assert!(table
        .lookup_with_origin_with_ack(&reverse, t0 + 1_000_000, TCP_SYN | TCP_ACK, 0, Some(client_isn + 1))
        .is_some());
    table.note_tcp_seq_scaled(&reverse, server_isn, client_isn + 1, 8192, Some(7), 0, TCP_SYN | TCP_ACK, 256 * 1024);
    assert!(table.entry_by_key(&reverse).unwrap().tcp_ws_negotiated);
    assert_eq!(table.entry_by_key(&reverse).unwrap().tcp_rcv_nxt, server_isn + 1);

    // 5. HandshakePending: forged different-ISN SYN|ACK on reverse (even with valid ack)
    //    and forged bad-ack completing ACK on forward must NOT poison state.
    table.note_tcp_seq_scaled(
        &reverse,
        server_isn.wrapping_add(0x1000_0000),
        client_isn + 1,
        0,
        Some(14),
        0,
        TCP_SYN | TCP_ACK,
        256 * 1024,
    );
    assert_eq!(table.entry_by_key(&reverse).unwrap().tcp_rcv_nxt, server_isn + 1);
    assert_eq!(table.entry_by_key(&reverse).unwrap().tcp_window_scale, Some(7));

    table.note_tcp_seq_scaled(
        &forward,
        client_isn + 1,
        server_isn + 999,
        0,
        None,
        100,
        TCP_ACK,
        256 * 1024,
    );
    assert_eq!(table.entry_by_key(&forward).unwrap().tcp_rcv_nxt, client_isn + 1);
    assert!(!table.entry_by_key(&forward).unwrap().tcp_ack_high_seen);

    // 6. Legitimate retransmitted SYN|ACK (same ISN, valid ack) and completing ACK succeed.
    table.note_tcp_seq_scaled(&reverse, server_isn, client_isn + 1, 8192, Some(7), 0, TCP_SYN | TCP_ACK, 256 * 1024);
    assert!(table
        .lookup_with_origin_with_ack(&forward, t0 + 2_000_000, TCP_ACK, 0, Some(server_isn + 1))
        .is_some());
    table.note_tcp_seq_scaled(&forward, client_isn + 1, server_isn + 1, 8192, None, 0, TCP_ACK, 256 * 1024);
    assert!(table.entry_by_key(&forward).unwrap().established);
    assert!(!table.entry_by_key(&forward).unwrap().handshake_pending);
    assert_eq!(table.tcp_closing_seq_verdict(&forward, client_isn + 1, TCP_FIN | TCP_ACK), SeqVerdict::Valid);
    assert_eq!(table.tcp_closing_seq_verdict(&reverse, server_isn + 1, TCP_RST | TCP_ACK), SeqVerdict::Valid);
}

#[test]
fn ha_synced_established_session_blocks_forged_syn_ack_and_admits_real_post_failover_traffic_19325() {
    // #19325: on an HA-synced (`SyncImport`) Established session whose local
    // sequence state is not yet observed (`tcp_seq_seen == false`), a forged
    // SYN|ACK MUST NOT anchor `tcp_rcv_nxt` or inject WSOPT, while the first
    // legitimate post-failover ACK/PSH|ACK initializes tracking cleanly.
    let forward = key_v4();
    let mut table = SessionTable::new();
    let t0 = 10_000_000_000u64;
    let reverse = install_forward_reverse_pair(&mut table, &forward, t0, TCP_SYN);
    let synced_fwd = table.synced_entry_for(&forward).expect("synced fwd");
    let synced_rev = table.synced_entry_for(&reverse).expect("synced rev");
    let sid = synced_fwd.session_id;

    let mut failover_table = SessionTable::new();
    for (key, synced) in [(&forward, &synced_fwd), (&reverse, &synced_rev)] {
        assert!(failover_table.upsert_synced_with_origin(
            SessionInstall {
                key: key.clone(),
                decision: synced.decision,
                metadata: synced.metadata.clone(),
                source_nat_static: synced.source_nat_static,
                origin: SessionOrigin::SyncImport,
                now_ns: t0 + 1_000_000,
                protocol: PROTO_TCP,
                tcp_flags: TCP_ACK,
                generation: 0,
                session_id: sid,
                tcp_close_class: 0,
                tcp_handshake_state: TcpHandshakeState::Established.to_wire(),
                persistent_lease_hold: None,
                fwd_packets: 10,
                rev_packets: 10,
            },
            true,
        ));
    }

    // Blind attacker tries to plant tcp_rcv_nxt on the freshly failed-over session via SYN|ACK.
    let planted_seq = 0x1000_0000u32;
    failover_table.note_tcp_seq_scaled(
        &forward,
        planted_seq,
        0x2000_0000,
        0,
        Some(14),
        0,
        TCP_SYN | TCP_ACK,
        0,
    );
    let fwd = failover_table.entry_by_key(&forward).unwrap();
    assert!(!fwd.tcp_seq_seen, "forged SYN|ACK on SyncImport Established session must not anchor tcp_seq_seen");
    assert_eq!(fwd.tcp_window_scale, None);

    // Legitimate post-failover data segment initializes tracking cleanly.
    failover_table.note_tcp_seq_scaled(
        &forward,
        500_000,
        900_000,
        8192,
        None,
        1400,
        TCP_ACK | crate::tcp_flags::TCP_PSH,
        0,
    );
    assert_eq!(failover_table.entry_by_key(&forward).unwrap().tcp_rcv_nxt, 501_400);
    assert_eq!(
        failover_table.tcp_closing_seq_verdict(&forward, planted_seq + 1, TCP_FIN | TCP_ACK),
        SeqVerdict::Invalid
    );
    assert_eq!(
        failover_table.tcp_closing_seq_verdict(&forward, 501_400, TCP_FIN | TCP_ACK),
        SeqVerdict::Valid
    );
}

#[test]
fn split_rss_200kib_upload_does_not_freeze_reverse_rcv_nxt_19325() {
    // #19325 fold (Seat 2): on a `#18520` split-RSS flow where client SYN lands
    // on Worker A and server SYN|ACK lands on Worker B, Worker B never sees
    // client WSOPT (`B_rev.tcp_ws_negotiated == false`, `max_window == 0`).
    // A 200 KiB+ client upload on Worker A followed by server reply + FIN|ACK
    // on Worker B carrying `ack` >128 KiB ahead of `B_rev.tcp_ack_high` MUST
    // NOT freeze `B_rev.tcp_rcv_nxt` (both slow path and flow-cache fast path),
    // and legitimate server `FIN|ACK` must remain `SeqVerdict::Valid`.
    let forward = key_v4();
    let t0 = 10_000_000_000u64;
    let client_isn = 10_000u32;
    let server_isn = 50_000u32;

    // Worker A: authoritative table serving forward direction only.
    let mut worker_a = SessionTable::new();
    let reverse = install_forward_reverse_pair(&mut worker_a, &forward, t0, TCP_SYN);
    worker_a.seed_tcp_window_scale(&forward, Some(7));
    worker_a.seed_tcp_isn(&forward, client_isn, 0, TCP_SYN);

    // Worker B: replica table serving reverse direction only (never saw client WSOPT).
    let mut worker_b = SessionTable::new();
    let synced_fwd = worker_a.synced_entry_for(&forward).expect("synced fwd");
    let synced_rev = worker_a.synced_entry_for(&reverse).expect("synced rev");
    let install_replica = |key: SessionKey, synced: crate::afxdp::SyncedSessionEntry| SessionInstall {
        key,
        decision: synced.decision,
        metadata: synced.metadata,
        source_nat_static: synced.source_nat_static,
        origin: SessionOrigin::WorkerLocalImport,
        now_ns: t0,
        protocol: PROTO_TCP,
        tcp_flags: TCP_SYN,
        generation: 0,
        session_id: synced.session_id,
        tcp_close_class: 0,
        tcp_handshake_state: TcpHandshakeState::Opening.to_wire(),
        persistent_lease_hold: None,
        fwd_packets: 0,
        rev_packets: 0,
    };
    assert!(worker_b.upsert_synced_with_origin(install_replica(forward.clone(), synced_fwd), true));
    worker_b.seed_tcp_isn(&forward, client_isn, 0, TCP_SYN);
    assert!(worker_b.upsert_synced_with_origin(install_replica(reverse.clone(), synced_rev), true));

    // Server SYN|ACK (with WSOPT=7) lands on Worker B -> promotes B, relays to A.
    assert!(worker_b
        .lookup_with_origin_with_ack(&reverse, t0 + 1_000_000, TCP_SYN | TCP_ACK, 0, Some(client_isn + 1))
        .is_some());
    worker_b.note_tcp_seq_scaled(&reverse, server_isn, client_isn + 1, 8192, Some(7), 0, TCP_SYN | TCP_ACK, 0);
    assert!(
        !worker_b.entry_by_key(&reverse).unwrap().tcp_ws_negotiated,
        "premise: split-RSS Worker B never saw client WSOPT so tcp_ws_negotiated is false"
    );
    let mut relays = Vec::new();
    worker_b.drain_handshake_relays_into(&mut relays);
    for relay in relays.drain(..) {
        worker_a.apply_handshake_relay(&relay, t0 + 1_500_000);
    }

    // Client 3rd ACK completes on Worker A and relays Completed to Worker B.
    assert!(worker_a
        .lookup_with_origin_with_ack(&forward, t0 + 2_000_000, TCP_ACK, 0, Some(server_isn + 1))
        .is_some());
    worker_a.note_tcp_seq(&forward, client_isn + 1, server_isn + 1, 8192, 0, TCP_ACK, 0);
    worker_a.drain_handshake_relays_into(&mut relays);
    for relay in relays.drain(..) {
        worker_b.apply_handshake_relay(&relay, t0 + 2_500_000);
    }

    // Client uploads 256 KiB (262_144 bytes > 131_070) exclusively on Worker A.
    let upload_bytes = 262_144u32;
    let client_end = client_isn.wrapping_add(1).wrapping_add(upload_bytes);

    // Server replies on Worker B via flow-cache fast path (100 KiB in 20 KiB chunks)
    // and slow path (1400 bytes), all carrying `ack = client_end` (+256 KiB ahead of
    // `B_rev.tcp_ack_high = client_isn + 1`). `B_rev.tcp_rcv_nxt` MUST NOT freeze.
    let mut s_seq = server_isn.wrapping_add(1);
    let mut wire = None;
    for i in 0..5u32 {
        assert!(worker_b
            .probe_hit_deferring_state_update_with_seq_verdict_lazy(
                &reverse,
                PROBE_ANY_INCARNATION,
                t0 + 3_000_000 + u64::from(i) * 1_000,
                20_066,
                TCP_ACK | crate::tcp_flags::TCP_PSH,
                20_000,
                0,
                || None,
                false,
                Some(TcpHitSeq {
                    seq: s_seq,
                    ack: client_end,
                    window: 8192,
                    max_window: 0,
                }),
                &mut wire,
            )
            .is_live());
        s_seq = s_seq.wrapping_add(20_000);
        assert_eq!(
            worker_b.entry_by_key(&reverse).unwrap().tcp_rcv_nxt,
            s_seq,
            "fast-path B_rev.tcp_rcv_nxt must advance across >128 KiB split-RSS ACK jump"
        );
    }

    // Slow-path server reply carrying the same +256 KiB ACK jump must also advance `B_rev.tcp_rcv_nxt`.
    worker_b.note_tcp_seq(&reverse, s_seq, client_end, 8192, 1400, TCP_ACK | crate::tcp_flags::TCP_PSH, 0);
    s_seq = s_seq.wrapping_add(1400);
    assert_eq!(
        worker_b.entry_by_key(&reverse).unwrap().tcp_rcv_nxt,
        s_seq,
        "slow-path B_rev.tcp_rcv_nxt must advance across >128 KiB split-RSS ACK jump"
    );

    // Legitimate server FIN|ACK at `s_seq` must be Valid; stale `server_isn + 1` must be Invalid.
    assert_eq!(
        worker_b.tcp_closing_seq_verdict(&reverse, s_seq, TCP_FIN | TCP_ACK),
        SeqVerdict::Valid,
        "legitimate server FIN|ACK after >128 KiB split-RSS upload must remain Valid"
    );
    assert_eq!(
        worker_b.tcp_closing_seq_verdict(&reverse, server_isn + 1, TCP_FIN | TCP_ACK),
        SeqVerdict::Invalid
    );
}

#[test]
fn ha_failover_sync_import_scaled_ack_gap_and_reordered_ack_advance_rcv_nxt_19325() {
    // #19325 fold (Seat 2): HA failover `SyncImport` imports an Established pair
    // with `tcp_ws_negotiated == false` and `max_window == 0`, even when the
    // endpoints negotiated a 4 MiB scaled window. A >200 KiB switchover ACK gap
    // (corroborated by companion_sent on slow path and within unknown-WSOPT
    // floor on fast path) plus an ECMP-reordered old ACK MUST advance
    // `tcp_rcv_nxt` and keep legitimate `FIN|ACK` / `RST|ACK` Valid, while blind
    // `+0x1000_0000` / `^ 0x8000_0000` probes stay rejected.
    let forward = key_v4();
    let mut src = SessionTable::new();
    let t0 = 10_000_000_000u64;
    let reverse = install_forward_reverse_pair(&mut src, &forward, t0, TCP_SYN);
    let synced_fwd = src.synced_entry_for(&forward).expect("synced fwd");
    let synced_rev = src.synced_entry_for(&reverse).expect("synced rev");
    let sid = synced_fwd.session_id;

    let mut table = SessionTable::new();
    for (key, synced) in [(&forward, &synced_fwd), (&reverse, &synced_rev)] {
        assert!(table.upsert_synced_with_origin(
            SessionInstall {
                key: key.clone(),
                decision: synced.decision,
                metadata: synced.metadata.clone(),
                source_nat_static: synced.source_nat_static,
                origin: SessionOrigin::SyncImport,
                now_ns: t0 + 1_000_000,
                protocol: PROTO_TCP,
                tcp_flags: TCP_ACK,
                generation: 0,
                session_id: sid,
                tcp_close_class: 0,
                tcp_handshake_state: TcpHandshakeState::Established.to_wire(),
                persistent_lease_hold: None,
                fwd_packets: 100,
                rev_packets: 100,
            },
            true,
        ));
    }

    // Initial post-failover packets establish local seq/ack anchors.
    let c0 = 1_000_000u32;
    let s0 = 5_000_000u32;
    table.note_tcp_seq(&forward, c0, s0, 8192, 1400, TCP_ACK | crate::tcp_flags::TCP_PSH, 0);
    table.note_tcp_seq(&reverse, s0, c0 + 1400, 8192, 1400, TCP_ACK | crate::tcp_flags::TCP_PSH, 0);

    // Client uploads 300 KiB (> 131_070) across switchover burst (10 x 30_720 B).
    let mut c_seq = c0 + 1400;
    for _ in 0..10 {
        table.note_tcp_seq(&forward, c_seq, s0 + 1400, 8192, 30_720, TCP_ACK | crate::tcp_flags::TCP_PSH, 0);
        c_seq = c_seq.wrapping_add(30_720);
    }
    assert_eq!(table.entry_by_key(&forward).unwrap().tcp_rcv_nxt, c_seq);

    // Server replies with a 300 KiB ACK jump (corroborated by forward.tcp_rcv_nxt).
    let mut s_seq = s0 + 1400;
    table.note_tcp_seq(&reverse, s_seq, c_seq, 8192, 2000, TCP_ACK | crate::tcp_flags::TCP_PSH, 0);
    s_seq = s_seq.wrapping_add(2000);
    assert_eq!(table.entry_by_key(&reverse).unwrap().tcp_rcv_nxt, s_seq);
    assert_eq!(table.entry_by_key(&reverse).unwrap().tcp_ack_high, c_seq);
    assert_eq!(table.entry_by_key(&forward).unwrap().tcp_peer_rcv_nxt, c_seq);

    // ECMP-reordered old ACK arriving 250 KiB behind `tcp_ack_high` must NOT freeze `tcp_rcv_nxt`.
    let old_ack = c_seq.wrapping_sub(256_000);
    table.note_tcp_seq(&reverse, s_seq, old_ack, 8192, 1400, TCP_ACK | crate::tcp_flags::TCP_PSH, 0);
    s_seq = s_seq.wrapping_add(1400);
    assert_eq!(table.entry_by_key(&reverse).unwrap().tcp_rcv_nxt, s_seq);
    assert_eq!(
        table.entry_by_key(&reverse).unwrap().tcp_ack_high,
        c_seq,
        "reordered old ACK must not rewind tcp_ack_high"
    );

    // Legitimate FIN|ACK and exact RST|ACK remain Valid; blind probes stay Invalid.
    assert_eq!(table.tcp_closing_seq_verdict(&reverse, s_seq, TCP_FIN | TCP_ACK), SeqVerdict::Valid);
    assert_eq!(table.tcp_closing_seq_verdict(&forward, c_seq, TCP_RST | TCP_ACK), SeqVerdict::Valid);

    let blind = s_seq.wrapping_add(0x1000_0000);
    for bad in [blind, blind ^ 0x8000_0000] {
        table.note_tcp_seq(&reverse, bad, c_seq, 0, 100, TCP_ACK | crate::tcp_flags::TCP_PSH, 0);
        assert_eq!(table.tcp_closing_seq_verdict(&reverse, bad + 100, TCP_FIN | TCP_ACK), SeqVerdict::Invalid);
    }
    assert_eq!(table.entry_by_key(&reverse).unwrap().tcp_rcv_nxt, s_seq);
}

#[test]
fn opening_forged_ack_and_reverse_bare_syn_cannot_anchor_or_wedge_handshake_19325() {
    // #19325 fold (Seats 1/2/3): during pure `Opening` (`!established &&
    // !handshake_pending`), a blind off-path:
    //   (1) zero-payload non-SYN `ACK` on `forward` or `reverse`, or
    //   (2) bare `SYN` (`ACK=0`) on `reverse`
    // MUST NOT anchor `tcp_rcv_nxt`, `tcp_ack_high`, `tcp_syn_seen`,
    // `tcp_peer_ack_*`, or `tcp_ws_negotiated`, and MUST NOT wedge the
    // subsequent legitimate server `SYN|ACK` + client 3rd `ACK` handshake.
    let forward = key_v4();
    let mut table = SessionTable::new();
    let t0 = 10_000_000_000u64;
    let reverse = install_forward_reverse_pair(&mut table, &forward, t0, TCP_SYN);
    let client_isn = 10_000u32;
    let server_isn = 50_000u32;
    table.seed_tcp_window_scale(&forward, Some(7));
    table.seed_tcp_isn(&forward, client_isn, 0, TCP_SYN);

    // 1. Forged zero-payload non-SYN ACK on both forward and reverse during Opening.
    let attacker_seq = 0x2000_0000u32;
    let attacker_ack = 0x3000_0000u32;
    table.note_tcp_seq_scaled(&forward, attacker_seq, attacker_ack, 0, None, 0, TCP_ACK, 0);
    table.note_tcp_seq_scaled(&reverse, attacker_seq, attacker_ack, 0, None, 0, TCP_ACK, 0);
    assert!(!table.entry_by_key(&forward).unwrap().tcp_seq_seen, "forged ACK during Opening must not anchor forward");
    assert!(!table.entry_by_key(&reverse).unwrap().tcp_seq_seen, "forged ACK during Opening must not anchor reverse");
    assert!(!table.entry_by_key(&forward).unwrap().tcp_peer_rcv_nxt_seen());
    assert!(!table.entry_by_key(&reverse).unwrap().tcp_peer_rcv_nxt_seen());

    // 2. Forged bare SYN (ACK=0, WSOPT=14) on reverse during Opening.
    table.note_tcp_seq_scaled(
        &reverse,
        attacker_seq,
        0,
        0,
        Some(14),
        0,
        TCP_SYN,
        0,
    );
    let rev = table.entry_by_key(&reverse).unwrap();
    assert!(!rev.tcp_seq_seen, "forged bare SYN on reverse during Opening must not anchor tcp_rcv_nxt");
    assert!(!rev.tcp_syn_seen(), "forged bare SYN on reverse during Opening must not set tcp_syn_seen");
    assert_eq!(rev.tcp_window_scale, None, "forged bare SYN on reverse must not set WSOPT");
    assert!(!rev.tcp_ws_negotiated, "forged bare SYN on reverse must not negotiate WSOPT");

    // 3. Real server ACK-validated SYN|ACK promotes cleanly and negotiates real WSOPT=7.
    assert!(table
        .lookup_with_origin_with_ack(&reverse, t0 + 1_000_000, TCP_SYN | TCP_ACK, 0, Some(client_isn + 1))
        .is_some());
    table.note_tcp_seq_scaled(&reverse, server_isn, client_isn + 1, 8192, Some(7), 0, TCP_SYN | TCP_ACK, 256 * 1024);
    let rev = table.entry_by_key(&reverse).unwrap();
    assert!(rev.established && rev.handshake_pending);
    assert_eq!(rev.tcp_rcv_nxt, server_isn + 1, "real server SYN|ACK must not be wedged by prior forged probes");
    assert_eq!(rev.tcp_window_scale, Some(7));
    assert!(rev.tcp_ws_negotiated);

    // 4. Client 3rd ACK completes cleanly; genuine FIN/RST stay Valid while forged FIN stays Invalid.
    assert!(table
        .lookup_with_origin_with_ack(&forward, t0 + 2_000_000, TCP_ACK, 0, Some(server_isn + 1))
        .is_some());
    table.note_tcp_seq_scaled(&forward, client_isn + 1, server_isn + 1, 8192, None, 0, TCP_ACK, 256 * 1024);
    assert!(table.entry_by_key(&forward).unwrap().established && !table.entry_by_key(&forward).unwrap().handshake_pending);
    assert_eq!(table.tcp_closing_seq_verdict(&reverse, attacker_seq + 1, TCP_FIN | TCP_ACK), SeqVerdict::Invalid);
    assert_eq!(table.tcp_closing_seq_verdict(&reverse, server_isn + 1, TCP_FIN | TCP_ACK), SeqVerdict::Valid);
    assert_eq!(table.tcp_closing_seq_verdict(&reverse, server_isn + 1, TCP_RST | TCP_ACK), SeqVerdict::Valid);
}

#[test]
fn syn_ack_first_reverse_forged_syn_ack_cannot_anchor_or_negotiate_wsopt_19325() {
    // #19325 fold (Seats 1/2/3): on a `syn_ack_first` pickup (`!established &&
    // handshake_pending && syn_ack_first`), `reverse` is the client completing
    // side (expects non-SYN ACK). A forged `SYN|ACK` or bare `SYN` on `reverse`
    // MUST NOT anchor `reverse.tcp_rcv_nxt` or negotiate WSOPT, while a
    // legitimate retransmitted `SYN|ACK` on `forward` (same ISN) and completing
    // non-SYN `ACK` on `reverse` succeed cleanly.
    let forward = key_v4();
    let mut table = SessionTable::new();
    let t0 = 10_000_000_000u64;
    let server_isn = 50_000u32;
    let client_isn = 10_000u32;
    let reverse = install_forward_reverse_pair(&mut table, &forward, t0, TCP_SYN | TCP_ACK);
    table.seed_tcp_window_scale(&forward, Some(7));
    table.seed_tcp_isn(&forward, server_isn, 0, TCP_SYN | TCP_ACK);
    assert!(table.entry_by_key(&reverse).unwrap().syn_ack_first);
    assert!(table.entry_by_key(&reverse).unwrap().handshake_pending);

    // Forged SYN|ACK and bare SYN on reverse must be refused.
    for flags in [TCP_SYN | TCP_ACK, TCP_SYN] {
        table.note_tcp_seq_scaled(
            &reverse,
            0x2000_0000,
            0x3000_0000,
            0,
            Some(14),
            0,
            flags,
            256 * 1024,
        );
    }
    let rev = table.entry_by_key(&reverse).unwrap();
    assert!(!rev.tcp_seq_seen, "forged SYN/SYN|ACK on syn_ack_first reverse must not anchor tcp_rcv_nxt");
    assert_eq!(rev.tcp_window_scale, None, "forged SYN/SYN|ACK on syn_ack_first reverse must not set WSOPT");
    assert!(!rev.tcp_ws_negotiated, "forged SYN/SYN|ACK on syn_ack_first reverse must not negotiate WSOPT");

    // Forged different-ISN SYN|ACK or bare SYN on forward must also be refused.
    table.note_tcp_seq_scaled(&forward, server_isn + 0x1000_0000, client_isn + 1, 0, Some(14), 0, TCP_SYN | TCP_ACK, 256 * 1024);
    table.note_tcp_seq_scaled(&forward, server_isn, 0, 0, Some(14), 0, TCP_SYN, 256 * 1024);
    assert!(!table.entry_by_key(&forward).unwrap().tcp_seq_seen);

    // Legitimate retransmitted SYN|ACK on forward (same ISN) is accepted.
    table.note_tcp_seq_scaled(&forward, server_isn, client_isn + 1, 8192, Some(7), 0, TCP_SYN | TCP_ACK, 256 * 1024);
    assert_eq!(table.entry_by_key(&forward).unwrap().tcp_rcv_nxt, server_isn + 1);

    // Legitimate non-SYN completing ACK on reverse completes cleanly.
    assert!(table
        .lookup_with_origin_with_ack(&reverse, t0 + 1_000_000, TCP_ACK, 0, Some(server_isn + 1))
        .is_some());
    table.note_tcp_seq_scaled(&reverse, client_isn + 1, server_isn + 1, 8192, None, 0, TCP_ACK, 256 * 1024);
    let rev = table.entry_by_key(&reverse).unwrap();
    assert!(rev.established && !rev.handshake_pending);
    assert_eq!(rev.tcp_rcv_nxt, client_isn + 1);
    assert_eq!(table.tcp_closing_seq_verdict(&forward, server_isn + 1, TCP_RST | TCP_ACK), SeqVerdict::Valid);
}
