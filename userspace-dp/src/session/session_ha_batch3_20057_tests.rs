//! Regression tests for Batch 3 session/HA fixes:
//! `#20057`, `#20075`, `#20090`, `#20219`, `#20220`, `#20295`.

use super::tests::{decision, key_v4, metadata};
use super::*;
use crate::afxdp::ForwardingDisposition;
use crate::ip_proto::{PROTO_TCP, PROTO_UDP};
use crate::nat::NatDecision;
use crate::policy::PolicyRuleCounter;
use crate::tcp_flags::{TCP_ACK, TCP_FIN, TCP_RST, TCP_SYN};
use std::sync::Arc;

const SEC: u64 = 1_000_000_000;

fn ha_with<'a>(
    node_served: &'a dyn Fn(&SessionKey) -> NodeServedEvidence,
    forwards: &'a dyn Fn(i32) -> bool,
    epoch: &'a dyn Fn(i32) -> u32,
) -> ExpireHaContext<'a> {
    ExpireHaContext {
        node_active: true,
        forwards_rg: forwards,
        epoch_of: epoch,
        ceiling_mult: STALE_SYNCED_CEILING_MULT,
        ceiling_abs_ns: STALE_SYNCED_CEILING_ABS_NS,
        node_served,
        shared_row: &|_| None,
        fence_evidence_cadence_ns: 0,
    }
}

#[test]
fn one_way_udp_app_timeout_kept_alive_by_sibling_without_false_established_20057() {
    let mut table = SessionTable::new();
    let t0 = 100 * SEC;
    let mut fwd = key_v4();
    fwd.protocol = PROTO_UDP;
    fwd.src_port = 51_001;
    fwd.dst_port = 514;
    let mut meta = metadata();
    meta.inactivity_timeout_ns = Some(300 * SEC);
    assert!(table.install_with_protocol_with_origin(
        fwd.clone(),
        decision(),
        meta,
        SessionOrigin::ForwardFlow,
        t0,
        PROTO_UDP,
        0,
    ));
    let sid = table.session_id_for(&fwd);
    assert_ne!(sid, 0);
    let initial_entry = table.entry_by_key(&fwd).expect("installed udp row");
    assert!(
        !initial_entry.established,
        "premise: UDP with custom app timeout starts unestablished"
    );
    assert_eq!(initial_entry.expires_after_ns, 60 * SEC);

    // Sibling worker forwards one-way UDP packets at t0 + 50s -> shared_established stays false!
    let sibling_ts = t0 + 50 * SEC;
    let node_served = |_: &SessionKey| NodeServedEvidence {
        shared_established: false,
        shared_incarnation: Some((sid, 0)),
        shared_sibling_last_seen_ns: Some(sibling_ts),
        shared_evidence_max_cadence_ns: Some(NODE_SERVED_EVIDENCE_DEFAULT_CADENCE_NS),
        ..NodeServedEvidence::default()
    };
    let forwards = |_: i32| true;
    let epoch = |_: i32| 1;
    let ha = ha_with(&node_served, &forwards, &epoch);

    let _ = table.drain_deltas(16);
    let _ = table.expire_stale_entries_ha(t0 + 70 * SEC, Some(&ha));
    let kept = table
        .entry_by_key(&fwd)
        .expect("#20057: moved one-way UDP app-timeout flow must survive on old worker");
    assert!(
        !kept.established,
        "#20057: one-way sibling evidence must NOT falsely promote established=true"
    );
    assert_eq!(
        kept.expires_after_ns,
        60 * SEC,
        "#20057: unestablished one-way flow must keep its pre-promotion window"
    );
    assert!(
        table
            .drain_deltas(16)
            .into_iter()
            .all(|d| d.kind != SessionDeltaKind::Close),
        "#20057: old worker must NOT emit a node-wide Close while sibling is actively serving"
    );
}

#[test]
fn stale_tcp_tracker_resyncs_on_sibling_return_and_keeps_blind_jump_closed_20075() {
    let counters = Arc::new(SessionCounterRegistry::default());
    let live_clocks = Arc::new(LiveServedRegistry::default());

    let mut worker_a = SessionTable::new();
    worker_a.set_session_id_namespace(1, 0);
    worker_a.set_shared_counter_registry(Arc::clone(&counters));
    worker_a.set_live_served_registry(Arc::clone(&live_clocks));

    let mut worker_b = SessionTable::new();
    worker_b.set_session_id_namespace(1, 1);
    worker_b.set_shared_counter_registry(Arc::clone(&counters));
    worker_b.set_live_served_registry(Arc::clone(&live_clocks));

    let t0 = 10 * SEC;
    let mut fwd = key_v4();
    fwd.protocol = PROTO_TCP;
    fwd.src_port = 52_001;
    fwd.dst_port = 443;
    let rev = reverse_session_key(&fwd, NatDecision::default());

    // Worker A installs established TCP pair and tracks initial stream position.
    assert!(worker_a.install_with_protocol_with_origin(
        fwd.clone(),
        decision(),
        metadata(),
        SessionOrigin::ForwardFlow,
        t0,
        PROTO_TCP,
        TCP_ACK,
    ));
    let sid = worker_a.session_id_for(&fwd);
    let mut rev_meta = metadata();
    rev_meta.is_reverse = true;
    assert!(worker_a.install_with_protocol_with_origin(
        rev.clone(),
        decision(),
        rev_meta.clone(),
        SessionOrigin::ReverseFlow,
        t0,
        PROTO_TCP,
        TCP_ACK,
    ));
    worker_a.note_tcp_seq_scaled(&fwd, 1_000, 5_000, 65_535, None, 1_000, TCP_ACK, 65_535);
    assert_eq!(worker_a.tcp_seq_stale_resyncs(), 0);

    // 1. Single-worker blind +200 MiB jump / half-space probe MUST FAIL CLOSED!
    let far_seq = 1_000u32.wrapping_add(200 * 1024 * 1024);
    assert_eq!(
        worker_a.tcp_closing_seq_verdict(&fwd, far_seq, TCP_FIN | TCP_ACK),
        SeqVerdict::Invalid,
        "#20075: blind +200 MiB FIN without sibling service must remain Invalid"
    );
    worker_a.note_tcp_seq_scaled(&fwd, far_seq, 5_000, 65_535, None, 1_000, TCP_ACK, 65_535);
    assert_eq!(
        worker_a.tcp_seq_stale_resyncs(),
        0,
        "#20075: blind jump without sibling service must NOT trigger stale resync"
    );
    let half_space = 1_000u32 ^ 0x8000_0000;
    worker_a.note_tcp_seq_scaled(&fwd, half_space, 5_000, 65_535, None, 100, TCP_ACK, 65_535);
    assert_eq!(worker_a.tcp_seq_stale_resyncs(), 0);

    // 2. Flow moves to Worker B (`SharedPromote` replica of same `sid`), which serves data!
    let mut b_install = SessionInstall {
        key: fwd.clone(),
        decision: decision(),
        metadata: metadata(),
        source_nat_static: None,
        origin: SessionOrigin::SharedPromote,
        now_ns: t0 + SEC,
        protocol: PROTO_TCP,
        tcp_flags: TCP_ACK,
        generation: 1,
        session_id: sid,
        tcp_close_class: 0,
        tcp_handshake_state: TcpHandshakeState::Established.to_wire(),
        persistent_lease_hold: None,
        fwd_packets: 1,
        rev_packets: 1,
    };
    b_install.metadata.is_reverse = false;
    worker_b.upsert_synced_import(b_install, true, 0, None);
    let _ = worker_b.account_packet_at(&fwd, 1_400, 0, TCP_ACK, t0 + 2 * SEC);

    // 3. Flow returns to Worker A after 200 MiB served on Worker B!
    // Even if FIN is the VERY FIRST packet back, tcp_closing_seq_verdict must NOT return Invalid.
    assert_eq!(
        worker_a.tcp_closing_seq_verdict(&fwd, far_seq, TCP_FIN | TCP_ACK),
        SeqVerdict::Unknown,
        "#20075: returning FIN after sibling service must not be dropped as Invalid"
    );
    // Data segment at +200 MiB re-anchors Worker A's stale tracker and bumps counter.
    worker_a.note_tcp_seq_scaled(&fwd, far_seq, 5_000, 65_535, None, 1_000, TCP_ACK, 65_535);
    assert_eq!(
        worker_a.tcp_seq_stale_resyncs(),
        1,
        "#20075: legitimate post-move return must record exactly one stale-tracker resync"
    );
    // Subsequent FIN at `far_seq + 1000` now validates cleanly as Valid!
    assert_eq!(
        worker_a.tcp_closing_seq_verdict(&fwd, far_seq.wrapping_add(1_000), TCP_FIN | TCP_ACK),
        SeqVerdict::Valid,
        "#20075: post-resync FIN must validate as Valid"
    );

    // 4. Immediately after resync (no new sibling packets), blind jumps FAIL CLOSED again!
    let second_far_seq = far_seq.wrapping_add(200 * 1024 * 1024);
    assert_eq!(
        worker_a.tcp_closing_seq_verdict(&fwd, second_far_seq, TCP_FIN | TCP_ACK),
        SeqVerdict::Invalid,
        "#20075: fail-closed jump defense must immediately re-arm after resync"
    );
    worker_a.note_tcp_seq_scaled(
        &fwd,
        second_far_seq,
        5_000,
        65_535,
        None,
        1_000,
        TCP_ACK,
        65_535,
    );
    assert_eq!(worker_a.tcp_seq_stale_resyncs(), 1);
}

#[test]
fn forward_only_transit_rebind_with_remote_reverse_succeeds_while_plain_refuses_20090() {
    let mut table = SessionTable::new();
    let t0 = 10 * SEC;
    let mut fwd = key_v4();
    fwd.protocol = PROTO_TCP;
    fwd.src_port = 53_001;
    fwd.dst_port = 443;
    let mut meta = metadata();
    meta.policy_id = 1;
    assert!(table.install_with_protocol_with_origin(
        fwd.clone(),
        decision(),
        meta,
        SessionOrigin::SharedPromote,
        t0,
        PROTO_TCP,
        TCP_ACK,
    ));
    let counter = Arc::new(PolicyRuleCounter::with_rule_id("r-20090"));

    // Without remote-reverse permission, standalone `rebind_policy_pair` preserves refusal.
    assert!(!table.rebind_policy_pair(&fwd, 7, 3, Arc::clone(&counter), 1, 10, 2, 20));
    assert!(table.policy_rebind_pair_entries(&fwd).is_none());

    // #20090: when caller verified reverse companion lives in `shared_sessions`,
    // forward-only transit row rebinds cleanly and yields its rebind entry.
    assert!(table.rebind_policy_pair_with_remote_reverse(
        &fwd,
        7,
        3,
        Arc::clone(&counter),
        11,
        110,
        22,
        220,
    ));
    let entries = table
        .policy_rebind_pair_entries_with_remote_reverse(&fwd)
        .expect("#20090: forward-only rebind must return live forward entry");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].key, fwd);
    assert_eq!(entries[0].metadata.policy_id, 7);
    assert_eq!(entries[0].metadata.ingress_zone, 11);
    assert_eq!(entries[0].metadata.egress_zone, 22);

    assert!(table.rebind_zones_pair_with_remote_reverse(&fwd, 12, 120, 23, 230));
    assert_eq!(table.entry_by_key(&fwd).unwrap().metadata.ingress_zone, 12);

    // #20090: reverse-only worker rebinds its local reverse row when NAT inverse
    // and session_id match, and refuses on mismatched forward key or session_id.
    let mut rev_worker = SessionTable::new();
    let rev = reverse_session_key(&fwd, decision().nat);
    let mut rev_meta = metadata();
    rev_meta.is_reverse = true;
    rev_meta.policy_id = 1;
    let rev_install = SessionInstall {
        key: rev.clone(),
        decision: decision(),
        metadata: rev_meta,
        source_nat_static: None,
        origin: SessionOrigin::SharedPromote,
        now_ns: t0,
        protocol: PROTO_TCP,
        tcp_flags: TCP_ACK,
        generation: 1,
        session_id: 0x20090_01,
        tcp_close_class: 0,
        tcp_handshake_state: TcpHandshakeState::Established.to_wire(),
        persistent_lease_hold: None,
        fwd_packets: 1,
        rev_packets: 1,
    };
    rev_worker.upsert_synced_import(rev_install, true, 0, None);
    let mut wrong_fwd = fwd.clone();
    wrong_fwd.src_port = 59_999;
    assert!(
        !rev_worker.rebind_remote_reverse_only(
            &rev,
            &wrong_fwd,
            0x20090_01,
            7,
            3,
            Arc::clone(&counter),
            11,
            110,
            22,
            220,
        ),
        "#20090: mismatched forward NAT inverse must be refused"
    );
    assert!(
        !rev_worker.rebind_remote_reverse_only(
            &rev,
            &fwd,
            0x20090_99,
            7,
            3,
            Arc::clone(&counter),
            11,
            110,
            22,
            220,
        ),
        "#20090: mismatched session_id must be refused"
    );
    assert!(
        rev_worker.rebind_remote_reverse_only(
            &rev,
            &fwd,
            0x20090_01,
            7,
            3,
            Arc::clone(&counter),
            11,
            110,
            22,
            220,
        ),
        "#20090: reverse-only worker must rebind local reverse row on verified match"
    );
    let updated_rev = rev_worker.entry_by_key(&rev).expect("reverse row");
    assert_eq!(updated_rev.metadata.policy_id, 7);
    assert_eq!(updated_rev.metadata.ingress_zone, 22);
    assert_eq!(updated_rev.metadata.egress_zone, 11);
}

#[test]
fn bare_syn_does_not_evict_half_closed_one_fin_tcp_pair_20219() {
    let mut table = SessionTable::new();
    let t0 = 10 * SEC;
    let mut fwd = key_v4();
    fwd.protocol = PROTO_TCP;
    fwd.src_port = 54_001;
    fwd.dst_port = 443;
    let rev = reverse_session_key(&fwd, NatDecision::default());
    assert!(table.install_with_protocol_with_origin(
        fwd.clone(),
        decision(),
        metadata(),
        SessionOrigin::ForwardFlow,
        t0,
        PROTO_TCP,
        TCP_ACK,
    ));
    let mut rev_meta = metadata();
    rev_meta.is_reverse = true;
    assert!(table.install_with_protocol_with_origin(
        rev.clone(),
        decision(),
        rev_meta,
        SessionOrigin::ReverseFlow,
        t0,
        PROTO_TCP,
        TCP_ACK,
    ));

    // One FIN -> half-closed (`TcpCloseClass::Closing`). Peer may still send!
    assert!(table.lookup(&fwd, t0 + SEC, TCP_FIN | TCP_ACK).is_some());
    assert_eq!(
        table.entry_by_key(&fwd).unwrap().tcp_close_class(),
        TcpCloseClass::Closing
    );
    assert!(
        !table.is_closing_tcp_pair_for_syn(&fwd, TCP_SYN),
        "#20219: 1-FIN half-closed pair must NOT be eligible for bare-SYN eviction"
    );
    assert!(
        table.evict_closing_tcp_pair_for_syn(&fwd, TCP_SYN).is_none(),
        "#20219: bare SYN must NOT evict a 1-FIN half-closed TCP pair"
    );
    // Both halves survive and reverse peer data still hits cleanly.
    assert!(table.lookup(&rev, t0 + 2 * SEC, TCP_ACK).is_some());

    // Second FIN -> completed close (`TcpCloseClass::TimeWait`). Now bare SYN reuse succeeds!
    assert!(table.lookup(&rev, t0 + 3 * SEC, TCP_FIN | TCP_ACK).is_some());
    assert_eq!(
        table.entry_by_key(&fwd).unwrap().tcp_close_class(),
        TcpCloseClass::TimeWait
    );
    assert!(table.is_closing_tcp_pair_for_syn(&fwd, TCP_SYN));
    assert!(table.evict_closing_tcp_pair_for_syn(&fwd, TCP_SYN).is_some());
    assert!(table.entry_by_key(&fwd).is_none());
    assert!(table.entry_by_key(&rev).is_none());

    // RST (`TcpCloseClass::Reset`) also permits bare-SYN tuple reuse.
    assert!(table.install_with_protocol_with_origin(
        fwd.clone(),
        decision(),
        metadata(),
        SessionOrigin::ForwardFlow,
        t0 + 4 * SEC,
        PROTO_TCP,
        TCP_ACK,
    ));
    assert!(table.lookup(&fwd, t0 + 5 * SEC, TCP_RST).is_some());
    assert_eq!(
        table.entry_by_key(&fwd).unwrap().tcp_close_class(),
        TcpCloseClass::Reset
    );
    assert!(table.evict_closing_tcp_pair_for_syn(&fwd, TCP_SYN).is_some());
}

#[test]
fn reverse_only_worker_reap_cleans_forward_keyed_node_served_stamp_20220() {
    let mut table = SessionTable::new();
    let t0 = 10 * SEC;
    let mut fwd = key_v4();
    fwd.protocol = PROTO_TCP;
    fwd.src_port = 55_001;
    fwd.dst_port = 443;
    let rev = reverse_session_key(&fwd, NatDecision::default());

    let mut rev_meta = metadata();
    rev_meta.is_reverse = true;
    let install = SessionInstall {
        key: rev.clone(),
        decision: decision(),
        metadata: rev_meta,
        source_nat_static: None,
        origin: SessionOrigin::SharedPromote,
        now_ns: t0,
        protocol: PROTO_TCP,
        tcp_flags: TCP_SYN | TCP_ACK,
        generation: 1,
        session_id: 0x20220_01,
        tcp_close_class: 0,
        tcp_handshake_state: TcpHandshakeState::HandshakePending.to_wire(),
        persistent_lease_hold: None,
        fwd_packets: 1,
        rev_packets: 1,
    };
    table.upsert_synced_import(install, true, 0, None);
    assert!(table.entry_by_key(&fwd).is_none());
    assert!(table.entry_by_key(&rev).is_some());
    // Reverse-only worker serves a packet on `rev` so `serves_handshake_relay()` is true.
    assert!(table.lookup(&rev, t0 + 500_000_000, TCP_ACK).is_some());

    // Apply `Completed` handshake relay on reverse-only worker: writes forward-keyed stamp.
    let applied = table.apply_handshake_relay(
        &HandshakeRelay {
            forward_key: fwd.clone(),
            reverse_key: rev.clone(),
            session_id: 0x20220_01,
            stage: HandshakeRelayStage::Completed,
            target_worker: None,
            synack_ack: None,
            server_ack_end: None,
            close_bits: 0,
            emit_ha_update: false,
        },
        t0 + SEC,
    );
    assert!(applied);
    assert!(
        table.node_served_stamps.contains_key(&fwd),
        "premise: Completed relay wrote forward-keyed node_served_stamps entry"
    );

    // Reap / delete the reverse row -> forward-keyed stamp MUST be cleaned up!
    table.delete(&rev);
    assert!(
        !table.node_served_stamps.contains_key(&fwd),
        "#20220: removing reverse row on reverse-only worker must erase forward-keyed node_served_stamps"
    );
    assert!(table.node_served_stamps.is_empty());
}

#[test]
fn split_rg_fabric_redirect_never_writes_sibling_counters_and_peer_delete_clears_registry_20295() {
    let registry = Arc::new(SessionCounterRegistry::default());
    let mut non_owner = SessionTable::new();
    non_owner.set_shared_counter_registry(Arc::clone(&registry));

    let t0 = 10 * SEC;
    let mut fwd = key_v4();
    fwd.protocol = PROTO_TCP;
    fwd.src_port = 56_001;
    fwd.dst_port = 443;

    // 1. Non-owner SyncImport row with `FabricRedirect` disposition must NEVER
    //    register or accumulate sibling counters (owner counts those wire packets).
    let mut fab_dec = decision();
    fab_dec.resolution.disposition = ForwardingDisposition::FabricRedirect;
    let fab_install = SessionInstall {
        key: fwd.clone(),
        decision: fab_dec,
        metadata: metadata(),
        source_nat_static: None,
        origin: SessionOrigin::SyncImport,
        now_ns: t0,
        protocol: PROTO_TCP,
        tcp_flags: TCP_ACK,
        generation: 1,
        session_id: 0x20295_01,
        tcp_close_class: 0,
        tcp_handshake_state: TcpHandshakeState::Established.to_wire(),
        persistent_lease_hold: None,
        fwd_packets: 10,
        rev_packets: 5,
    };
    non_owner.upsert_synced_import(fab_install, true, 0, None);
    let _ = non_owner.account_packet_at(&fwd, 1_200, 0, TCP_ACK, t0 + SEC);
    let _ = non_owner.account_packet_at(&fwd, 1_200, 0, TCP_ACK, t0 + 2 * SEC);
    assert_eq!(
        registry.active_incarnation_count(),
        0,
        "#20295: FabricRedirect packets on non-owner must NEVER enter sibling counter registry"
    );
    let harvested = registry.harvest_and_remove(&fwd, 0x20295_01, 0, None);
    assert_eq!(harvested.counters.fwd_packets, 0);
    assert_eq!(harvested.counters.fwd_bytes, 0);

    // 2. Peer-driven final delete (`RemovalKind::PeerSync`) must remove any
    //    retired-only incarnation so zero residual registry entries survive peer delete.
    let mut fwd2 = key_v4();
    fwd2.protocol = PROTO_TCP;
    fwd2.src_port = 56_002;
    fwd2.dst_port = 443;
    let local_install = SessionInstall {
        key: fwd2.clone(),
        decision: decision(), // ForwardCandidate
        metadata: metadata(),
        source_nat_static: None,
        origin: SessionOrigin::SyncImport,
        now_ns: t0,
        protocol: PROTO_TCP,
        tcp_flags: TCP_ACK,
        generation: 1,
        session_id: 0x20295_02,
        tcp_close_class: 0,
        tcp_handshake_state: TcpHandshakeState::Established.to_wire(),
        persistent_lease_hold: None,
        fwd_packets: 1,
        rev_packets: 1,
    };
    non_owner.upsert_synced_import(local_install.clone(), true, 0, None);
    let _ = non_owner.account_packet_at(&fwd2, 500, 0, TCP_ACK, t0 + SEC);
    assert_eq!(registry.active_incarnation_count(), 1);
    // Simulate a same-incarnation re-import replacing the row (retiring its slot),
    // followed by a peer-driven final delete (`delete` -> RemovalKind::PeerSync).
    let mut reimport = local_install;
    reimport.generation = 2;
    non_owner.upsert_synced_import(reimport, true, 0, None);
    non_owner.delete(&fwd2);
    assert_eq!(
        registry.active_incarnation_count(),
        0,
        "#20295: peer-driven delete must leave zero residual entries in sibling counter registry"
    );
}

#[test]
fn split_rss_reverse_traffic_never_authorizes_forward_resync_and_bidirectional_return_resyncs_both_20075() {
    let counters = Arc::new(SessionCounterRegistry::default());
    let mut worker_a = SessionTable::new();
    let mut worker_b = SessionTable::new();
    worker_a.set_session_id_namespace(0, 1);
    worker_b.set_session_id_namespace(1, 1);
    worker_a.set_shared_counter_registry(Arc::clone(&counters));
    worker_b.set_shared_counter_registry(Arc::clone(&counters));

    let t0 = 10 * SEC;
    let mut fwd = key_v4();
    fwd.protocol = PROTO_TCP;
    fwd.src_port = 52_200;
    fwd.dst_port = 443;
    let rev = reverse_session_key(&fwd, NatDecision::default());

    assert!(worker_a.install_with_protocol_with_origin(
        fwd.clone(),
        decision(),
        metadata(),
        SessionOrigin::ForwardFlow,
        t0,
        PROTO_TCP,
        TCP_ACK,
    ));
    let sid = worker_a.session_id_for(&fwd);
    let mut rev_meta = metadata();
    rev_meta.is_reverse = true;
    worker_a.upsert_synced_import(
        SessionInstall {
            key: rev.clone(),
            decision: decision(),
            metadata: rev_meta.clone(),
            source_nat_static: None,
            origin: SessionOrigin::ReverseFlow,
            now_ns: t0,
            protocol: PROTO_TCP,
            tcp_flags: TCP_ACK,
            generation: 1,
            session_id: sid,
            tcp_close_class: 0,
            tcp_handshake_state: TcpHandshakeState::Established.to_wire(),
            persistent_lease_hold: None,
            fwd_packets: 1,
            rev_packets: 1,
        },
        true,
        0,
        None,
    );
    assert_eq!(worker_a.entry_by_key(&rev).expect("rev").session_id, sid);
    worker_a.note_tcp_seq_scaled(&fwd, 1_000, 5_000, 65_535, None, 1_000, TCP_ACK, 65_535);
    worker_a.note_tcp_seq_scaled(&rev, 5_000, 2_000, 65_535, None, 1_000, TCP_ACK, 65_535);
    assert_eq!(worker_a.tcp_seq_stale_resyncs(), 0);

    // 1. Normal split-RSS: Worker B holds ONLY the reverse replica and serves
    //    50 reverse packets (`rev_packets == 50`, `fwd_packets == 0`).
    worker_b.upsert_synced_import(
        SessionInstall {
            key: rev.clone(),
            decision: decision(),
            metadata: rev_meta,
            source_nat_static: None,
            origin: SessionOrigin::SharedPromote,
            now_ns: t0 + SEC,
            protocol: PROTO_TCP,
            tcp_flags: TCP_ACK,
            generation: 1,
            session_id: sid,
            tcp_close_class: 0,
            tcp_handshake_state: TcpHandshakeState::Established.to_wire(),
            persistent_lease_hold: None,
            fwd_packets: 1,
            rev_packets: 1,
        },
        true,
        0,
        None,
    );
    for i in 0..50u64 {
        let _ = worker_b.account_packet_at(&rev, 1_400, 0, TCP_ACK, t0 + 2 * SEC + i);
    }

    // Security check: Worker B's reverse traffic MUST NEVER authorize a blind
    // out-of-window forward segment (slow path OR flow-cache hit) OR blind
    // forward FIN on Worker A!
    let far_fwd_seq = 1_000u32.wrapping_add(200 * 1024 * 1024);
    assert_eq!(
        worker_a.tcp_closing_seq_verdict(&fwd, far_fwd_seq, TCP_FIN | TCP_ACK),
        SeqVerdict::Invalid,
        "#20075: split-RSS reverse traffic on Worker B must NEVER authorize blind forward FIN on Worker A"
    );
    worker_a.note_tcp_seq_scaled(&fwd, far_fwd_seq, 5_000, 65_535, None, 1_000, TCP_ACK, 65_535);
    let mut ack_prov = || Some(5_000u32);
    let mut ack_cache = None;
    let mut wire_canon = None;
    let _ = worker_a.probe_hit_inner(
        &fwd,
        PROBE_ANY_INCARNATION,
        t0 + 3 * SEC,
        1_040,
        TCP_ACK,
        1_000,
        0,
        false,
        &mut ack_prov,
        &mut ack_cache,
        false,
        Some(TcpHitSeq {
            seq: far_fwd_seq,
            ack: 5_000,
            window: 65_535,
            max_window: 65_535,
        }),
        &mut wire_canon,
        None,
    );
    assert_eq!(
        worker_a.tcp_seq_stale_resyncs(),
        0,
        "#20075: split-RSS reverse traffic on Worker B must NEVER authorize forward resync on Worker A"
    );

    // 2. Now forward ALSO migrates to Worker B (`fwd_packets > 0`) and BOTH
    //    directions return to Worker A!
    let mut b_fwd_meta = metadata();
    b_fwd_meta.is_reverse = false;
    worker_b.upsert_synced_import(
        SessionInstall {
            key: fwd.clone(),
            decision: decision(),
            metadata: b_fwd_meta,
            source_nat_static: None,
            origin: SessionOrigin::SharedPromote,
            now_ns: t0 + 4 * SEC,
            protocol: PROTO_TCP,
            tcp_flags: TCP_ACK,
            generation: 1,
            session_id: sid,
            tcp_close_class: 0,
            tcp_handshake_state: TcpHandshakeState::Established.to_wire(),
            persistent_lease_hold: None,
            fwd_packets: 1,
            rev_packets: 1,
        },
        true,
        0,
        None,
    );
    let _ = worker_b.account_packet_at(&fwd, 1_400, 0, TCP_ACK, t0 + 5 * SEC);

    // 2a. Established flow-cache hit (`probe_hit_inner`) on Worker A for forward
    //     resyncs the stale tracker on the cold refusal path AND re-anchors the
    //     reverse companion (whose own directional rev_packets also advanced!).
    let far_rev_seq = 5_000u32.wrapping_add(180 * 1024 * 1024);
    let mut ack_prov2 = || Some(far_rev_seq);
    let mut ack_cache2 = None;
    let mut wire_canon2 = None;
    let verdict = worker_a.probe_hit_inner(
        &fwd,
        PROBE_ANY_INCARNATION,
        t0 + 6 * SEC,
        1_040,
        TCP_ACK,
        1_000,
        0,
        false,
        &mut ack_prov2,
        &mut ack_cache2,
        false,
        Some(TcpHitSeq {
            seq: far_fwd_seq,
            ack: far_rev_seq,
            window: 65_535,
            max_window: 65_535,
        }),
        &mut wire_canon2,
        None,
    );
    assert!(matches!(verdict, ProbeHitVerdict::Live));
    assert_eq!(
        worker_a.tcp_seq_stale_resyncs(),
        1,
        "#20075: established flow-cache hit must resync stale tracker after forward sibling advance"
    );
    assert_eq!(
        worker_a.tcp_closing_seq_verdict(&fwd, far_fwd_seq.wrapping_add(1_000), TCP_FIN | TCP_ACK),
        SeqVerdict::Valid,
        "#20075: forward FIN after flow-cache resync must validate as Valid"
    );
    // 2b. Returning reverse direction on Worker A is NOT locked out: reverse
    //     FIN at `far_rev_seq` is accepted cleanly (`Unknown` before first rev
    //     data packet, then `Valid` after rev data packet re-anchors it)!
    assert_eq!(
        worker_a.tcp_closing_seq_verdict(&rev, far_rev_seq, TCP_FIN | TCP_ACK),
        SeqVerdict::Unknown,
        "#20075: returning reverse FIN after bidirectional bounce must not be locked out as Invalid"
    );
    worker_a.note_tcp_seq_scaled(
        &rev,
        far_rev_seq,
        far_fwd_seq.wrapping_add(1_000),
        65_535,
        None,
        500,
        TCP_ACK,
        65_535,
    );
    assert_eq!(
        worker_a.tcp_closing_seq_verdict(&rev, far_rev_seq.wrapping_add(500), TCP_FIN | TCP_ACK),
        SeqVerdict::Valid,
        "#20075: reverse FIN after reverse re-anchor must validate as Valid"
    );
}

#[test]
fn cache_hit_ack_jump_never_triggers_sibling_resync_probe() {
    let counters = Arc::new(SessionCounterRegistry::default());
    let mut worker_a = SessionTable::new();
    let mut worker_b = SessionTable::new();
    worker_a.set_session_id_namespace(0, 1);
    worker_b.set_session_id_namespace(1, 1);
    worker_a.set_shared_counter_registry(Arc::clone(&counters));
    worker_b.set_shared_counter_registry(Arc::clone(&counters));

    let t0 = 10 * SEC;
    let mut fwd = key_v4();
    fwd.protocol = PROTO_TCP;
    fwd.src_port = 54_100;
    fwd.dst_port = 443;

    // Install an unrelated active sibling session on worker_b so
    // `registry.has_any()` is true (matching multi-worker production nodes).
    let mut other = key_v4();
    other.protocol = PROTO_TCP;
    other.src_port = 54_101;
    other.dst_port = 443;
    worker_b.upsert_synced_import(
        SessionInstall {
            key: other.clone(),
            decision: decision(),
            metadata: metadata(),
            source_nat_static: None,
            origin: SessionOrigin::SharedPromote,
            now_ns: t0,
            protocol: PROTO_TCP,
            tcp_flags: TCP_ACK,
            generation: 1,
            session_id: 99_999,
            tcp_close_class: 0,
            tcp_handshake_state: TcpHandshakeState::Established.to_wire(),
            persistent_lease_hold: None,
            fwd_packets: 1,
            rev_packets: 0,
        },
        true,
        0,
        None,
    );
    let _ = worker_b.account_packet_at(&other, 1_400, 0, TCP_ACK, t0 + 1);
    assert!(counters.has_any());

    assert!(worker_a.install_with_protocol_with_origin(
        fwd.clone(),
        decision(),
        metadata(),
        SessionOrigin::ForwardFlow,
        t0,
        PROTO_TCP,
        TCP_SYN,
    ));
    let sid = worker_a.session_id_for(&fwd);
    let rev = reverse_session_key(&fwd, NatDecision::default());
    let mut rev_meta = metadata();
    rev_meta.is_reverse = true;
    worker_a.upsert_synced_import(
        SessionInstall {
            key: rev.clone(),
            decision: decision(),
            metadata: rev_meta.clone(),
            source_nat_static: None,
            origin: SessionOrigin::ReverseFlow,
            now_ns: t0,
            protocol: PROTO_TCP,
            tcp_flags: TCP_SYN,
            generation: 1,
            session_id: sid,
            tcp_close_class: 0,
            tcp_handshake_state: TcpHandshakeState::Opening.to_wire(),
            persistent_lease_hold: None,
            fwd_packets: 0,
            rev_packets: 0,
        },
        true,
        0,
        None,
    );
    worker_a.seed_tcp_isn(&fwd, 999, 0, TCP_SYN);
    assert!(worker_a
        .lookup_with_origin_with_ack(&rev, t0 + 1_000, TCP_SYN | TCP_ACK, 0, Some(1_000))
        .is_some());
    worker_a.note_tcp_seq_scaled(&rev, 4_999, 1_000, 65_535, None, 0, TCP_SYN | TCP_ACK, 65_535);
    assert!(worker_a
        .lookup_with_origin_with_ack(&fwd, t0 + 2_000, TCP_ACK, 0, Some(5_000))
        .is_some());
    // Anchor both halves (`!tcp_ws_negotiated`, `max_jump == 131_070`).
    worker_a.note_tcp_seq_scaled(&fwd, 1_000, 5_000, 65_535, None, 1_000, TCP_ACK, 65_535);
    worker_a.note_tcp_seq_scaled(&rev, 5_000, 2_000, 65_535, None, 0, TCP_ACK, 65_535);
    assert!(!worker_a.entry_by_key(&rev).expect("rev").tcp_ws_negotiated);
    assert_eq!(counters.sibling_packet_probes(), 0);

    // (a) Split-RSS steady-state bare-ACK >128 KiB jump on an un-bounced flow:
    //     1,000 consecutive flow-cache hits must trigger AT MOST 1 initial cold
    //     probe and ZERO subsequent shard-mutex probes via `resync_neg_gen_by_handle`,
    //     while never freezing `rev.tcp_rcv_nxt`.
    let far_ack_1 = 2_000u32.wrapping_add(300_000);
    let mut rev_seq = 5_000u32;
    for i in 0..1_000u64 {
        let mut ack_prov = || Some(far_ack_1);
        let mut ack_cache = None;
        let mut wire_canon = None;
        let verdict = worker_a.probe_hit_inner(
            &rev,
            PROBE_ANY_INCARNATION,
            t0 + SEC + i * 1_000,
            64,
            TCP_ACK,
            0,
            0,
            false,
            &mut ack_prov,
            &mut ack_cache,
            false,
            Some(TcpHitSeq {
                seq: rev_seq,
                ack: far_ack_1,
                window: 65_535,
                max_window: 65_535,
            }),
            &mut wire_canon,
            None,
        );
        assert!(matches!(verdict, ProbeHitVerdict::Live));
    }
    assert_eq!(
        counters.sibling_packet_probes(),
        1,
        "steady-state split-RSS >128 KiB ACK jumps must trigger at most 1 cold probe and 0 mutex probes across 1000 packets"
    );
    assert_eq!(worker_a.tcp_seq_stale_resyncs(), 0);

    // (b) Genuine bare-ACK cross-worker bounce (#20075): Worker B now serves
    //     reverse packets for this same incarnation (bumping `ShardDirGen` for
    //     `rev`). When the bare ACK returns to Worker A carrying an advanced ACK
    //     watermark, `probe_hit_inner` MUST resync `rev.tcp_ack_high` immediately
    //     so a subsequent forward RST validates as `SeqVerdict::Valid`!
    worker_b.upsert_synced_import(
        SessionInstall {
            key: rev.clone(),
            decision: decision(),
            metadata: rev_meta,
            source_nat_static: None,
            origin: SessionOrigin::SharedPromote,
            now_ns: t0 + 2 * SEC,
            protocol: PROTO_TCP,
            tcp_flags: TCP_ACK,
            generation: 1,
            session_id: sid,
            tcp_close_class: 0,
            tcp_handshake_state: TcpHandshakeState::Established.to_wire(),
            persistent_lease_hold: None,
            fwd_packets: 0,
            rev_packets: 1,
        },
        true,
        0,
        None,
    );
    let _ = worker_b.account_packet_at(&rev, 64, 0, TCP_ACK, t0 + 2 * SEC);

    // Advance `fwd.tcp_rcv_nxt` to `far_ack_2` (modeling the client uploading
    // 10 MiB through Worker A while server ACKs ran on Worker B). Before the
    // returning bare-ACK resyncs `rev.tcp_ack_high`, an RST at `far_ack_2` is
    // rejected as `Invalid`; once `probe_hit_inner` resyncs `rev.tcp_ack_high`,
    // the exact same RST validates as `SeqVerdict::Valid`!
    let far_ack_2 = 2_000u32.wrapping_add(10 * 1024 * 1024);
    worker_a
        .entry_by_key_mut(&fwd)
        .expect("fwd")
        .tcp_rcv_nxt = far_ack_2;
    assert_eq!(
        worker_a.tcp_closing_seq_verdict(&fwd, far_ack_2, TCP_RST),
        SeqVerdict::Invalid,
        "precondition: stale rev.tcp_ack_high rejects RST at far_ack_2 before bare-ACK resync"
    );

    let mut ack_prov = || Some(far_ack_2);
    let mut ack_cache = None;
    let mut wire_canon = None;
    let verdict = worker_a.probe_hit_inner(
        &rev,
        PROBE_ANY_INCARNATION,
        t0 + 2 * SEC,
        64,
        TCP_ACK,
        0,
        0,
        false,
        &mut ack_prov,
        &mut ack_cache,
        false,
        Some(TcpHitSeq {
            seq: rev_seq,
            ack: far_ack_2,
            window: 65_535,
            max_window: 65_535,
        }),
        &mut wire_canon,
        None,
    );
    assert!(matches!(verdict, ProbeHitVerdict::Live));
    assert_eq!(
        worker_a.tcp_seq_stale_resyncs(),
        1,
        "#20075: genuine bare-ACK cross-worker bounce must resync rev.tcp_ack_high"
    );
    assert_eq!(
        worker_a.entry_by_key(&rev).expect("rev").tcp_ack_high,
        far_ack_2
    );
    assert_eq!(
        worker_a.tcp_closing_seq_verdict(&fwd, far_ack_2, TCP_RST),
        SeqVerdict::Valid,
        "#20075: RST at post-bounce rev.tcp_ack_high must validate as Valid"
    );
    rev_seq = rev_seq.wrapping_add(1);
    let _ = rev_seq;
}

#[test]
fn blind_seq_flood_skips_mutex_via_shard_dir_gen_and_cooldown() {
    assert_eq!(
        sibling_counters::shard_dir_gen_layout_for_test(),
        (64, 64),
        "ShardDirGen must occupy exactly one 64-byte cache line"
    );

    let counters = Arc::new(SessionCounterRegistry::default());
    let mut worker_a = SessionTable::new();
    let mut worker_b = SessionTable::new();
    worker_a.set_session_id_namespace(0, 1);
    worker_b.set_session_id_namespace(1, 1);
    worker_a.set_shared_counter_registry(Arc::clone(&counters));
    worker_b.set_shared_counter_registry(Arc::clone(&counters));

    let t0 = 10 * SEC;
    let mut fwd = key_v4();
    fwd.protocol = PROTO_TCP;
    fwd.src_port = 54_200;
    fwd.dst_port = 443;
    let rev = reverse_session_key(&fwd, NatDecision::default());

    assert!(worker_a.install_with_protocol_with_origin(
        fwd.clone(),
        decision(),
        metadata(),
        SessionOrigin::ForwardFlow,
        t0,
        PROTO_TCP,
        TCP_ACK,
    ));
    let sid = worker_a.session_id_for(&fwd);
    worker_a.note_tcp_seq_scaled(&fwd, 1_000, 5_000, 65_535, None, 1_000, TCP_ACK, 65_535);

    // Worker B holds only reverse (split-RSS), so registry.has_any() is true
    // and rev_packets > 0 while fwd_packets == 0.
    let mut rev_meta = metadata();
    rev_meta.is_reverse = true;
    worker_b.upsert_synced_import(
        SessionInstall {
            key: rev.clone(),
            decision: decision(),
            metadata: rev_meta,
            source_nat_static: None,
            origin: SessionOrigin::SharedPromote,
            now_ns: t0 + SEC,
            protocol: PROTO_TCP,
            tcp_flags: TCP_ACK,
            generation: 1,
            session_id: sid,
            tcp_close_class: 0,
            tcp_handshake_state: TcpHandshakeState::Established.to_wire(),
            persistent_lease_hold: None,
            fwd_packets: 0,
            rev_packets: 1,
        },
        true,
        0,
        None,
    );
    let _ = worker_b.account_packet_at(&rev, 1_400, 0, TCP_ACK, t0 + 2 * SEC);

    // 1. 50 blind out-of-window forward packets must acquire the shard mutex at most ONCE.
    let far_seq_1 = 1_000u32.wrapping_add(200 * 1024 * 1024);
    let t_flood = t0 + 3 * SEC;
    for i in 0..50u64 {
        let mut ack_prov = || Some(5_000u32);
        let mut ack_cache = None;
        let mut wire_canon = None;
        let _ = worker_a.probe_hit_inner(
            &fwd,
            PROBE_ANY_INCARNATION,
            t_flood + i * 1_000,
            1_040,
            TCP_ACK,
            1_000,
            0,
            false,
            &mut ack_prov,
            &mut ack_cache,
            false,
            Some(TcpHitSeq {
                seq: far_seq_1,
                ack: 5_000,
                window: 65_535,
                max_window: 65_535,
            }),
            &mut wire_canon,
            None,
        );
    }
    assert_eq!(
        counters.sibling_packet_probes(),
        1,
        "blind out-of-window flood must skip shard mutex after first zero-packet probe"
    );
    assert_eq!(worker_a.tcp_seq_stale_resyncs(), 0);

    // 2. Worker B serves forward packet #1 -> `dir_generation(sid, false)`
    //    advances on packet #1 and stays strictly unchanged on packets #2..20
    //    (zero steady-state atomic traffic). Worker A resyncs IMMEDIATELY even
    //    at the exact same timestamp (zero false-negative cooldown!).
    let gen_before_fwd = counters.dir_generation(sid, false);
    worker_b.upsert_synced_import(
        SessionInstall {
            key: fwd.clone(),
            decision: decision(),
            metadata: metadata(),
            source_nat_static: None,
            origin: SessionOrigin::SharedPromote,
            now_ns: t_flood,
            protocol: PROTO_TCP,
            tcp_flags: TCP_ACK,
            generation: 1,
            session_id: sid,
            tcp_close_class: 0,
            tcp_handshake_state: TcpHandshakeState::Established.to_wire(),
            persistent_lease_hold: None,
            fwd_packets: 1,
            rev_packets: 0,
        },
        true,
        0,
        None,
    );
    let _ = worker_b.account_packet_at(&fwd, 1_400, 0, TCP_ACK, t_flood);
    let gen_after_p1 = counters.dir_generation(sid, false);
    assert_eq!(
        gen_after_p1,
        gen_before_fwd + 1,
        "ShardDirGen must advance exactly once on sibling packet #1"
    );
    for i in 2..=20u64 {
        let _ = worker_b.account_packet_at(&fwd, 1_400, 0, TCP_ACK, t_flood + i);
    }
    assert_eq!(
        counters.dir_generation(sid, false),
        gen_after_p1,
        "ShardDirGen must stay strictly unchanged on steady-state sibling packets #2..N"
    );

    let mut ack_prov = || Some(5_000u32);
    let mut ack_cache = None;
    let mut wire_canon = None;
    let verdict = worker_a.probe_hit_inner(
        &fwd,
        PROBE_ANY_INCARNATION,
        t_flood,
        1_040,
        TCP_ACK,
        1_000,
        0,
        false,
        &mut ack_prov,
        &mut ack_cache,
        false,
        Some(TcpHitSeq {
            seq: far_seq_1,
            ack: 5_000,
            window: 65_535,
            max_window: 65_535,
        }),
        &mut wire_canon,
        None,
    );
    assert!(matches!(verdict, ProbeHitVerdict::Live));
    assert_eq!(
        worker_a.tcp_seq_stale_resyncs(),
        1,
        "sibling first forward packet must immediately invalidate zero-packet negative cache"
    );

    // 3. After resync (prev > 0), a second blind flood within <2 ms is throttled
    //    by the 2 ms negative-probe cooldown to a single shard mutex probe; a
    //    slow-path `now_ns == 0` call preserves the non-zero `failed_at_ns`.
    let probes_before_second_flood = counters.sibling_packet_probes();
    let far_seq_2 = far_seq_1.wrapping_add(200 * 1024 * 1024);
    for i in 0..25u64 {
        let mut ack_prov = || Some(5_000u32);
        let mut ack_cache = None;
        let mut wire_canon = None;
        let _ = worker_a.probe_hit_inner(
            &fwd,
            PROBE_ANY_INCARNATION,
            t_flood + 100_000 + i * 1_000,
            1_040,
            TCP_ACK,
            1_000,
            0,
            false,
            &mut ack_prov,
            &mut ack_cache,
            false,
            Some(TcpHitSeq {
                seq: far_seq_2,
                ack: 5_000,
                window: 65_535,
                max_window: 65_535,
            }),
            &mut wire_canon,
            None,
        );
    }
    assert_eq!(
        counters.sibling_packet_probes(),
        probes_before_second_flood + 1,
        "2 ms negative-probe cooldown must suppress repeated mutex probes on already-resynced flow"
    );
    // Slow-path call (`now_ns == 0`) probes once but preserves `failed_at_ns`.
    worker_a.note_tcp_seq_scaled(&fwd, far_seq_2, 5_000, 65_535, None, 1_000, TCP_ACK, 65_535);
    let probes_after_slow = counters.sibling_packet_probes();
    assert_eq!(probes_after_slow, probes_before_second_flood + 2);
    for i in 0..25u64 {
        let mut ack_prov = || Some(5_000u32);
        let mut ack_cache = None;
        let mut wire_canon = None;
        let _ = worker_a.probe_hit_inner(
            &fwd,
            PROBE_ANY_INCARNATION,
            t_flood + 500_000 + i * 1_000,
            1_040,
            TCP_ACK,
            1_000,
            0,
            false,
            &mut ack_prov,
            &mut ack_cache,
            false,
            Some(TcpHitSeq {
                seq: far_seq_2,
                ack: 5_000,
                window: 65_535,
                max_window: 65_535,
            }),
            &mut wire_canon,
            None,
        );
    }
    assert_eq!(
        counters.sibling_packet_probes(),
        probes_after_slow,
        "slow-path now_ns==0 probe must preserve failed_at_ns so 2 ms fast-path cooldown stays armed"
    );
    assert_eq!(worker_a.tcp_seq_stale_resyncs(), 1);

    // 4. After 3 ms (>= 2 ms cooldown) and another sibling forward packet, resync succeeds again.
    let t_after_cooldown = t_flood + 3_100_000;
    let _ = worker_b.account_packet_at(&fwd, 1_400, 0, TCP_ACK, t_after_cooldown);
    let mut ack_prov = || Some(5_000u32);
    let mut ack_cache = None;
    let mut wire_canon = None;
    let verdict = worker_a.probe_hit_inner(
        &fwd,
        PROBE_ANY_INCARNATION,
        t_after_cooldown,
        1_040,
        TCP_ACK,
        1_000,
        0,
        false,
        &mut ack_prov,
        &mut ack_cache,
        false,
        Some(TcpHitSeq {
            seq: far_seq_2,
            ack: 5_000,
            window: 65_535,
            max_window: 65_535,
        }),
        &mut wire_canon,
        None,
    );
    assert!(matches!(verdict, ProbeHitVerdict::Live));
    assert_eq!(
        worker_a.tcp_seq_stale_resyncs(),
        2,
        "post-cooldown sibling forward advance must authorize second resync"
    );
}
