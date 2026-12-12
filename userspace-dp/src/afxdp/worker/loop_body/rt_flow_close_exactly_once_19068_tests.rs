//! #19068: RT_FLOW `SESSION_CLOSE` exactly-once regression suite
//! (RT_FLOW-only; zero HA delete authority regressions).

use super::*;

fn count_rt_flow_closes_for_id(
    rx: &std::sync::mpsc::Receiver<crate::event_stream::codec::EventFrame>,
    frames: &mut Vec<crate::event_stream::codec::EventFrame>,
    session_id: u64,
) -> usize {
    while let Ok(frame) = rx.try_recv() {
        frames.push(frame);
    }
    let at = crate::event_stream::codec::FRAME_HEADER_SIZE + 152;
    frames
        .iter()
        .map(|frame| frame.as_bytes())
        .filter(|bytes| {
            bytes.len() >= at + 8
                && bytes[4] == crate::event_stream::codec::MSG_SESSION_CLOSE_RT_FLOW
                && u64::from_le_bytes(bytes[at..at + 8].try_into().expect("8 bytes")) == session_id
        })
        .count()
}

fn count_ha_closes_for_key(
    rx: &std::sync::mpsc::Receiver<crate::event_stream::codec::EventFrame>,
    frames: &mut Vec<crate::event_stream::codec::EventFrame>,
    key: &SessionKey,
) -> usize {
    while let Ok(frame) = rx.try_recv() {
        frames.push(frame);
    }
    let header = crate::event_stream::codec::FRAME_HEADER_SIZE;
    frames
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

fn rt_flow_close_payloads_for_id(
    frames: &[crate::event_stream::codec::EventFrame],
    session_id: u64,
) -> Vec<&[u8]> {
    let header = crate::event_stream::codec::FRAME_HEADER_SIZE;
    let at = header + 152;
    frames
        .iter()
        .map(|frame| frame.as_bytes())
        .filter(|bytes| {
            bytes.len() >= at + 8
                && bytes[4] == crate::event_stream::codec::MSG_SESSION_CLOSE_RT_FLOW
                && u64::from_le_bytes(bytes[at..at + 8].try_into().expect("8 bytes")) == session_id
        })
        .collect()
}

fn make_coordinator_with_event_stream(
    now_ns: u64,
) -> (
    crate::afxdp::Coordinator,
    crate::event_stream::EventStreamWorkerHandle,
    std::sync::mpsc::Receiver<crate::event_stream::codec::EventFrame>,
) {
    let mut coord = crate::afxdp::Coordinator::new();
    coord.set_forwarding_for_test(fence_forwarding_state());
    let watchdog_ts = (now_ns / SEC).saturating_add(600);
    coord
        .update_ha_state(&[
            crate::HAGroupStatus {
                rg_id: 1,
                active: true,
                watchdog_timestamp: watchdog_ts,
                ..crate::HAGroupStatus::default()
            },
            crate::HAGroupStatus {
                rg_id: 2,
                active: true,
                watchdog_timestamp: watchdog_ts,
                ..crate::HAGroupStatus::default()
            },
        ])
        .expect("update_ha_state");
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
    coord
        .event_stream_handle
        .store(Some(Arc::new(event_handle.clone())));
    (coord, event_handle, event_rx)
}

fn make_unmaterialized_shared_udp_row(
    src_port: u16,
    session_id: u64,
    now_ns: u64,
) -> SyncedSessionEntry {
    let mut key = udp_v4_key();
    key.src_port = src_port;
    let mut metadata = test_metadata();
    metadata.owner_rg_id = 1;
    metadata.log_session_close = true;
    metadata.inactivity_timeout_ns = Some(60 * SEC);
    SyncedSessionEntry {
        created_ns: now_ns.saturating_sub(120 * SEC),
        last_activity_ns: now_ns.saturating_sub(120 * SEC),
        first_held_ns: 0,
        expires_after_ns: 60 * SEC,
        seen_rg_epoch: 0,
        materialized_workers: 0,
        sibling_last_seen_ns: 0,
        last_served_ns: 0,
        key,
        decision: SessionDecision {
            resolution: test_resolution(),
            nat: crate::nat::NatDecision::default(),
            install_table_domain: 0,
            install_table_check: 0,
        },
        metadata,
        source_nat_static: None,
        leak_incarnation: 0,
        origin: SessionOrigin::SyncImport,
        protocol: PROTO_UDP,
        tcp_flags: 0,
        generation: 1,
        session_id,
        tcp_close_class: 0,
        tcp_handshake_state: 0,
        rev_packets: 1,
        fwd_packets: 1,
        pptp_call_ids: 0,
        persistent_lease_hold: None,
    }
}

/// #19068: when all 3 workers concurrently expire their restored `SharedPromote`
/// copies in the same round (before sibling delete commands arrive), every
/// worker still flushes its HA Close delta unchanged (zero HA authority change),
/// while `RtFlowCloseClaims` guarantees exactly 1 `RT_FLOW SESSION_CLOSE`.
#[test]
fn multi_worker_concurrent_shared_promote_expiry_emits_single_rt_flow_close_19068() {
    let mut f = Fixture::with_key(0, udp_v4_key());
    let t0 = f.t0;
    f.activate(t0);
    let id = f.row.session_id;
    let horizon = f.idle_close_horizon();
    f.rounds(t0, horizon);
    let ha = f.ha_closes();
    let rt = f.rt_flow_closes(id);
    assert_eq!(
        ha, WORKERS,
        "FIXTURE: all {WORKERS} workers expired concurrently and HA delivery must stay unchanged (got {ha})"
    );
    assert_eq!(
        rt, 1,
        "#19068: concurrent multi-worker SharedPromote expiry must emit exactly 1 RT_FLOW Close (got {rt})"
    );
    assert!(!f.shared_present(), "shared row retired");
    for w in 0..WORKERS {
        assert!(!f.has_row(w), "worker {w}'s copy retired");
    }
}

/// #19068 (G1-lite): forward resume over an expired (unheld) forward
/// `SharedPromote` copy emits `Close(A)` before `Open(B)`, harvests `#19318`
/// sibling counters into `Close(A)`'s RT_FLOW payload (exact fwd/rev packets
/// and bytes), sends 0 HA Close for superseded `A`, and leaves `B` live.
#[test]
fn forward_resume_over_expired_unheld_shared_promote_harvests_counters_and_closes_once_19068() {
    let mut f = Fixture::with_key(0, udp_v4_key());
    // Zero pre-seeded packet counts BEFORE activation so harvested counts
    // strictly prove W0's forward packet + W2's sibling reverse packet.
    f.row.fwd_packets = 0;
    f.row.rev_packets = 0;
    f.shared_sessions.with_entry_mut(&f.row.key, |opt| {
        if let Some(entry) = opt {
            entry.fwd_packets = 0;
            entry.rev_packets = 0;
        }
    });
    for w in 0..WORKERS {
        f.workers[w]
            .table
            .set_shared_counter_registry(Arc::clone(&f.indexes.session_counters));
    }
    let t0 = f.t0;
    f.activate(t0);
    let key = f.row.key.clone();
    let id_a = f.row.session_id;
    let window = f.window_ns();

    // Serve 1 forward packet (64 B) on W0 and 1 reverse packet (64 B) on W2 so
    // W2 registers a live sibling counter slot in `#19318` `SessionCounterRegistry`.
    // Keep W2's live sibling slot attached when W0 replaces A with B so G1-lite
    // `harvest_sibling_counters_excluding_handle` must harvest W2's live counters.
    f.serve(0, t0 + 1 * SEC, false);
    f.serve_reverse(2, t0 + 2 * SEC, false);

    // Advance strictly past A's idle window on W0 WITHOUT arming any restore-fence hold.
    assert!(
        f.workers[0].table.promote_fence_hold_for(&key).is_none(),
        "FIXTURE: W0 is unheld"
    );
    let resume_now = t0 + 2 * SEC + window + 5 * SEC;
    assert!(f.workers[0].table.install_with_protocol_with_origin(
        key.clone(),
        f.row.decision,
        f.row.metadata.clone(),
        SessionOrigin::ForwardFlow,
        resume_now,
        PROTO_UDP,
        0,
    ));
    let fresh_b = f.workers[0].table.synced_entry_for(&key).expect("B");
    assert_ne!(fresh_b.session_id, id_a);
    crate::afxdp::shared_ops::publish_shared_session(
        &f.shared_sessions,
        &f.shared_nat,
        &f.shared_wire,
        &f.indexes,
        &fresh_b,
    );

    f.round(resume_now + SEC);
    assert_eq!(
        f.rt_flow_closes(id_a),
        1,
        "#19068 G1-lite: unheld idle-crossed SharedPromote replacement must emit 1 RT_FLOW Close"
    );
    assert_eq!(
        f.ha_closes(),
        0,
        "superseded A must send 0 HA Close while B is live"
    );
    assert_eq!(
        f.workers[0].table.session_id_for(&key),
        fresh_b.session_id,
        "B must remain live on W0"
    );

    // Verify exact harvested local forward + `#19318` sibling reverse volume
    // on A's RT_FLOW SESSION_CLOSE wire frame:
    //   [56:64] fwd_packets, [64:72] fwd_bytes,
    //   [112:120] rev_packets, [120:128] rev_bytes.
    let payloads = rt_flow_close_payloads_for_id(&f.frames, id_a);
    assert_eq!(payloads.len(), 1);
    let hdr = crate::event_stream::codec::FRAME_HEADER_SIZE;
    let fwd_pkts = u64::from_le_bytes(payloads[0][hdr + 56..hdr + 64].try_into().unwrap());
    let fwd_bytes = u64::from_le_bytes(payloads[0][hdr + 64..hdr + 72].try_into().unwrap());
    let rev_pkts = u64::from_le_bytes(payloads[0][hdr + 112..hdr + 120].try_into().unwrap());
    let rev_bytes = u64::from_le_bytes(payloads[0][hdr + 120..hdr + 128].try_into().unwrap());
    assert_eq!(
        (fwd_pkts, fwd_bytes, rev_pkts, rev_bytes),
        (1, 64, 1, 64),
        "#19068/#19318: harvested Close(A) must carry exact W0 forward (1 pkt, 64 B) and W2 sibling reverse (1 pkt, 64 B)"
    );
}

/// #19068 (G1-lite negative controls — B1/B2/B3):
/// Verify G1-lite NEVER emits a replacement `Close(A)` when:
/// 1. Incumbent is LIVE (neither held nor idle-crossed),
/// 2. Replacement is at exact idle boundary `now_ns == last_seen + expires_after` (`!is_idle_crossed`),
/// 3. `promote_fence_holds` contains a STALE entry (`armed_last_seen_ns != effective_last_seen_ns()`),
/// 4. Incumbent is standby-held (`first_held_ns != 0`) or in a demoted RG (`demoted_owner_rgs`),
/// 5. Replacement is `MissingNeighborSeed` or `LocalDelivery` (`!replacement_reaches_the_peer`).
#[test]
fn g1_lite_guard_rejects_boundary_stale_hold_standby_and_non_ha_replacements_19068() {
    let f = Fixture::with_key(0, udp_v4_key());
    let t0 = f.t0;
    let key = f.row.key.clone();
    let id_a = f.row.session_id;
    let window = f.row.metadata.inactivity_timeout_ns.expect("60s window");

    let seed_shared_promote = |table: &mut SessionTable, now_ns: u64| {
        assert!(table.upsert_synced_with_origin(
            crate::session::SessionInstall {
                key: key.clone(),
                decision: f.row.decision,
                metadata: f.row.metadata.clone(),
                origin: SessionOrigin::SharedPromote,
                now_ns,
                protocol: PROTO_UDP,
                tcp_flags: 0,
                generation: 0,
                session_id: id_a,
                source_nat_static: None,
                tcp_close_class: 0,
                tcp_handshake_state: 0,
                fwd_packets: 0,
                rev_packets: 0,
                persistent_lease_hold: None,
            },
            true,
        ));
        let _ = table.drain_deltas(64);
    };

    // Case 1 & 2: live and exact-boundary (`now == last_seen + expires_after`).
    for (label, replace_at) in [
        ("live", t0 + 5 * SEC),
        ("exact_boundary", t0 + window),
    ] {
        let mut table = SessionTable::new();
        table.set_session_id_namespace(0, 9);
        seed_shared_promote(&mut table, t0);
        assert!(table.install_with_protocol_with_origin(
            key.clone(),
            f.row.decision,
            f.row.metadata.clone(),
            SessionOrigin::ForwardFlow,
            replace_at,
            PROTO_UDP,
            0,
        ));
        let deltas = table.drain_deltas(64);
        assert!(
            deltas.iter().all(|d| d.kind != SessionDeltaKind::Close),
            "#19068 negative control ({label}): must NOT emit G1-lite Close"
        );
    }

    // Case 3: stale `promote_fence_holds` entry after incumbent refreshed live.
    {
        let mut f_stale = Fixture::with_key(0, udp_v4_key());
        let st0 = f_stale.t0;
        f_stale.activate(st0);
        let swin = f_stale.window_ns();
        f_stale.rounds(st0, st0 + swin + 3 * SEC);
        assert!(
            f_stale.workers[0].table.promote_fence_hold_for(&key).is_some(),
            "FIXTURE: restore-fence hold armed on W0"
        );
        // Refresh the incumbent back to LIVE via `refresh_for_ha_transition_ref`
        // while the stale `promote_fence_holds` map entry still carries the older anchor.
        let refresh_at = st0 + swin + 4 * SEC;
        assert!(f_stale.workers[0].table.refresh_for_ha_transition_ref(
            &key,
            f_stale.row.decision,
            &f_stale.row.metadata,
            refresh_at,
        ));
        assert!(
            f_stale.workers[0].table.promote_fence_hold_for(&key).is_some(),
            "FIXTURE: stale hold entry still present in promote_fence_holds"
        );
        let _ = f_stale.workers[0].table.drain_deltas(64);
        assert!(f_stale.workers[0].table.install_with_protocol_with_origin(
            key.clone(),
            f_stale.row.decision,
            f_stale.row.metadata.clone(),
            SessionOrigin::ForwardFlow,
            refresh_at + 1 * SEC,
            PROTO_UDP,
            0,
        ));
        let deltas = f_stale.workers[0].table.drain_deltas(64);
        assert!(
            deltas.iter().all(|d| d.kind != SessionDeltaKind::Close),
            "#19068 negative control (stale hold anchor): must NOT emit G1-lite Close"
        );
    }

    // Case 4a: standby-held `SharedPromote` row (`first_held_ns != 0`).
    {
        let mut f_standby = Fixture::with_key(0, udp_v4_key());
        let st0 = f_standby.t0;
        f_standby.activate(st0);
        let swin = f_standby.window_ns();
        let hold_at = st0 + swin + 5 * SEC;
        let mut now = st0;
        while now < hold_at {
            now += SEC;
            let ha = ha_inactive(now);
            f_standby.round_with_ha(now, &ha);
        }
        assert!(
            f_standby.workers[0]
                .table
                .first_held_ns_for(&key)
                .is_some_and(|ns| ns != 0),
            "FIXTURE: W0 SharedPromote row stamped first_held_ns != 0 on standby"
        );
        let _ = f_standby.workers[0].table.drain_deltas(64);
        assert!(f_standby.workers[0].table.install_with_protocol_with_origin(
            key.clone(),
            f_standby.row.decision,
            f_standby.row.metadata.clone(),
            SessionOrigin::ForwardFlow,
            hold_at + 5 * SEC,
            PROTO_UDP,
            0,
        ));
        let deltas = f_standby.workers[0].table.drain_deltas(64);
        assert!(
            deltas.iter().all(|d| d.kind != SessionDeltaKind::Close),
            "#19068 negative control (standby first_held_ns != 0): must NOT emit G1-lite Close"
        );
    }

    // Case 4b: demoted RG (`owner_rg_id` in `demoted_owner_rgs`) with a
    // `SharedPromote` row installed before activation clears demotion.
    {
        let mut table = SessionTable::new();
        table.set_session_id_namespace(0, 9);
        let _ = table.demote_owner_rg(1);
        seed_shared_promote(&mut table, t0);
        assert!(table.install_with_protocol_with_origin(
            key.clone(),
            f.row.decision,
            f.row.metadata.clone(),
            SessionOrigin::ForwardFlow,
            t0 + window + 5 * SEC,
            PROTO_UDP,
            0,
        ));
        let deltas = table.drain_deltas(64);
        assert!(
            deltas.iter().all(|d| d.kind != SessionDeltaKind::Close),
            "#19068 negative control (demoted_owner_rgs): must NOT emit G1-lite Close"
        );
    }

    // Case 5a & 5b: `MissingNeighborSeed` and `LocalDelivery` replacements
    // (`!replacement_reaches_the_peer`) over an idle-crossed `SharedPromote`.
    let mut local_delivery_decision = f.row.decision;
    local_delivery_decision.resolution.disposition = ForwardingDisposition::LocalDelivery;
    for (label, origin, decision) in [
        ("MissingNeighborSeed", SessionOrigin::MissingNeighborSeed, f.row.decision),
        ("LocalDelivery", SessionOrigin::ForwardFlow, local_delivery_decision),
    ] {
        let mut table = SessionTable::new();
        table.set_session_id_namespace(0, 9);
        seed_shared_promote(&mut table, t0);
        assert!(table.install_with_protocol_with_origin(
            key.clone(),
            decision,
            f.row.metadata.clone(),
            origin,
            t0 + window + 5 * SEC,
            PROTO_UDP,
            0,
        ));
        let deltas = table.drain_deltas(64);
        assert!(
            deltas.iter().all(|d| d.kind != SessionDeltaKind::Close),
            "#19068 negative control ({label}): non-peer-reaching replacement must NOT emit G1-lite Close"
        );
    }
}

/// #19068 (Seat 1 B2 / Seat 2 B1): when W0 performs a G1-lite forward-resume
/// replacement (`B_fwd + B_rev`) over held `SharedPromote A`, flushing stale
/// `Close(A)` (`!teardown_ok`) MUST retire sibling `A_fwd` (`id_A`) on W1 while
/// PRESERVING live replacement `B_rev` (`id_B`) on W1 (must never capture `id_B`
/// from `shared_sessions[&reverse_key]` as `companion_expected_id`).
#[test]
fn g1_lite_replacement_close_preserves_replacement_reverse_on_sibling_19068() {
    let mut f = Fixture::with_key(0, udp_v4_key());
    let t0 = f.t0;
    f.activate(t0);
    let key = f.row.key.clone();
    let rev_key = crate::session::reverse_session_key(&key, f.row.decision.nat);
    let id_a = f.row.session_id;
    let window = f.window_ns();

    // Advance until W0 arms a restore-fence hold on A.
    f.rounds(t0, t0 + window + 3 * SEC);
    assert!(
        f.workers[0].table.promote_fence_hold_for(&key).is_some(),
        "FIXTURE: W0 holds restore-fence on A"
    );
    assert_eq!(
        f.workers[1].table.session_id_for(&key),
        id_a,
        "FIXTURE: W1 holds SharedPromote A_fwd"
    );

    // W0 installs replacement B_fwd + B_rev and publishes both to shared_sessions.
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
    let fresh_b_fwd = f.workers[0].table.synced_entry_for(&key).expect("B_fwd");
    let id_b = fresh_b_fwd.session_id;
    assert_ne!(id_b, id_a);
    let mut rev_meta = f.row.metadata.clone();
    rev_meta.is_reverse = true;
    assert!(f.workers[0]
        .table
        .install_with_protocol_with_origin_and_source_nat_with_session_id(
            rev_key.clone(),
            f.row.decision,
            rev_meta.clone(),
            SessionOrigin::ReverseFlow,
            now,
            PROTO_UDP,
            0,
            None,
            id_b,
        ));
    let fresh_b_rev = f.workers[0].table.synced_entry_for(&rev_key).expect("B_rev");
    assert_eq!(fresh_b_rev.session_id, id_b);
    crate::afxdp::shared_ops::publish_shared_session(
        &f.shared_sessions,
        &f.shared_nat,
        &f.shared_wire,
        &f.indexes,
        &fresh_b_fwd,
    );
    crate::afxdp::shared_ops::publish_shared_session(
        &f.shared_sessions,
        &f.shared_nat,
        &f.shared_wire,
        &f.indexes,
        &fresh_b_rev,
    );

    // W1 materializes B_rev (`WorkerLocalImport`, id_b) while still holding A_fwd (id_a).
    assert!(f.workers[1].table.upsert_synced_with_origin(
        crate::session::SessionInstall {
            key: rev_key.clone(),
            decision: f.row.decision,
            metadata: rev_meta,
            origin: SessionOrigin::WorkerLocalImport,
            now_ns: now,
            protocol: PROTO_UDP,
            tcp_flags: 0,
            generation: 0,
            session_id: id_b,
            source_nat_static: None,
            tcp_close_class: 0,
            tcp_handshake_state: 0,
            fwd_packets: 0,
            rev_packets: 0,
            persistent_lease_hold: None,
        },
        true,
    ));
    assert_eq!(f.workers[1].table.session_id_for(&rev_key), id_b);

    // Flush W0's G1-lite Close(A) + Open(B) and apply sibling commands on W1.
    f.round(now + SEC);
    assert_eq!(f.rt_flow_closes(id_a), 1, "Close(A) emits exactly 1 RT_FLOW Close");
    assert_eq!(f.ha_closes(), 0, "superseded Close(A) emits 0 HA Close");
    assert_eq!(
        f.workers[1].table.session_id_for(&key),
        0,
        "sibling conditional delete must retire A_fwd (id_a) on W1"
    );
    assert_eq!(
        f.workers[1].table.session_id_for(&rev_key),
        id_b,
        "#19068 B1/B2: stale Close(A) with !teardown_ok MUST preserve live replacement B_rev (id_b) on W1"
    );
    assert_eq!(
        f.workers[0].table.session_id_for(&key),
        id_b,
        "B_fwd stays live on W0"
    );
}

/// #19068: worker expiry Close racing `clear_mirror` (`close_class = 7`),
/// `delete_policy_batch` (`close_class = 8`), and `SharedSessionSweeper` AGE
/// emits strictly 1 `RT_FLOW SESSION_CLOSE` per `session_id` across both
/// worker-first and coordinator-first orderings, including across
/// `SharedSessionOwnerRgIndexes::clear()`.
#[test]
fn worker_expiry_and_clear_mirror_or_policy_delete_race_emits_single_rt_flow_close_19068() {
    let now_ns = crate::afxdp::neighbor::monotonic_nanos().max(1_000 * SEC);
    let (coord, event_handle, event_rx) = make_coordinator_with_event_stream(now_ns);
    let domain = coord.session_domain();
    let forwarding = domain.runtime_view().forwarding().clone();
    let shared_runtime = domain.runtime.clone();
    let mut frames = Vec::new();
    let by_id = BTreeMap::new();
    let mut worker_table = SessionTable::new();

    // --- Subcase A: clear_mirror emits first + SharedSessionOwnerRgIndexes::clear()
    //     runs, then a worker's already-queued expiry Close flushes for the same id.
    let id_clear: u64 = (1u64 << 48) | 0x19068_01;
    let row_clear = make_unmaterialized_shared_udp_row(41_001, id_clear, now_ns);
    crate::afxdp::shared_ops::publish_shared_session(
        &coord.sessions.synced,
        &coord.sessions.nat,
        &coord.sessions.forward_wire,
        &coord.sessions.owner_rg_indexes,
        &row_clear,
    );
    let _ = domain.clear_mirror().expect("clear_mirror");
    assert_eq!(
        count_rt_flow_closes_for_id(&event_rx, &mut frames, id_clear),
        1,
        "FIXTURE: clear_mirror emitted unmaterialized RT_FLOW Close"
    );
    // Simulate a full session-index clear between clear_mirror and the late
    // worker flush: rt_flow_close_claims MUST survive clear().
    coord.sessions.owner_rg_indexes.clear(
        &coord.sessions.synced,
        &coord.sessions.forward_wire,
    );
    let queued_clear_close =
        SessionDelta::from_shared(&row_clear, SessionDeltaKind::Close);
    super::flush_session_deltas_loop(
        &mut worker_table,
        &mut [],
        SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        &coord.sessions.synced,
        &coord.sessions.nat,
        &coord.sessions.forward_wire,
        &coord.sessions.owner_rg_indexes,
        &domain.recent_session_deltas,
        &[],
        &by_id,
        &Some(event_handle.clone()),
        &forwarding,
        &shared_runtime,
        &mut false,
        &mut false,
        &mut None,
        now_ns,
        0,
        &[queued_clear_close],
    );
    assert_eq!(
        count_rt_flow_closes_for_id(&event_rx, &mut frames, id_clear),
        1,
        "#19068: late worker expiry flush after clear_mirror + clear() must NOT emit a 2nd RT_FLOW Close"
    );

    // Reverse order for Subcase A: worker flushes first, then clear_mirror runs.
    let id_clear_rev: u64 = (1u64 << 48) | 0x19068_11;
    let row_clear_rev = make_unmaterialized_shared_udp_row(41_011, id_clear_rev, now_ns);
    let worker_clear_rev = SessionDelta::from_shared(&row_clear_rev, SessionDeltaKind::Close);
    super::flush_session_deltas_loop(
        &mut worker_table,
        &mut [],
        SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        &coord.sessions.synced,
        &coord.sessions.nat,
        &coord.sessions.forward_wire,
        &coord.sessions.owner_rg_indexes,
        &domain.recent_session_deltas,
        &[],
        &by_id,
        &Some(event_handle.clone()),
        &forwarding,
        &shared_runtime,
        &mut false,
        &mut false,
        &mut None,
        now_ns,
        0,
        &[worker_clear_rev],
    );
    assert_eq!(
        count_rt_flow_closes_for_id(&event_rx, &mut frames, id_clear_rev),
        1,
        "FIXTURE: worker Close claimed id_clear_rev first"
    );
    crate::afxdp::shared_ops::publish_shared_session(
        &coord.sessions.synced,
        &coord.sessions.nat,
        &coord.sessions.forward_wire,
        &coord.sessions.owner_rg_indexes,
        &row_clear_rev,
    );
    let _ = domain.clear_mirror().expect("clear_mirror reverse order");
    assert_eq!(
        count_rt_flow_closes_for_id(&event_rx, &mut frames, id_clear_rev),
        1,
        "#19068: clear_mirror after worker Close must NOT emit a 2nd RT_FLOW Close"
    );

    // --- Subcase B: worker expiry Close flushes FIRST, then delete_policy_batch
    //     removes the unmaterialized shared row (materialized_workers == 0).
    let id_policy: u64 = (1u64 << 48) | 0x19068_02;
    let row_policy = make_unmaterialized_shared_udp_row(41_002, id_policy, now_ns);
    let worker_policy_close =
        SessionDelta::from_shared(&row_policy, SessionDeltaKind::Close);
    super::flush_session_deltas_loop(
        &mut worker_table,
        &mut [],
        SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        &coord.sessions.synced,
        &coord.sessions.nat,
        &coord.sessions.forward_wire,
        &coord.sessions.owner_rg_indexes,
        &domain.recent_session_deltas,
        &[],
        &by_id,
        &Some(event_handle.clone()),
        &forwarding,
        &shared_runtime,
        &mut false,
        &mut false,
        &mut None,
        now_ns,
        0,
        &[worker_policy_close],
    );
    assert_eq!(
        count_rt_flow_closes_for_id(&event_rx, &mut frames, id_policy),
        1,
        "FIXTURE: worker Close claimed id_policy first"
    );
    crate::afxdp::shared_ops::publish_shared_session(
        &coord.sessions.synced,
        &coord.sessions.nat,
        &coord.sessions.forward_wire,
        &coord.sessions.owner_rg_indexes,
        &row_policy,
    );
    let policy_match = crate::protocol::SessionPolicyMatch {
        addr_family: 4,
        routing_domain: row_policy.key.routing_domain,
        tuple: crate::protocol::SessionPolicyTuple {
            addr_family: 4,
            routing_domain: row_policy.key.routing_domain,
            protocol: row_policy.key.protocol,
            src_ip: row_policy.key.src_ip.to_string(),
            dst_ip: row_policy.key.dst_ip.to_string(),
            src_port: row_policy.key.src_port,
            dst_port: row_policy.key.dst_port,
            tunnel_discriminator: 0,
        },
        reverse_key: None,
        policy_id: row_policy.metadata.policy_id,
        created_secs: row_policy.created_ns / SEC,
        created_ns: row_policy.created_ns,
        expected_rt_flow_session_id: id_policy,
        expected_companion_rt_flow_session_id: 0,
        ingress_zone_id: row_policy.metadata.ingress_zone,
        egress_zone_id: row_policy.metadata.egress_zone,
        dnat: false,
        nat_dst_ip: String::new(),
        nat_dst_port: 0,
    };
    let (outcomes, complete, errs) = domain.delete_policy_batch_matches(&[policy_match], true);
    // In unit tests without kernel BPF conntrack fds (v4_fd == -1),
    // `delete_policy_batch_matches` completes shared conditional remove +
    // `emit_unmaterialized_rt_flow_close` and then stops at the kernel
    // conntrack mirror check (#10512).
    assert!(
        errs == vec!["policy-batch-mirror-failed".to_string()]
            || (complete && errs.is_empty() && outcomes.len() == 1),
        "delete_policy_batch_matches unexpected errors: complete={complete} errs={errs:?} outcomes={outcomes:?}"
    );
    assert!(
        !coord.sessions.synced.contains_key(&row_policy.key),
        "FIXTURE: delete_policy_batch_matches removed shared row_policy"
    );
    assert_eq!(
        count_rt_flow_closes_for_id(&event_rx, &mut frames, id_policy),
        1,
        "#19068: delete_policy_batch after worker expiry Close must NOT emit a 2nd RT_FLOW Close"
    );

    // Reverse order for Subcase B: delete_policy_batch runs first, then a late
    // worker expiry Close flushes for the same id.
    let id_policy_rev: u64 = (1u64 << 48) | 0x19068_12;
    let row_policy_rev = make_unmaterialized_shared_udp_row(41_012, id_policy_rev, now_ns);
    crate::afxdp::shared_ops::publish_shared_session(
        &coord.sessions.synced,
        &coord.sessions.nat,
        &coord.sessions.forward_wire,
        &coord.sessions.owner_rg_indexes,
        &row_policy_rev,
    );
    let policy_match_rev = crate::protocol::SessionPolicyMatch {
        addr_family: 4,
        routing_domain: row_policy_rev.key.routing_domain,
        tuple: crate::protocol::SessionPolicyTuple {
            addr_family: 4,
            routing_domain: row_policy_rev.key.routing_domain,
            protocol: row_policy_rev.key.protocol,
            src_ip: row_policy_rev.key.src_ip.to_string(),
            dst_ip: row_policy_rev.key.dst_ip.to_string(),
            src_port: row_policy_rev.key.src_port,
            dst_port: row_policy_rev.key.dst_port,
            tunnel_discriminator: 0,
        },
        reverse_key: None,
        policy_id: row_policy_rev.metadata.policy_id,
        created_secs: row_policy_rev.created_ns / SEC,
        created_ns: row_policy_rev.created_ns,
        expected_rt_flow_session_id: id_policy_rev,
        expected_companion_rt_flow_session_id: 0,
        ingress_zone_id: row_policy_rev.metadata.ingress_zone,
        egress_zone_id: row_policy_rev.metadata.egress_zone,
        dnat: false,
        nat_dst_ip: String::new(),
        nat_dst_port: 0,
    };
    let _ = domain.delete_policy_batch_matches(&[policy_match_rev], true);
    assert!(
        !coord.sessions.synced.contains_key(&row_policy_rev.key),
        "FIXTURE: delete_policy_batch_matches removed shared row_policy_rev"
    );
    assert_eq!(
        count_rt_flow_closes_for_id(&event_rx, &mut frames, id_policy_rev),
        1,
        "FIXTURE: delete_policy_batch claimed id_policy_rev first"
    );
    let late_worker_policy =
        SessionDelta::from_shared(&row_policy_rev, SessionDeltaKind::Close);
    super::flush_session_deltas_loop(
        &mut worker_table,
        &mut [],
        SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        &coord.sessions.synced,
        &coord.sessions.nat,
        &coord.sessions.forward_wire,
        &coord.sessions.owner_rg_indexes,
        &domain.recent_session_deltas,
        &[],
        &by_id,
        &Some(event_handle.clone()),
        &forwarding,
        &shared_runtime,
        &mut false,
        &mut false,
        &mut None,
        now_ns,
        0,
        &[late_worker_policy],
    );
    assert_eq!(
        count_rt_flow_closes_for_id(&event_rx, &mut frames, id_policy_rev),
        1,
        "#19068: late worker Close after delete_policy_batch must NOT emit a 2nd RT_FLOW Close"
    );

    // --- Subcase C: worker expiry Close racing SharedSessionSweeper AGE
    //     (both orders). Sweeper still emits HA Close unchanged, while RT_FLOW
    //     SESSION_CLOSE stays strictly 1.
    let active_rg1_epoch = domain.rg_epochs[1].load(std::sync::atomic::Ordering::Acquire);
    let id_sweep_a: u64 = (1u64 << 48) | 0x19068_03;
    let mut row_sweep_a = make_unmaterialized_shared_udp_row(41_003, id_sweep_a, now_ns);
    row_sweep_a.seen_rg_epoch = active_rg1_epoch;
    crate::afxdp::shared_ops::publish_shared_session(
        &coord.sessions.synced,
        &coord.sessions.nat,
        &coord.sessions.forward_wire,
        &coord.sessions.owner_rg_indexes,
        &row_sweep_a,
    );
    let report_a = crate::afxdp::ha::sweep_shared_sessions_once_at(
        domain,
        now_ns + 10 * SEC,
    );
    assert_eq!(report_a.aged, 1, "FIXTURE: sweeper aged row_sweep_a");
    assert_eq!(
        count_rt_flow_closes_for_id(&event_rx, &mut frames, id_sweep_a),
        1
    );
    let late_worker_sweep_a =
        SessionDelta::from_shared(&row_sweep_a, SessionDeltaKind::Close);
    super::flush_session_deltas_loop(
        &mut worker_table,
        &mut [],
        SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        &coord.sessions.synced,
        &coord.sessions.nat,
        &coord.sessions.forward_wire,
        &coord.sessions.owner_rg_indexes,
        &domain.recent_session_deltas,
        &[],
        &by_id,
        &Some(event_handle.clone()),
        &forwarding,
        &shared_runtime,
        &mut false,
        &mut false,
        &mut None,
        now_ns + 10 * SEC,
        0,
        &[late_worker_sweep_a],
    );
    assert_eq!(
        count_rt_flow_closes_for_id(&event_rx, &mut frames, id_sweep_a),
        1,
        "#19068: late worker flush after SharedSessionSweeper AGE must emit 0 additional RT_FLOW Closes"
    );

    // Reverse order: worker flushes first, then SharedSessionSweeper ages.
    let id_sweep_b: u64 = (1u64 << 48) | 0x19068_04;
    let mut row_sweep_b = make_unmaterialized_shared_udp_row(41_004, id_sweep_b, now_ns);
    row_sweep_b.seen_rg_epoch = active_rg1_epoch;
    let worker_sweep_b =
        SessionDelta::from_shared(&row_sweep_b, SessionDeltaKind::Close);
    super::flush_session_deltas_loop(
        &mut worker_table,
        &mut [],
        SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        &coord.sessions.synced,
        &coord.sessions.nat,
        &coord.sessions.forward_wire,
        &coord.sessions.owner_rg_indexes,
        &domain.recent_session_deltas,
        &[],
        &by_id,
        &Some(event_handle),
        &forwarding,
        &shared_runtime,
        &mut false,
        &mut false,
        &mut None,
        now_ns,
        0,
        &[worker_sweep_b],
    );
    assert_eq!(
        count_rt_flow_closes_for_id(&event_rx, &mut frames, id_sweep_b),
        1
    );
    let ha_before_sweep_b =
        count_ha_closes_for_key(&event_rx, &mut frames, &row_sweep_b.key);
    crate::afxdp::shared_ops::publish_shared_session(
        &coord.sessions.synced,
        &coord.sessions.nat,
        &coord.sessions.forward_wire,
        &coord.sessions.owner_rg_indexes,
        &row_sweep_b,
    );
    let report_b = crate::afxdp::ha::sweep_shared_sessions_once_at(
        domain,
        now_ns + 10 * SEC,
    );
    assert_eq!(report_b.aged, 1, "FIXTURE: sweeper aged row_sweep_b");
    assert_eq!(
        count_ha_closes_for_key(&event_rx, &mut frames, &row_sweep_b.key),
        ha_before_sweep_b + 1,
        "#19068: sweeper HA Close delivery must remain untouched even when RT_FLOW claim is already taken"
    );
    assert_eq!(
        count_rt_flow_closes_for_id(&event_rx, &mut frames, id_sweep_b),
        1,
        "#19068: SharedSessionSweeper AGE after worker Close must emit 0 additional RT_FLOW Closes"
    );
}

/// #19068: TCP RST observed on worker 1 while worker 2 (and worker 0) still
/// hold `SharedPromote` copies emits strictly 1 `RT_FLOW SESSION_CLOSE` even
/// when W1's actual RST expiry and W2's racing sibling Close flush in the
/// exact same round (before `apply_commands` delivers `DeleteLocalSibling`).
#[test]
fn rst_on_worker_with_sibling_shared_promote_copy_emits_single_rt_flow_close_19068() {
    let mut f = Fixture::new(0);
    let t0 = f.t0;
    f.activate(t0);
    let key = f.row.key.clone();
    let id = f.row.session_id;

    // Deliver TCP RST on W1 (shortens W1's timeout to TCP_RST_TIMEOUT_NS = 2s
    // and bypasses the #19063 restore fence).
    let rst_at = t0 + 10 * SEC;
    assert!(
        f.workers[1]
            .table
            .lookup_with_origin(&key, rst_at, crate::tcp_flags::TCP_RST)
            .is_some(),
        "FIXTURE: W1 sees RST on restored TCP session"
    );
    f.workers[1]
        .table
        .account_packet(&key, 64, crate::tcp_flags::TCP_RST, 0);

    // Queue a racing sibling Close from W2 into W2's pending_flush and advance
    // in ONE round past TCP_RST_TIMEOUT_NS so W1's real RST Close AND W2's
    // racing sibling Close BOTH flush in the exact same round before
    // `apply_commands` delivers `DeleteLocalSibling`.
    let sibling_close = SessionDelta::from_shared(&f.row, SessionDeltaKind::Close);
    f.workers[2].pending_flush.push(sibling_close);

    let expire_at = rst_at + crate::session::TCP_RST_TIMEOUT_NS_FOR_TEST + 2 * SEC;
    f.round(expire_at);
    assert!(
        f.ha_closes() >= 2,
        "FIXTURE: BOTH W1's real RST Close and W2's racing sibling Close must flush HA Close in the same round (got {})",
        f.ha_closes()
    );
    assert_eq!(
        f.rt_flow_closes(id),
        1,
        "#19068: RST on W1 racing W2 SharedPromote copy must emit exactly 1 RT_FLOW Close"
    );
    // Worker 1 flushes before worker 2, so the sole RT_FLOW Close carries TCP RST.
    let payloads = rt_flow_close_payloads_for_id(&f.frames, id);
    assert_eq!(payloads.len(), 1);
    let hdr = crate::event_stream::codec::FRAME_HEADER_SIZE;
    assert_eq!(
        payloads[0][hdr + 134],
        crate::event_stream::codec::RT_FLOW_CLOSE_REASON_TCP_RST,
        "sole RT_FLOW Close must carry W1's TCP RST close reason"
    );
    assert!(!f.shared_present(), "shared row retired");
    for w in 0..WORKERS {
        assert!(!f.has_row(w), "worker {w}'s copy retired");
    }
}

/// #19068: failback `fw0 -> fw1 -> fw0` — demoting RG 1 and letting standby
/// `ReapStaleSynced` silently reclaim the held copies on `fw0` (driving the
/// real `round_with_ha` flush path onto `event_stream`) MUST NEVER claim
/// `rt_flow_close_claims`, so when RG 1 fails back to `fw0` with the same
/// `session_id` and finally closes, `fw0` emits `rt_flow_closes == 1`.
#[test]
fn failback_demote_and_standby_reap_never_claims_rt_flow_close_19068() {
    let mut f = Fixture::with_key(0, udp_v4_key());
    let t0 = f.t0;
    f.activate(t0);
    let id = f.row.session_id;
    let window = f.window_ns();

    // Step 1: RG 1 demotes on fw0 (moves to fw1).
    for w in 0..WORKERS {
        let _ = f.workers[w].table.demote_owner_rg(1);
    }

    // Step 2: Run fw0 as standby past STALE_SYNCED_CEILING using the full
    // `round_with_ha` flush path (never discarding deltas) so ReapStaleSynced
    // genuinely runs and proves 0 Close deltas are produced or claimed.
    let first_hold = t0 + window + 5 * SEC;
    let mut now = t0;
    while now < first_hold {
        now += SEC;
        let ha = ha_inactive(now);
        f.round_with_ha(now, &ha);
    }
    let ceiling = window
        .saturating_mul(crate::session::STALE_SYNCED_CEILING_MULT)
        .min(crate::session::STALE_SYNCED_CEILING_ABS_NS);
    let reap_at = first_hold + ceiling + 300 * SEC;
    f.round_with_ha(reap_at, &ha_inactive(reap_at));
    f.round_with_ha(reap_at + 2 * SEC, &ha_inactive(reap_at + 2 * SEC));
    assert_eq!(
        (f.ha_closes(), f.rt_flow_closes(id)),
        (0, 0),
        "demotion + standby ReapStaleSynced must emit 0 HA/RT_FLOW Closes"
    );
    for w in 0..WORKERS {
        assert!(
            !f.has_row(w),
            "FIXTURE: worker {w} reaped silently on standby via ReapStaleSynced"
        );
        assert!(
            f.workers[w].table.cumulative_pop_stats().reaped_stale_synced >= 1,
            "FIXTURE: worker {w} must have reaped via ReapStaleSynced (got {})",
            f.workers[w].table.cumulative_pop_stats().reaped_stale_synced
        );
    }

    // Step 3: RG 1 fails back to fw0 with the SAME `session_id` re-imported
    // from fw1 and prewarmed on fw0.
    let failback_t = reap_at + 10 * SEC;
    for w in 0..WORKERS {
        f.workers[w].table.activate_owner_rgs(&[1]);
    }
    f.row.last_activity_ns = failback_t;
    crate::afxdp::shared_ops::publish_shared_session(
        &f.shared_sessions,
        &f.shared_nat,
        &f.shared_wire,
        &f.indexes,
        &f.row,
    );
    f.activate(failback_t);

    // Step 4: Session goes idle on fw0 and closes. Because standby demotion and
    // ReapStaleSynced never claimed `rt_flow_close_claims`, final close emits 1.
    let end = failback_t + 3 * window + 40 * SEC;
    f.rounds(failback_t, end);
    assert_eq!(
        f.rt_flow_closes(id),
        1,
        "#19068: failback fw0->fw1->fw0 final close must emit exactly 1 RT_FLOW Close"
    );
    assert!(!f.shared_present());
}

/// #19068: a Close delta that fails tuple install-permit acquisition and is
/// parked/requeued MUST NOT burn its `rt_flow_close_claims` slot; once the
/// permit is released and the requeued Close retries, it emits exactly 1
/// `RT_FLOW SESSION_CLOSE`.
#[test]
fn parked_requeued_close_does_not_burn_rt_flow_claim_19068() {
    let mut f = Fixture::with_key(0, udp_v4_key());
    let key = f.row.key.clone();
    let rev_key = crate::session::reverse_session_key(&key, f.row.decision.nat);
    let id = f.row.session_id;
    let close_delta = SessionDelta::from_shared(&f.row, SessionDeltaKind::Close);
    let by_id = BTreeMap::new();
    let shared_runtime = f.runtime.reader();

    // Hold the tuple install permit so the first flush attempt parks/requeues.
    let held_permits = crate::afxdp::bpf_map::global_tuple_gate()
        .try_acquire_installs([key.clone(), rev_key])
        .expect("FIXTURE: acquire tuple permit");

    {
        let worker0 = &mut f.workers[0];
        super::flush_session_deltas_loop(
            &mut worker0.table,
            &mut [],
            SteeringMap::unshared_for_test(-1),
            -1,
            -1,
            &f.shared_sessions,
            &f.shared_nat,
            &f.shared_wire,
            &f.indexes,
            &f.recent,
            &[],
            &by_id,
            &f.event_stream,
            &f.forwarding,
            &shared_runtime,
            &mut worker0.wedged,
            &mut false,
            &mut None,
            f.t0,
            0,
            &[close_delta],
        );
    }
    assert_eq!(
        f.rt_flow_closes(id),
        0,
        "parked Close must not emit RT_FLOW Close while permit is held"
    );
    let requeued = f.workers[0].table.drain_deltas(64);
    assert_eq!(requeued.len(), 1, "FIXTURE: Close was requeued on permit contention");

    // Release the permit and flush the requeued Close: claim must still succeed!
    drop(held_permits);
    {
        let worker0 = &mut f.workers[0];
        super::flush_session_deltas_loop(
            &mut worker0.table,
            &mut [],
            SteeringMap::unshared_for_test(-1),
            -1,
            -1,
            &f.shared_sessions,
            &f.shared_nat,
            &f.shared_wire,
            &f.indexes,
            &f.recent,
            &[],
            &by_id,
            &f.event_stream,
            &f.forwarding,
            &shared_runtime,
            &mut worker0.wedged,
            &mut false,
            &mut None,
            f.t0 + SEC,
            0,
            &requeued,
        );
    }
    assert_eq!(
        f.rt_flow_closes(id),
        1,
        "#19068: retried Close after permit release must emit exactly 1 RT_FLOW Close"
    );
}
