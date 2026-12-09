//! #19037: a pair whose expiry deadlines straddle a GC tick must never be
//! split across two passes when both halves are already idle-crossed.
//!
//! `target_tick_for` floors a deadline to a 1 s tick boundary, and
//! `expire_stale_entries_ha` visits only ticks `< now_tick`. When a pair's
//! reverse half is due in tick `k - 1` and its forward half's deadline falls
//! inside tick `k == now_tick` but has already passed (`now_ns - last_seen_ns
//! > expires_after_ns`), an unfixed pass reaps the reverse (its companion is
//! crossed, so `companion_keeps_alive` does not retain it) without visiting
//! the forward (its hint sits in tick `k`). No Close is emitted for up to 1 s,
//! leaving the reverse `Absent` locally while its shared copy remains
//! published and resolvable.
//!
//! These tests pin the unified pair-completion invariant across:
//! - uncut passes (reverse due first, forward due first, NAT pairs),
//! - budget-cut passes (#18780 + #19037 combined),
//! - negative controls where the companion is still alive inside `now_tick`,
//! - #18742 retention-floor deferral (deferred companion stays kept and is not
//!   spuriously re-probed), and
//! - wheel hygiene (leftover future/current-tick hints drop cleanly as gone or
//!   stale without double-reaping or clobbering a freshly reused 5-tuple).

use super::tests::{decision, key_v4, metadata};
use super::*;
use std::cell::Cell;
use std::net::{IpAddr, Ipv4Addr};

const SEC: u64 = 1_000_000_000;
const MS: u64 = 1_000_000;

fn udp_key(i: u32) -> SessionKey {
    SessionKey {
        addr_family: 2,
        protocol: crate::ip_proto::PROTO_UDP,
        src_ip: IpAddr::V4(Ipv4Addr::from(0x0a50_0000u32 + i)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(172, 16, 80, 211)),
        src_port: 41_000,
        dst_port: 53,
        discriminator: Default::default(),
        routing_domain: 0,
    }
}

fn install_udp_half(
    table: &mut SessionTable,
    key: &SessionKey,
    dec: SessionDecision,
    is_reverse: bool,
    now_ns: u64,
) {
    let mut md = metadata();
    md.is_reverse = is_reverse;
    assert!(table.install_with_protocol(
        key.clone(),
        dec,
        md,
        now_ns,
        crate::ip_proto::PROTO_UDP,
        0,
    ));
}

fn ha_ctx<'a>(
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

/// Exact #19037 reproduction (no budget cut): reverse due in tick `k - 1`,
/// forward deadline inside tick `k == now_tick` and already passed at
/// `t0 + 61.3 s`. One pass must reap BOTH halves and emit the forward Close.
/// On the next tick, the forward's leftover wheel hint must drop cleanly as
/// gone/stale and must not disturb a newly installed flow on the same 5-tuple.
#[test]
fn straddling_pair_reverse_due_first_reaps_forward_and_emits_close_19037() {
    let t0 = 1_000 * SEC;
    let mut table = SessionTable::new();
    let forward = udp_key(1);
    let reverse = reverse_session_key(&forward, NatDecision::default());

    install_udp_half(&mut table, &reverse, decision(), true, t0);
    install_udp_half(&mut table, &forward, decision(), false, t0 + 1_100 * MS);
    let _ = table.drain_deltas(usize::MAX);
    let _ = table.expire_stale_entries(t0);

    let pass_ns = t0 + 61_300 * MS;
    let reaped = table.expire_stale_entries(pass_ns);
    let stats = table.last_pop_stats();
    let closes: Vec<SessionKey> = table
        .drain_deltas(usize::MAX)
        .into_iter()
        .filter(|d| d.kind == SessionDeltaKind::Close)
        .map(|d| d.key)
        .collect();

    assert_eq!(stats.budget_cuts, 0, "premise: uncut pass");
    assert_eq!(
        reaped.len(),
        2,
        "#19037: straddling pair must reap both halves in one pass (stats={stats:?})"
    );
    assert_eq!(
        closes,
        vec![forward.clone()],
        "#19037: forward Close must be emitted in the same pass as the reverse reap"
    );
    assert_eq!(
        stats.pair_completions, 1,
        "#19037: forward companion must be completed out of wheel order"
    );
    assert!(matches!(
        table.probe_with_origin_expiry(&reverse, pass_ns),
        SessionExpiryProbe::Absent
    ));
    assert!(matches!(
        table.probe_with_origin_expiry(&forward, pass_ns),
        SessionExpiryProbe::Absent
    ));
    assert_eq!(table.len(), 0);

    // Wheel hygiene: reinstall the exact same 5-tuple before tick `k` is
    // drained on the next pass. The old tick-k hint must drop as stale without
    // reaping or double-closing the fresh flow.
    let reinstall_ns = pass_ns + 100 * MS;
    install_udp_half(&mut table, &forward, decision(), false, reinstall_ns);
    install_udp_half(&mut table, &reverse, decision(), true, reinstall_ns);
    let _ = table.drain_deltas(usize::MAX);

    let next_reaped = table.expire_stale_entries(pass_ns + SEC);
    let next_stats = table.last_pop_stats();
    assert!(
        next_reaped.is_empty(),
        "#19037: leftover hint from completed companion must not reap a reused tuple"
    );
    assert!(
        next_stats.dropped_stale >= 1,
        "#19037: old tick-k hint must drop as stale when tick k is later visited (stats={next_stats:?})"
    );
    assert_eq!(table.len(), 2, "freshly reinstalled pair must stay live");
}

/// Symmetric direction: forward due in tick `k - 1`, reverse deadline inside
/// tick `k == now_tick` and already passed. Both halves must reap together in
/// the same pass, and the reverse's leftover hint must drop cleanly as gone on
/// the next tick.
#[test]
fn straddling_pair_forward_due_first_reaps_reverse_atomically_19037() {
    let t0 = 1_000 * SEC;
    let mut table = SessionTable::new();
    let forward = udp_key(2);
    let reverse = reverse_session_key(&forward, NatDecision::default());

    install_udp_half(&mut table, &forward, decision(), false, t0);
    install_udp_half(&mut table, &reverse, decision(), true, t0 + 1_100 * MS);
    let _ = table.drain_deltas(usize::MAX);
    let _ = table.expire_stale_entries(t0);

    let pass_ns = t0 + 61_300 * MS;
    let reaped = table.expire_stale_entries(pass_ns);
    let stats = table.last_pop_stats();
    let closes: Vec<SessionKey> = table
        .drain_deltas(usize::MAX)
        .into_iter()
        .filter(|d| d.kind == SessionDeltaKind::Close)
        .map(|d| d.key)
        .collect();

    assert_eq!(stats.budget_cuts, 0, "premise: uncut pass");
    assert_eq!(
        reaped.len(),
        2,
        "#19037: forward-first straddling pair must reap both halves"
    );
    assert_eq!(closes, vec![forward.clone()]);
    assert_eq!(stats.pair_completions, 1);
    assert_eq!(table.len(), 0);

    let next_reaped = table.expire_stale_entries(pass_ns + SEC);
    let next_stats = table.last_pop_stats();
    assert!(next_reaped.is_empty());
    assert_eq!(
        next_stats.dropped_gone, 1,
        "#19037: leftover reverse hint in tick k must drop cleanly as gone"
    );
}

/// SNAT + DNAT straddling pair: verifies `reverse_session_key(&row.key,
/// row.decision.nat)` derives the forward companion from the reaped NAT reverse
/// and reaps/Closes both halves atomically in one pass.
#[test]
fn straddling_nat_pair_reaps_both_halves_atomically_19037() {
    let t0 = 1_000 * SEC;
    let mut table = SessionTable::new();
    let forward = udp_key(3);
    let fwd_nat = NatDecision {
        rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))),
        rewrite_dst: Some(IpAddr::V4(Ipv4Addr::new(10, 200, 1, 9))),
        rewrite_src_port: Some(50_123),
        rewrite_dst_port: Some(5353),
        ..NatDecision::default()
    };
    let reverse = reverse_session_key(&forward, fwd_nat);
    let rev_nat = NatDecision {
        rewrite_src: Some(forward.dst_ip),
        rewrite_dst: Some(forward.src_ip),
        rewrite_src_port: Some(forward.dst_port),
        rewrite_dst_port: Some(forward.src_port),
        ..NatDecision::default()
    };
    assert_eq!(
        reverse_session_key(&reverse, rev_nat),
        forward,
        "premise: reverse_session_key is its own inverse under paired NAT decisions"
    );

    let mut fwd_dec = decision();
    fwd_dec.nat = fwd_nat;
    let mut rev_dec = decision();
    rev_dec.nat = rev_nat;

    install_udp_half(&mut table, &reverse, rev_dec, true, t0);
    install_udp_half(&mut table, &forward, fwd_dec, false, t0 + 1_100 * MS);
    let _ = table.drain_deltas(usize::MAX);
    let _ = table.expire_stale_entries(t0);

    let pass_ns = t0 + 61_300 * MS;
    let reaped = table.expire_stale_entries(pass_ns);
    let stats = table.last_pop_stats();
    let closes: Vec<SessionKey> = table
        .drain_deltas(usize::MAX)
        .into_iter()
        .filter(|d| d.kind == SessionDeltaKind::Close)
        .map(|d| d.key)
        .collect();

    assert_eq!(
        reaped.len(),
        2,
        "#19037: NAT straddling pair must reap both halves"
    );
    assert_eq!(closes, vec![forward]);
    assert_eq!(stats.pair_completions, 1);
    assert_eq!(table.len(), 0);
}

/// Negative control: when the companion's hint sits in `now_tick` but its exact
/// deadline has NOT passed yet (`now - last_seen <= expires_after`), pair
/// completion must NOT touch it.
///
/// 1. Established UDP pair: `companion_keeps_alive` keeps reverse alive off the
///    still-live forward half (0 reaps, 0 pair completions).
/// 2. Opening TCP pair with distinct per-zone windows where reverse crosses
///    first (`companion_keeps_alive` declines an unestablished companion):
///    reverse reaps, while the still-live forward in `now_tick` is neither
///    reaped nor spuriously visited/re-bucketed.
#[test]
fn straddling_pair_with_live_companion_in_current_tick_is_not_reaped_early_19037() {
    let t0 = 1_000 * SEC;

    // Part 1: established UDP pair — companion still alive keeps reverse alive.
    {
        let mut table = SessionTable::new();
        let forward = udp_key(4);
        let reverse = reverse_session_key(&forward, NatDecision::default());
        install_udp_half(&mut table, &reverse, decision(), true, t0);
        install_udp_half(&mut table, &forward, decision(), false, t0 + 1_800 * MS);
        let _ = table.expire_stale_entries(t0);

        let pass_ns = t0 + 61_300 * MS;
        let reaped = table.expire_stale_entries(pass_ns);
        let stats = table.last_pop_stats();
        assert!(reaped.is_empty(), "live forward must keep reverse alive");
        assert_eq!(stats.kept_alive_by_companion, 1);
        assert_eq!(stats.pair_completions, 0);
        assert_eq!(table.len(), 2);
    }

    // Part 2: unestablished opening pair with mixed windows where reverse
    // reaps at `t0 + 6.3 s` while forward's deadline (`t0 + 6.8 s`) is in
    // `now_tick` but has NOT passed yet.
    {
        let mut table = SessionTable::new();
        let forward = key_v4();
        let reverse = reverse_session_key(&forward, NatDecision::default());
        let install_ns = t0 + 800 * MS;
        assert!(table.install_with_protocol(
            forward.clone(),
            decision(),
            metadata(),
            install_ns,
            crate::ip_proto::PROTO_TCP,
            crate::tcp_flags::TCP_SYN,
        ));
        let mut rev_md = metadata();
        rev_md.is_reverse = true;
        assert!(table.install_with_protocol(
            reverse.clone(),
            decision(),
            rev_md,
            install_ns,
            crate::ip_proto::PROTO_TCP,
            crate::tcp_flags::TCP_SYN,
        ));
        // Reverse deadline: t0 + 5.8 s (tick t0+5); forward deadline: t0 + 6.8 s (tick t0+6).
        table
            .entry_by_key_mut(&reverse)
            .expect("rev")
            .expires_after_ns = 5 * SEC;
        table.push_to_wheel(&reverse, install_ns);
        table
            .entry_by_key_mut(&forward)
            .expect("fwd")
            .expires_after_ns = 6 * SEC;
        table.push_to_wheel(&forward, install_ns);
        let _ = table.expire_stale_entries(install_ns);

        let pass_ns = t0 + 6_300 * MS; // now_tick == t0 + 6
        let reaped = table.expire_stale_entries(pass_ns);
        let stats = table.last_pop_stats();
        assert_eq!(reaped.len(), 1, "only crossed reverse may reap");
        assert_eq!(reaped[0].key, reverse);
        assert_eq!(
            stats.pair_completions, 0,
            "#19037: still-live companion in now_tick must not be visited by pair completion"
        );
        assert_eq!(
            stats.re_bucketed, 0,
            "#19037: still-live companion must not be spuriously re-bucketed"
        );
        assert!(table.entry_by_key(&forward).is_some());
    }
}

/// #18742 floor preservation: when the forward half of a completed local TCP
/// pair is still inside its #18742 retention floor, pair completion must NOT
/// reap it early:
/// 1. Already deferred to `tick > now_tick`: skipped (`pair_completions == 0`,
///    no extra `node_served` probe).
/// 2. Unpopped in `now_tick` before floor end: classified once, stays kept with
///    zero duplicate `WheelEntry` (`re_bucketed == 0`), and reaps cleanly on
///    the next pass (`scanned == 1`, `dropped_gone == 0`, `dropped_stale == 0`).
/// 3. Popped from `k - 1` and deferred into `now_tick` earlier in the SAME pass
///    before reverse reaps: skipped by `owed_pair_companions` (`pair_completions
///    == 0`, no same-pass double probe).
#[test]
fn straddling_pair_preserves_18742_retention_floor_19037() {
    let t0 = 1_000 * SEC;
    let cadence = 30 * SEC;
    let window = 5 * SEC; // retention_floor_ns = 31 s
    let mut table = SessionTable::new();
    let forward = key_v4();
    let reverse = super::tests::install_forward_reverse_pair(
        &mut table,
        &forward,
        t0,
        crate::tcp_flags::TCP_SYN,
    );
    assert!(
        table
            .lookup_with_origin(
                &reverse,
                t0 + MS,
                crate::tcp_flags::TCP_SYN | crate::tcp_flags::TCP_ACK,
            )
            .is_some()
    );
    table.account_packet(
        &reverse,
        60,
        crate::tcp_flags::TCP_SYN | crate::tcp_flags::TCP_ACK,
        0,
    );
    assert!(
        table
            .lookup_with_origin(&forward, t0 + 2 * MS, crate::tcp_flags::TCP_ACK)
            .is_some()
    );
    table.account_packet(&forward, 52, crate::tcp_flags::TCP_ACK, 0);
    let session_id = table.session_id_for(&forward);

    // Reverse last_seen at t0 (floor ends at t0 + 31.0 s -> tick t0+31).
    // Forward last_seen at t0 + 2.0 s (floor ends at t0 + 33.0 s -> tick t0+33).
    {
        let r = table.entry_by_key_mut(&reverse).expect("rev");
        r.last_seen_ns = t0;
        r.last_packet_seen_ns = t0;
        r.expires_after_ns = window;
    }
    table.push_to_wheel(&reverse, t0);
    {
        let f = table.entry_by_key_mut(&forward).expect("fwd");
        f.last_seen_ns = t0 + 2 * SEC;
        f.expires_after_ns = window;
    }
    table.push_to_wheel(&forward, t0 + 2 * SEC);

    let probes = Cell::new(0u64);
    let node_served = |_: &SessionKey| {
        probes.set(probes.get() + 1);
        NodeServedEvidence {
            handshake_wire: TcpHandshakeState::Established.to_wire(),
            shared_established: true,
            shared_incarnation: Some((session_id, 0)),
            shared_served: Some(100),
            shared_evidence_max_cadence_ns: Some(cadence),
            ..NodeServedEvidence::default()
        }
    };
    let forwards = |_: i32| true;
    let epoch = |_: i32| 0u32;
    let ha = ha_ctx(&node_served, &forwards, &epoch);

    let _ = table.expire_stale_entries_ha(t0, Some(&ha));
    // Advance past both 5 s idle windows at once so neither half refreshes the
    // other via `companion_keeps_alive`; both independently defer under #18742
    // (reverse to tick t0+31, forward to tick t0+33).
    let _ = table.expire_stale_entries_ha(t0 + 8_300 * MS, Some(&ha));
    assert!(table.entry_by_key(&reverse).is_some());
    assert!(table.entry_by_key(&forward).is_some());
    let _ = table.drain_deltas(usize::MAX);

    // At t0 + 32.3 s (now_tick = t0 + 32): reverse's floor (31 s) has elapsed
    // and its hint in tick t0+31 pops, so reverse reaps. Forward was already
    // deferred to tick t0+33 (> now_tick) and its age is 30.3 s < 31 s.
    probes.set(0);
    let reaped = table.expire_stale_entries_ha(t0 + 32_300 * MS, Some(&ha));
    let stats = table.last_pop_stats();
    let closes: Vec<SessionKey> = table
        .drain_deltas(usize::MAX)
        .into_iter()
        .filter(|d| d.kind == SessionDeltaKind::Close)
        .map(|d| d.key)
        .collect();
    assert_eq!(
        reaped.len(),
        1,
        "only reverse past its #18742 floor may reap"
    );
    assert_eq!(reaped[0].key, reverse);
    assert!(
        closes.is_empty(),
        "#18742: forward kept by retention floor must NOT emit Close"
    );
    assert!(
        table.entry_by_key(&forward).is_some(),
        "#18742: forward inside retention floor must survive reverse reap"
    );
    assert_eq!(
        stats.pair_completions, 0,
        "#19037: companion already deferred to tick > now_tick must not be spuriously revisited"
    );
    assert_eq!(
        probes.get(),
        1,
        "#19037: node_served must be probed only for the popped reverse, not re-probed for the deferred forward"
    );

    // Now test the exact floor-straddle boundary: forward's floor ends inside
    // `now_tick` at `t0 + 31.5 s` (wheel_tick == now_tick), pass at `t0 + 31.3 s`
    // while reverse reaps from tick `t0 + 30`. Forward IS visited through
    // classification, hits the #18742 floor (`30.8 s < 31 s`), and stays KEPT.
    let mut table2 = SessionTable::new();
    let fwd2 = key_v4();
    let rev2 = super::tests::install_forward_reverse_pair(
        &mut table2,
        &fwd2,
        t0,
        crate::tcp_flags::TCP_SYN,
    );
    assert!(
        table2
            .lookup_with_origin(
                &rev2,
                t0 + MS,
                crate::tcp_flags::TCP_SYN | crate::tcp_flags::TCP_ACK,
            )
            .is_some()
    );
    table2.account_packet(
        &rev2,
        60,
        crate::tcp_flags::TCP_SYN | crate::tcp_flags::TCP_ACK,
        0,
    );
    assert!(
        table2
            .lookup_with_origin(&fwd2, t0 + 2 * MS, crate::tcp_flags::TCP_ACK)
            .is_some()
    );
    table2.account_packet(&fwd2, 52, crate::tcp_flags::TCP_ACK, 0);
    let sid2 = table2.session_id_for(&fwd2);
    {
        let r = table2.entry_by_key_mut(&rev2).expect("rev2");
        r.last_seen_ns = t0 - SEC; // floor ends at t0 + 30.0 s (tick t0+30)
        r.last_packet_seen_ns = t0 - SEC;
        r.expires_after_ns = window;
    }
    table2.push_to_wheel(&rev2, t0);
    {
        let f = table2.entry_by_key_mut(&fwd2).expect("fwd2");
        f.last_seen_ns = t0 + 500 * MS; // floor ends at t0 + 31.5 s (tick t0+31)
        f.expires_after_ns = window;
    }
    table2.push_to_wheel(&fwd2, t0 + 500 * MS);
    let node_served2 = |_: &SessionKey| NodeServedEvidence {
        handshake_wire: TcpHandshakeState::Established.to_wire(),
        shared_established: true,
        shared_incarnation: Some((sid2, 0)),
        shared_served: Some(100),
        shared_evidence_max_cadence_ns: Some(cadence),
        ..NodeServedEvidence::default()
    };
    let ha2 = ha_ctx(&node_served2, &forwards, &epoch);
    let _ = table2.expire_stale_entries_ha(t0, Some(&ha2));
    let _ = table2.expire_stale_entries_ha(t0 + 6_300 * MS, Some(&ha2));
    let _ = table2.drain_deltas(usize::MAX);

    let reaped2 = table2.expire_stale_entries_ha(t0 + 31_300 * MS, Some(&ha2));
    let stats2 = table2.last_pop_stats();
    assert_eq!(reaped2.len(), 1);
    assert_eq!(reaped2[0].key, rev2);
    assert_eq!(
        stats2.re_bucketed, 0,
        "#19037: unpopped now_tick companion deferred back into now_tick must not push a duplicate WheelEntry"
    );
    assert!(
        table2.entry_by_key(&fwd2).is_some(),
        "#18742: forward visited in now_tick before its floor deadline must remain kept"
    );
    assert!(
        table2
            .drain_deltas(usize::MAX)
            .into_iter()
            .all(|d| d.kind != SessionDeltaKind::Close),
        "#18742: kept forward must emit no Close"
    );

    // Step to t0 + 32.3 s (now_tick = t0 + 32): the single original queued hint
    // in tick t0+31 pops, reaps fwd2, and emits its Close with zero duplicate
    // gone/stale hints.
    let reaped2_next = table2.expire_stale_entries_ha(t0 + 32_300 * MS, Some(&ha2));
    let stats2_next = table2.last_pop_stats();
    let closes2_next: Vec<SessionKey> = table2
        .drain_deltas(usize::MAX)
        .into_iter()
        .filter(|d| d.kind == SessionDeltaKind::Close)
        .map(|d| d.key)
        .collect();
    assert_eq!(reaped2_next.len(), 1);
    assert_eq!(reaped2_next[0].key, fwd2);
    assert_eq!(closes2_next, vec![fwd2]);
    assert_eq!(
        stats2_next.scanned, 1,
        "#19037: tick t0+31 must hold exactly one WheelEntry (no duplicate)"
    );
    assert_eq!(stats2_next.dropped_gone, 0);
    assert_eq!(stats2_next.dropped_stale, 0);
    assert_eq!(table2.len(), 0);

    // Part 3: forward is popped from `'ticks` BEFORE reverse in the SAME pass,
    // defers into `now_tick`, and then reverse reaps. `owed_pair_companions`
    // must skip forward so it is never classified/probed a second time in the
    // same call.
    let mut table3 = SessionTable::new();
    let fwd3 = key_v4();
    let rev3 = super::tests::install_forward_reverse_pair(
        &mut table3,
        &fwd3,
        t0,
        crate::tcp_flags::TCP_SYN,
    );
    assert!(
        table3
            .lookup_with_origin(
                &rev3,
                t0 + MS,
                crate::tcp_flags::TCP_SYN | crate::tcp_flags::TCP_ACK,
            )
            .is_some()
    );
    table3.account_packet(
        &rev3,
        60,
        crate::tcp_flags::TCP_SYN | crate::tcp_flags::TCP_ACK,
        0,
    );
    assert!(
        table3
            .lookup_with_origin(&fwd3, t0 + 2 * MS, crate::tcp_flags::TCP_ACK)
            .is_some()
    );
    table3.account_packet(&fwd3, 52, crate::tcp_flags::TCP_ACK, 0);
    let sid3 = table3.session_id_for(&fwd3);
    // Schedule fwd3 at tick t0+4 (pops first) and rev3 at tick t0+5 (pops second).
    {
        let f = table3.entry_by_key_mut(&fwd3).expect("fwd3");
        f.last_seen_ns = t0 + 500 * MS; // floor ends at t0 + 31.5 s -> defers into tick t0+31
        f.expires_after_ns = 4 * SEC;
    }
    table3.push_to_wheel(&fwd3, t0);
    {
        let r = table3.entry_by_key_mut(&rev3).expect("rev3");
        r.last_seen_ns = t0 - SEC; // floor ends at t0 + 30.0 s -> reaps at t0 + 31.3 s
        r.last_packet_seen_ns = t0 - SEC;
        r.expires_after_ns = 6 * SEC;
    }
    table3.push_to_wheel(&rev3, t0);

    let probes3 = Cell::new(0u64);
    let node_served3 = |_: &SessionKey| {
        probes3.set(probes3.get() + 1);
        NodeServedEvidence {
            handshake_wire: TcpHandshakeState::Established.to_wire(),
            shared_established: true,
            shared_incarnation: Some((sid3, 0)),
            shared_served: Some(100),
            shared_evidence_max_cadence_ns: Some(cadence),
            ..NodeServedEvidence::default()
        }
    };
    let ha3 = ha_ctx(&node_served3, &forwards, &epoch);
    let _ = table3.expire_stale_entries_ha(t0, Some(&ha3));
    let _ = table3.drain_deltas(usize::MAX);

    probes3.set(0);
    let reaped3 = table3.expire_stale_entries_ha(t0 + 31_300 * MS, Some(&ha3));
    let stats3 = table3.last_pop_stats();
    assert_eq!(reaped3.len(), 1);
    assert_eq!(reaped3[0].key, rev3);
    assert_eq!(
        stats3.pair_completions, 0,
        "#19037: forward already deferred into now_tick in this pass must not be revisited"
    );
    assert_eq!(stats3.re_bucketed, 1);
    assert_eq!(
        probes3.get(),
        2,
        "#19037: exactly one probe for fwd3 and one for rev3 (no same-pass double probe)"
    );
    assert!(table3.entry_by_key(&fwd3).is_some());

    let reaped3_next = table3.expire_stale_entries_ha(t0 + 32_300 * MS, Some(&ha3));
    let stats3_next = table3.last_pop_stats();
    assert_eq!(reaped3_next.len(), 1);
    assert_eq!(reaped3_next[0].key, fwd3);
    assert_eq!(stats3_next.scanned, 1);
    assert_eq!(stats3_next.dropped_gone, 0);
    assert_eq!(stats3_next.dropped_stale, 0);
    assert_eq!(table3.len(), 0);
}

/// #19063 + #19037: a `SharedPromote` forward row carrying an active restore
/// fence hold whose `until_ns` falls later inside `now_tick` (`wheel_tick ==
/// now_tick`, `now_ns < hold.until_ns`) must be skipped by
/// `owed_pair_companions` when its reverse half reaps from `now_tick - 1`, so
/// `promote_fence_step` never takes a premature `(ha.shared_row)(key)` read
/// before hold end and never duplicates its queued wheel hint.
#[test]
fn straddling_pair_skips_active_19063_promote_fence_hold_19037() {
    let t0 = 1_000 * SEC;
    let cadence = 13 * SEC;
    let mut table = SessionTable::new();
    let forward = udp_key(19_063);
    let reverse = reverse_session_key(&forward, NatDecision::default());

    let mut fwd_md = metadata();
    fwd_md.is_reverse = false;
    assert!(table.install_with_protocol_with_origin(
        forward.clone(),
        decision(),
        fwd_md,
        SessionOrigin::SharedPromote,
        t0,
        crate::ip_proto::PROTO_UDP,
        0,
    ));
    let session_id = table.session_id_for(&forward);
    assert_ne!(session_id, 0);

    let shared_row = |_key: &SessionKey| {
        Some(SharedRowIdentity {
            session_id,
            packets: 5,
            last_served_ns: 0,
        })
    };
    let node_served = |_: &SessionKey| NodeServedEvidence::default();
    let forwards = |_: i32| true;
    let epoch = |_: i32| 0u32;
    let ha = ExpireHaContext {
        node_active: true,
        forwards_rg: &forwards,
        epoch_of: &epoch,
        ceiling_mult: STALE_SYNCED_CEILING_MULT,
        ceiling_abs_ns: STALE_SYNCED_CEILING_ABS_NS,
        node_served: &node_served,
        shared_row: &shared_row,
        fence_evidence_cadence_ns: cadence,
    };

    let _ = table.expire_stale_entries_ha(t0, Some(&ha));
    // Arm the #19063 restore-fence hold at t0 + 61.5 s:
    // until_ns = t0 + 61.5 s + 13 s + 1 s = t0 + 75.5 s -> wheel_tick = t0 + 75.
    let arm_ns = t0 + 61_500 * MS;
    let armed_reaped = table.expire_stale_entries_ha(arm_ns, Some(&ha));
    assert!(
        armed_reaped.is_empty(),
        "premise: forward enters restore-fence hold"
    );
    assert_eq!(table.promote_fence_shared_reads_for_test(), 1);
    let hold = table
        .promote_fence_hold_for(&forward)
        .expect("premise: promote fence hold armed");
    assert_eq!(hold.until_ns, t0 + 75_500 * MS);

    // Install reverse half whose deadline lands in tick t0 + 74 (< now_tick = t0 + 75).
    let mut rev_md = metadata();
    rev_md.is_reverse = true;
    assert!(table.install_with_protocol_with_origin(
        reverse.clone(),
        decision(),
        rev_md,
        SessionOrigin::SharedPromote,
        t0 + 14 * SEC,
        crate::ip_proto::PROTO_UDP,
        0,
    ));
    let _ = table.drain_deltas(usize::MAX);

    // At t0 + 75.3 s (now_tick = t0 + 75 < hold.until_ns = t0 + 75.5 s):
    // reverse reaps from tick t0 + 74; forward's armed hold has NOT ended yet.
    let reaped = table.expire_stale_entries_ha(t0 + 75_300 * MS, Some(&ha));
    let stats = table.last_pop_stats();
    assert_eq!(reaped.len(), 1);
    assert_eq!(reaped[0].key, reverse);
    assert_eq!(
        stats.pair_completions, 0,
        "#19037/#19063: active promote-fence hold must be skipped before until_ns"
    );
    assert_eq!(stats.re_bucketed, 0);
    assert_eq!(
        table.promote_fence_shared_reads_for_test(),
        1,
        "#19037/#19063: no premature shared_row read before hold end"
    );
    assert!(table.entry_by_key(&forward).is_some());
    assert!(
        table
            .drain_deltas(usize::MAX)
            .into_iter()
            .all(|d| d.kind != SessionDeltaKind::Close)
    );

    // Next pass at t0 + 76.3 s (past hold.until_ns): the single queued tick-75
    // hint pops, takes the single hold-end shared read, reaps forward, and
    // emits Close.
    let next_reaped = table.expire_stale_entries_ha(t0 + 76_300 * MS, Some(&ha));
    let next_stats = table.last_pop_stats();
    let closes: Vec<SessionKey> = table
        .drain_deltas(usize::MAX)
        .into_iter()
        .filter(|d| d.kind == SessionDeltaKind::Close)
        .map(|d| d.key)
        .collect();
    assert_eq!(next_reaped.len(), 1);
    assert_eq!(next_reaped[0].key, forward);
    assert_eq!(closes, vec![forward]);
    assert_eq!(
        table.promote_fence_shared_reads_for_test(),
        2,
        "#19063: exactly two shared reads total (crossing + hold end)"
    );
    assert_eq!(next_stats.scanned, 1);
    assert_eq!(next_stats.dropped_gone, 0);
    assert_eq!(next_stats.dropped_stale, 0);
    assert_eq!(table.len(), 0);
}

/// Companion key deduplication: when two distinct reaped entries derive the
/// SAME idle-crossed companion key in `now_tick` (e.g. replaced NAT reverse
/// rows pointing back to the same forward key), `owed_pair_companions` must
/// schedule that companion ONCE (`pair_completions == 1`, zero duplicate probes
/// or re-buckets).
#[test]
fn duplicate_companion_keys_are_deduplicated_in_pair_completion_19037() {
    let t0 = 1_000 * SEC;

    // Case A: UDP forward reaps — deduplicated companion is visited once.
    {
        let mut table = SessionTable::new();
        let forward = udp_key(19_038);
        let rev1 = SessionKey {
            src_ip: forward.dst_ip,
            dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            src_port: forward.dst_port,
            dst_port: 51_001,
            ..forward.clone()
        };
        let rev2 = SessionKey {
            src_ip: forward.dst_ip,
            dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)),
            src_port: forward.dst_port,
            dst_port: 51_002,
            ..forward.clone()
        };
        let rev_nat = NatDecision {
            rewrite_src: Some(forward.dst_ip),
            rewrite_dst: Some(forward.src_ip),
            rewrite_src_port: Some(forward.dst_port),
            rewrite_dst_port: Some(forward.src_port),
            ..NatDecision::default()
        };
        assert_eq!(reverse_session_key(&rev1, rev_nat), forward);
        assert_eq!(reverse_session_key(&rev2, rev_nat), forward);
        assert_ne!(rev1, rev2);

        let mut rev_dec = decision();
        rev_dec.nat = rev_nat;
        install_udp_half(&mut table, &rev1, rev_dec, true, t0);
        install_udp_half(&mut table, &rev2, rev_dec, true, t0);
        install_udp_half(&mut table, &forward, decision(), false, t0 + 1_100 * MS);
        let _ = table.drain_deltas(usize::MAX);
        let _ = table.expire_stale_entries(t0);

        let reaped = table.expire_stale_entries(t0 + 61_300 * MS);
        let stats = table.last_pop_stats();
        let closes: Vec<SessionKey> = table
            .drain_deltas(usize::MAX)
            .into_iter()
            .filter(|d| d.kind == SessionDeltaKind::Close)
            .map(|d| d.key)
            .collect();
        assert_eq!(reaped.len(), 3);
        assert_eq!(closes, vec![forward]);
        assert_eq!(
            stats.pair_completions, 1,
            "#19037: duplicate companion key must be completed once, not twice"
        );
        assert_eq!(stats.dropped_gone, 0);
        assert_eq!(table.len(), 0);
    }

    // Case B: TCP forward kept by #18742 floor in `now_tick` — deduplication
    // prevents a second `node_served` probe and any duplicate re-bucket.
    {
        let cadence = 30 * SEC;
        let window = 5 * SEC;
        let mut table = SessionTable::new();
        let forward = key_v4();
        let rev1 = super::tests::install_forward_reverse_pair(
            &mut table,
            &forward,
            t0,
            crate::tcp_flags::TCP_SYN,
        );
        assert!(
            table
                .lookup_with_origin(
                    &rev1,
                    t0 + MS,
                    crate::tcp_flags::TCP_SYN | crate::tcp_flags::TCP_ACK,
                )
                .is_some()
        );
        table.account_packet(
            &rev1,
            60,
            crate::tcp_flags::TCP_SYN | crate::tcp_flags::TCP_ACK,
            0,
        );
        assert!(
            table
                .lookup_with_origin(&forward, t0 + 2 * MS, crate::tcp_flags::TCP_ACK)
                .is_some()
        );
        table.account_packet(&forward, 52, crate::tcp_flags::TCP_ACK, 0);
        let sid = table.session_id_for(&forward);

        // Second reverse row with NAT pointing back to `forward`.
        let rev2 = SessionKey {
            src_ip: forward.dst_ip,
            dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99)),
            src_port: forward.dst_port,
            dst_port: 55_555,
            ..forward.clone()
        };
        let rev2_nat = NatDecision {
            rewrite_src: Some(forward.dst_ip),
            rewrite_dst: Some(forward.src_ip),
            rewrite_src_port: Some(forward.dst_port),
            rewrite_dst_port: Some(forward.src_port),
            ..NatDecision::default()
        };
        assert_eq!(reverse_session_key(&rev2, rev2_nat), forward);
        let mut rev2_dec = decision();
        rev2_dec.nat = rev2_nat;
        let mut rev2_md = metadata();
        rev2_md.is_reverse = true;
        assert!(table.install_with_protocol(
            rev2.clone(),
            rev2_dec,
            rev2_md,
            t0,
            crate::ip_proto::PROTO_TCP,
            crate::tcp_flags::TCP_ACK,
        ));

        for rev in [&rev1, &rev2] {
            let r = table.entry_by_key_mut(rev).expect("rev");
            r.last_seen_ns = t0 - SEC; // floor ends at t0 + 30.0 s (tick t0+30)
            r.last_packet_seen_ns = t0 - SEC;
            r.expires_after_ns = window;
            table.push_to_wheel(rev, t0);
        }
        {
            let f = table.entry_by_key_mut(&forward).expect("fwd");
            f.last_seen_ns = t0 + 500 * MS; // floor ends at t0 + 31.5 s (tick t0+31)
            f.expires_after_ns = window;
        }
        table.push_to_wheel(&forward, t0 + 500 * MS);

        let probes = Cell::new(0u64);
        let node_served = |_: &SessionKey| {
            probes.set(probes.get() + 1);
            NodeServedEvidence {
                handshake_wire: TcpHandshakeState::Established.to_wire(),
                shared_established: true,
                shared_incarnation: Some((sid, 0)),
                shared_served: Some(100),
                shared_evidence_max_cadence_ns: Some(cadence),
                ..NodeServedEvidence::default()
            }
        };
        let forwards = |_: i32| true;
        let epoch = |_: i32| 0u32;
        let ha = ha_ctx(&node_served, &forwards, &epoch);

        let _ = table.expire_stale_entries_ha(t0, Some(&ha));
        let _ = table.expire_stale_entries_ha(t0 + 6_300 * MS, Some(&ha));
        let _ = table.drain_deltas(usize::MAX);

        probes.set(0);
        let reaped = table.expire_stale_entries_ha(t0 + 31_300 * MS, Some(&ha));
        let stats = table.last_pop_stats();
        assert_eq!(reaped.len(), 2, "both reverses past floor reap");
        assert_eq!(
            stats.pair_completions, 1,
            "#19037: duplicate companion key must be visited once"
        );
        assert_eq!(stats.re_bucketed, 0);
        assert_eq!(
            probes.get(),
            3,
            "#19037: one probe per reaped reverse plus ONE deduplicated probe for forward"
        );
        assert!(table.entry_by_key(&forward).is_some());
    }
}

/// #18780 + #19037 combined: a budget-cut pass that reaps straddling pairs
/// (reverse in tick `k - 1`, forward idle-crossed in tick `k == now_tick`)
/// alongside same-tick due pairs must never split ANY pair across calls and
/// must stay within `2 * EXPIRY_PASS_MAX_REAPS` per call.
#[test]
fn budget_cut_completes_straddling_pairs_in_same_call_19037() {
    let t0 = 1_000 * SEC;
    let mut table = SessionTable::new();
    let total_pairs = (EXPIRY_PASS_MAX_REAPS + 40) as u32;
    let mut pairs = Vec::with_capacity(total_pairs as usize);

    // Every pair straddles: reverse at t0 (tick k - 1), forward at t0 + 1.1 s (tick k).
    for i in 0..total_pairs {
        let forward = udp_key(10_000 + i);
        let reverse = reverse_session_key(&forward, NatDecision::default());
        install_udp_half(&mut table, &reverse, decision(), true, t0);
        install_udp_half(&mut table, &forward, decision(), false, t0 + 1_100 * MS);
        pairs.push((forward, reverse));
    }
    let _ = table.drain_deltas(usize::MAX);
    let _ = table.expire_stale_entries(t0);

    let pass_ns = t0 + 61_300 * MS;
    let mut calls = 0u64;
    let mut total_reaped = 0usize;
    let mut total_cuts = 0usize;
    let mut total_completions = 0usize;
    loop {
        calls += 1;
        assert!(calls <= 16, "budgeted drain must terminate quickly");
        let now = pass_ns + (calls - 1) * 1_000;
        let reaped = table.expire_stale_entries(now);
        let stats = table.last_pop_stats();
        total_reaped += reaped.len();
        total_cuts += stats.budget_cuts;
        total_completions += stats.pair_completions;
        assert!(
            reaped.len() <= 2 * EXPIRY_PASS_MAX_REAPS,
            "#18780/#19037: call {calls} reaped {} rows (bound {})",
            reaped.len(),
            2 * EXPIRY_PASS_MAX_REAPS
        );
        let closed: Vec<SessionKey> = table
            .drain_deltas(usize::MAX)
            .into_iter()
            .filter(|d| d.kind == SessionDeltaKind::Close)
            .map(|d| d.key)
            .collect();
        for (forward, reverse) in &pairs {
            let rev_probe = table.probe_with_origin_expiry(reverse, now);
            let fwd_probe = table.probe_with_origin_expiry(forward, now);
            assert!(
                !(matches!(rev_probe, SessionExpiryProbe::Absent)
                    && matches!(fwd_probe, SessionExpiryProbe::IdleCrossed)),
                "#19037: call {calls} left straddling pair split (reverse=Absent, forward=IdleCrossed)"
            );
            if reaped.iter().any(|e| e.key == *reverse) {
                assert!(
                    closed.contains(forward),
                    "#19037: reaped reverse must have forward Closed in call {calls}"
                );
            }
        }
        if !table.expiry_backlog() {
            break;
        }
    }

    assert_eq!(total_reaped, 2 * total_pairs as usize);
    assert_eq!(total_cuts, 1, "premise: cohort exceeds one call budget");
    assert_eq!(total_completions, total_pairs as usize);
    assert_eq!(table.len(), 0);
}
