//! #19046: restore close fence tied to packet admission (publication-lag window).
//!
//! Hosted as a submodule of `restore_fence_19063_tests` so it shares the
//! production `Fixture` without modifying the tail of `restore_fence_19063_tests.rs`.

use super::*;

/// #19046 exact reproduction schedule (originally `late_service_inside_the_hold_must_survive_19026`):
/// 1. Worker 0 restores incarnation `id` at `t0` (60 s window).
/// 2. Worker 1 installs the same incarnation at `t0 + 20 s` (60 s window).
/// 3. Worker 0 crosses and arms its restore-fence hold at ~`t0 + 61 s`.
/// 4. Worker 1 starts serving every second at `t0 + 73 s`, with its next
///    ct-slice restamp scheduled only at `t0 + 82 s`.
/// 5. Worker 0's hold ends at ~`t0 + 75..76 s`. Because packet admission on
///    worker 1 advances the per-incarnation live-served clock immediately,
///    worker 0 sees live service and keeps the session: zero HA or RT_FLOW Closes.
#[test]
fn late_service_inside_the_hold_must_survive_19046() {
    let mut f = Fixture::with_key(0, udp_v4_key());
    let t0 = f.t0;
    let id = f.row.session_id;
    let key = f.row.key.clone();
    // Only worker 0 restores at t0 (workers 1 & 2 not yet restored).
    f.alive[1] = false;
    f.alive[2] = false;
    f.activate(t0);
    assert!(f.has_row(0) && !f.has_row(1));
    f.rounds(t0, t0 + 20 * SEC);

    // At t0 + 20s, worker 1 installs the same SharedPromote incarnation
    // (e.g. a later prewarm reaching a previously refusing worker).
    f.alive[1] = true;
    assert!(
        f.workers[1]
            .table
            .upsert_synced_with_origin(f.row.clone().into_session_install(t0 + 20 * SEC), true,)
    );
    assert_eq!(
        f.workers[1]
            .table
            .entry_with_origin(&key)
            .map(|(_, _, o)| o),
        Some(SessionOrigin::SharedPromote),
        "FIXTURE: worker 1 installed the same SharedPromote incarnation at t0+20s"
    );

    // Advance through worker 0's crossing (+61s) into its hold until +72s.
    f.rounds(t0 + 20 * SEC, t0 + 72 * SEC);
    assert!(
        f.workers[0].table.promote_fence_hold_for(&key).is_some(),
        "FIXTURE: worker 0 armed its restore-fence hold before worker 1 starts serving"
    );

    // Worker 1 starts serving every second at +73s; ct-slice publishes only at +82s.
    let mut now = t0 + 72 * SEC;
    while now < t0 + 100 * SEC {
        now += SEC;
        let restamp = now == t0 + 82 * SEC;
        f.serve(1, now, restamp);
        f.round(now);
        assert_eq!(
            (f.ha_closes(), f.rt_flow_closes(id)),
            (0, 0),
            "#19046: worker 0 closed a session worker 1 started serving inside the hold (t=t0+{}s)",
            (now - t0) / SEC
        );
    }
    assert!(f.shared_present(), "shared row survives");
    assert!(f.has_row(0) && f.has_row(1), "both workers' copies survive");
}

/// #19046 boundary: a single packet admitted on worker 2 just 1 ms before
/// worker 0's restore-fence hold ends — with ZERO ct-slice restamp — must keep
/// the session alive across slow-path forward, slow-path reverse (with and
/// without forward companion), and flow-cache hits (forward, reverse, non-droppable,
/// and droppable-admitted). A dropped flow-cache hit (rolled back before
/// admission) must NOT stamp the live clock and must still let an idle session
/// close cleanly.
#[test]
fn single_late_packet_before_hold_end_survives_slow_and_cache_paths_19046() {
    const MS: u64 = 1_000_000;
    for mode in [
        "slow_forward",
        "slow_reverse_with_forward",
        "slow_reverse_only",
        "cache_non_droppable",
        "cache_reverse_with_forward",
        "cache_droppable_admitted",
        "cache_droppable_rolled_back",
    ] {
        let mut f = Fixture::with_key(0, udp_v4_key());
        let t0 = f.t0;
        let key = f.row.key.clone();
        let reverse = crate::session::reverse_session_key(&key, f.row.decision.nat);
        let id = f.row.session_id;
        // Activate workers 0 and 1 at t0; worker 2 installs at t0+20s so its
        // own copy is still live inside workers 0/1's hold.
        f.alive[2] = false;
        f.activate(t0);
        f.rounds(t0, t0 + 20 * SEC);
        f.alive[2] = true;
        assert!(f.workers[2].table.upsert_synced_with_origin(
            f.row.clone().into_session_install(t0 + 20 * SEC),
            true,
        ));
        let mut rev_row = f.row.clone();
        rev_row.key = reverse.clone();
        rev_row.metadata.is_reverse = true;
        assert!(
            f.workers[2]
                .table
                .upsert_synced_with_origin(rev_row.into_session_install(t0 + 20 * SEC), true,)
        );
        if mode == "slow_reverse_only" {
            f.workers[2].table.delete(&key);
            assert!(
                !f.has_row(2) && f.workers[2].table.entry_with_origin(&reverse).is_some(),
                "FIXTURE ({mode}): worker 2 holds only the reverse half"
            );
        }

        // Advance until worker 0 arms its restore-fence hold.
        let mut now = t0 + 20 * SEC;
        let hold_until = loop {
            now += SEC;
            f.round(now);
            if let Some(hold) = f.workers[0].table.promote_fence_hold_for(&key) {
                break hold.until_ns;
            }
            assert!(
                now < t0 + 80 * SEC,
                "FIXTURE ({mode}): worker 0 must arm hold"
            );
        };
        assert!(
            hold_until > now + SEC,
            "FIXTURE ({mode}): hold has room for late packet"
        );
        let late_pkt_ns = hold_until - MS;

        // Admit (or roll back) a single packet on worker 2 at hold_until - 1ms,
        // with NO ct-slice restamp.
        match mode {
            "slow_forward" => {
                assert!(
                    f.workers[2]
                        .table
                        .lookup_with_origin(&key, late_pkt_ns, 0)
                        .is_some()
                );
                f.workers[2]
                    .table
                    .account_packet_at(&key, 64, 0, 0, late_pkt_ns);
            }
            "slow_reverse_with_forward" | "slow_reverse_only" => {
                assert!(
                    f.workers[2]
                        .table
                        .lookup_with_origin(&reverse, late_pkt_ns, 0)
                        .is_some()
                );
                f.workers[2]
                    .table
                    .account_packet_at(&reverse, 64, 0, 0, late_pkt_ns);
            }
            "cache_non_droppable" => {
                assert!(
                    f.workers[2]
                        .table
                        .probe_hit_deferring_state_update_with_ack_rollback(
                            &key,
                            late_pkt_ns,
                            64,
                            0,
                            0,
                            0,
                            None,
                            false,
                        )
                );
                f.workers[2].table.emit_probe_hit_state_update(&key);
            }
            "cache_reverse_with_forward" => {
                assert!(
                    f.workers[2]
                        .table
                        .probe_hit_deferring_state_update_with_ack_rollback(
                            &reverse,
                            late_pkt_ns,
                            64,
                            0,
                            0,
                            0,
                            None,
                            false,
                        )
                );
                f.workers[2].table.emit_probe_hit_state_update(&reverse);
            }
            "cache_droppable_admitted" => {
                assert!(
                    f.workers[2]
                        .table
                        .probe_hit_deferring_state_update_with_ack_rollback(
                            &key,
                            late_pkt_ns,
                            64,
                            0,
                            0,
                            0,
                            None,
                            true,
                        )
                );
                f.workers[2].table.emit_probe_hit_state_update(&key);
            }
            "cache_droppable_rolled_back" => {
                assert!(
                    f.workers[2]
                        .table
                        .probe_hit_deferring_state_update_with_ack_rollback(
                            &key,
                            late_pkt_ns,
                            64,
                            0,
                            0,
                            0,
                            None,
                            true,
                        )
                );
                assert!(
                    !f.workers[2].table.rollback_dropped_probe_hit(&key, 64, 0),
                    "UDP rollback has no deferred TCP state update"
                );
            }
            _ => unreachable!(),
        }

        // Step across hold_until + 5s (well past worker 0/1's hold end).
        f.rounds(now, hold_until + 5 * SEC);
        if mode == "cache_droppable_rolled_back" {
            assert!(
                f.ha_closes() >= 1 && f.rt_flow_closes(id) >= 1,
                "#19046 ({mode}): a dropped/rolled-back cache hit must not keep an idle session alive"
            );
        } else {
            assert_eq!(
                (f.ha_closes(), f.rt_flow_closes(id)),
                (0, 0),
                "#19046 ({mode}): single packet 1ms before hold end must keep session alive"
            );
            assert!(f.shared_present(), "{mode}: shared row survives");
            assert!(
                f.workers[2]
                    .table
                    .entry_with_origin(if mode == "slow_reverse_only" {
                        &reverse
                    } else {
                        &key
                    })
                    .is_some(),
                "{mode}: worker 2's serving row survives"
            );
        }
    }
}

/// #19046 throttle boundary + idle leak check (non-tautological):
/// `burst_t0` lands at `t0 + 50 s` so `burst_t0 + window` (`t0 + 110 s`) extends
/// well past workers 0/1's `~t0 + 75 s` `#19063` hold with ZERO ct-slice restamp.
/// Explicitly pins the 250 ms throttle edge (`-1 ns` throttled, `+0 ns` advances)
/// and verifies clean retirement plus `!live_served_clocks.has_any()` once idle.
#[test]
fn throttled_burst_then_idle_still_closes_cleanly_19046() {
    let mut f = Fixture::with_key(0, udp_v4_key());
    let t0 = f.t0;
    f.activate(t0);
    let key = f.row.key.clone();
    let id = f.row.session_id;
    let window = f.window_ns();
    assert!(
        f.indexes.live_served_clocks.has_any(),
        "FIXTURE: SharedPromote publish registered a live-served clock"
    );

    let burst_t0 = t0 + 50 * SEC;
    let throttled_t = burst_t0 + crate::session::LIVE_SERVED_THROTTLE_NS - 1;
    let advanced_t = burst_t0 + crate::session::LIVE_SERVED_THROTTLE_NS;
    f.rounds(t0, t0 + 49 * SEC);
    f.serve(2, burst_t0, false);
    assert_eq!(
        f.indexes.live_served_clocks.read_for_incarnation(&key, id),
        burst_t0,
        "#19046: first admitted packet stamps live clock immediately"
    );
    f.serve(2, throttled_t, false);
    assert_eq!(
        f.indexes.live_served_clocks.read_for_incarnation(&key, id),
        burst_t0,
        "#19046: packet inside 250 ms throttle window must not bounce shared atomic"
    );
    f.serve(2, advanced_t, false);
    assert_eq!(
        f.indexes.live_served_clocks.read_for_incarnation(&key, id),
        advanced_t,
        "#19046: packet at 250 ms throttle boundary advances shared atomic"
    );

    // Survives past workers 0/1's ~t0+75s hold all the way through burst_t0 + window.
    f.rounds(t0 + 50 * SEC, burst_t0 + window);
    assert_eq!(
        (f.ha_closes(), f.rt_flow_closes(id)),
        (0, 0),
        "#19046: active burst keeps restored copies alive past initial hold through window"
    );

    // Once quiet past window + hold, closes cleanly with zero leaks and empty registry.
    let horizon = advanced_t + 3 * window + 40 * SEC;
    f.rounds(burst_t0 + window, horizon);
    let (ha, rt) = (f.ha_closes(), f.rt_flow_closes(id));
    assert!(
        (1..=WORKERS).contains(&ha),
        "HA Close emitted once idle: {ha}"
    );
    assert!(
        (1..=WORKERS).contains(&rt),
        "RT_FLOW Close emitted once idle: {rt}"
    );
    assert!(!f.shared_present(), "shared row retired");
    for w in 0..WORKERS {
        assert!(!f.has_row(w), "worker {w}'s copy retired");
    }
    assert!(
        !f.indexes.live_served_clocks.has_any(),
        "#19046: retiring the shared row must clear live_served_clocks back to !has_any()"
    );
}

/// #19046 terminal close filter: a `TCP_RST` packet, an `entry.reset` row, or a
/// `TIME_WAIT` (`fin_own && fin_peer`) row must NEVER stamp `LiveServedClock` on
/// either slow-path (`account_packet_at`) or flow-cache (`probe_hit_*`) hits,
/// whereas a single-FIN half-close MUST stamp it.
#[test]
fn terminal_tcp_rows_and_rst_never_stamp_live_clock_while_half_close_does_19046() {
    let fin = crate::tcp_flags::TCP_FIN | crate::tcp_flags::TCP_ACK;
    let rst = crate::tcp_flags::TCP_RST | crate::tcp_flags::TCP_ACK;
    let ack = crate::tcp_flags::TCP_ACK;

    for path in ["slow", "cache"] {
        // 1. Raw TCP_RST packet on open forward row -> clock stays 0.
        {
            let mut f = Fixture::new(0);
            let t0 = f.t0;
            f.activate(t0);
            let key = f.row.key.clone();
            let id = f.row.session_id;
            let hit_ns = t0 + 5 * SEC;
            if path == "slow" {
                assert!(
                    f.workers[2]
                        .table
                        .lookup_with_origin(&key, hit_ns, rst)
                        .is_some()
                );
                f.workers[2]
                    .table
                    .account_packet_at(&key, 64, rst, 0, hit_ns);
            } else {
                assert!(
                    f.workers[2]
                        .table
                        .probe_hit_deferring_state_update_with_ack_rollback(
                            &key, hit_ns, 64, rst, 0, 0, None, false,
                        )
                );
            }
            assert_eq!(
                f.indexes.live_served_clocks.read_for_incarnation(&key, id),
                0,
                "#19046 ({path}): TCP_RST packet must never stamp live clock"
            );
        }

        // 2. `entry.reset == true` row + stray ACK (forward and reverse) -> clock stays 0.
        {
            let mut f = Fixture::new(0);
            let t0 = f.t0;
            f.activate(t0);
            let key = f.row.key.clone();
            let reverse = crate::session::reverse_session_key(&key, f.row.decision.nat);
            let id = f.row.session_id;
            assert!(
                f.workers[2]
                    .table
                    .lookup_with_origin(&key, t0 + SEC, rst)
                    .is_some()
            );
            let stray_ns = t0 + 2 * SEC;
            if path == "slow" {
                let _ = f.workers[2].table.lookup_with_origin(&key, stray_ns, ack);
                f.workers[2]
                    .table
                    .account_packet_at(&key, 64, ack, 0, stray_ns);
                let _ = f.workers[2]
                    .table
                    .lookup_with_origin(&reverse, stray_ns, ack);
                f.workers[2]
                    .table
                    .account_packet_at(&reverse, 64, ack, 0, stray_ns);
            } else {
                let _ = f.workers[2]
                    .table
                    .probe_hit_deferring_state_update_with_ack_rollback(
                        &key, stray_ns, 64, ack, 0, 0, None, false,
                    );
                let _ = f.workers[2]
                    .table
                    .probe_hit_deferring_state_update_with_ack_rollback(
                        &reverse, stray_ns, 64, ack, 0, 0, None, false,
                    );
            }
            assert_eq!(
                f.indexes.live_served_clocks.read_for_incarnation(&key, id),
                0,
                "#19046 ({path}): stray ACKs on a reset row must never stamp live clock"
            );
        }

        // 3. `TIME_WAIT` (`fin_own && fin_peer`) row + stray ACK -> clock stays 0.
        {
            let mut f = Fixture::new(0);
            let t0 = f.t0;
            f.activate(t0);
            let key = f.row.key.clone();
            let reverse = crate::session::reverse_session_key(&key, f.row.decision.nat);
            let id = f.row.session_id;
            assert!(
                f.workers[2]
                    .table
                    .lookup_with_origin(&key, t0 + SEC, fin)
                    .is_some()
            );
            assert!(
                f.workers[2]
                    .table
                    .lookup_with_origin(&reverse, t0 + 2 * SEC, fin)
                    .is_some()
            );
            assert_eq!(
                f.workers[2].table.close_class_wire_for(&key),
                crate::session::TcpCloseClass::TimeWait.to_wire(),
                "FIXTURE: both FINs entered TIME_WAIT"
            );
            let stray_ns = t0 + 3 * SEC;
            if path == "slow" {
                let _ = f.workers[2].table.lookup_with_origin(&key, stray_ns, ack);
                f.workers[2]
                    .table
                    .account_packet_at(&key, 64, ack, 0, stray_ns);
                let _ = f.workers[2]
                    .table
                    .lookup_with_origin(&reverse, stray_ns, ack);
                f.workers[2]
                    .table
                    .account_packet_at(&reverse, 64, ack, 0, stray_ns);
            } else {
                let _ = f.workers[2]
                    .table
                    .probe_hit_deferring_state_update_with_ack_rollback(
                        &key, stray_ns, 64, ack, 0, 0, None, false,
                    );
                let _ = f.workers[2]
                    .table
                    .probe_hit_deferring_state_update_with_ack_rollback(
                        &reverse, stray_ns, 64, ack, 0, 0, None, false,
                    );
            }
            assert_eq!(
                f.indexes.live_served_clocks.read_for_incarnation(&key, id),
                0,
                "#19046 ({path}): stray ACKs on a TIME_WAIT row must never stamp live clock"
            );
        }

        // 4. Control: single-FIN half-close + reply data DOES stamp live clock.
        {
            let mut f = Fixture::new(0);
            let t0 = f.t0;
            f.activate(t0);
            let key = f.row.key.clone();
            let reverse = crate::session::reverse_session_key(&key, f.row.decision.nat);
            let id = f.row.session_id;
            assert!(
                f.workers[2]
                    .table
                    .lookup_with_origin(&key, t0 + SEC, fin)
                    .is_some()
            );
            assert_eq!(
                f.workers[2].table.close_class_wire_for(&key),
                crate::session::TcpCloseClass::Closing.to_wire(),
                "FIXTURE: single FIN entered CLOSING half-close"
            );
            let reply_ns = t0 + 5 * SEC;
            if path == "slow" {
                assert!(
                    f.workers[2]
                        .table
                        .lookup_with_origin(&reverse, reply_ns, ack)
                        .is_some()
                );
                f.workers[2]
                    .table
                    .account_packet_at(&reverse, 128, ack, 0, reply_ns);
            } else {
                assert!(
                    f.workers[2]
                        .table
                        .probe_hit_deferring_state_update_with_ack_rollback(
                            &reverse, reply_ns, 128, ack, 64, 0, None, false,
                        )
                );
            }
            assert_eq!(
                f.indexes.live_served_clocks.read_for_incarnation(&key, id),
                reply_ns,
                "#19046 ({path}): single-FIN half-close reply must stamp live clock"
            );
        }
    }
}

/// #19046 Seat 1 MAJOR #2: reverse-to-forward fold must NOT stamp forward's
/// `LiveServedClock` when (a) the probed reverse row belongs to a different
/// incarnation (`rev.session_id != fwd.session_id`, ABA reuse) or (b) the
/// probed reverse row is terminal (`reset` or `TIME_WAIT`) while forward is
/// still open. Checked on both slow-path (`account_packet_at`) and flow-cache
/// (`probe_hit_*`) hits.
#[test]
fn reverse_fold_rejects_aba_incarnation_mismatch_and_terminal_reverse_19046() {
    let ack = crate::tcp_flags::TCP_ACK;
    for path in ["slow", "cache"] {
        // Case A: ABA incarnation mismatch — forward B (id_b) replaced A (id_a)
        // on worker 2 while reverse A (id_a) survived at R.
        {
            let mut f = Fixture::with_key(0, udp_v4_key());
            let t0 = f.t0;
            f.activate(t0);
            let key = f.row.key.clone();
            let reverse = crate::session::reverse_session_key(&key, f.row.decision.nat);
            let id_a = f.row.session_id;
            let id_b = id_a + 1;
            let mut row_b = f.row.clone();
            row_b.session_id = id_b;
            crate::afxdp::shared_ops::publish_shared_session(
                &f.shared_sessions,
                &f.shared_nat,
                &f.shared_wire,
                &f.indexes,
                &row_b,
            );
            assert!(
                f.workers[2]
                    .table
                    .upsert_synced_with_origin(row_b.into_session_install(t0 + SEC), true)
            );
            assert_eq!(f.workers[2].table.session_id_for(&key), id_b);
            assert_eq!(f.workers[2].table.session_id_for(&reverse), id_a);

            let hit_ns = t0 + 5 * SEC;
            if path == "slow" {
                assert!(
                    f.workers[2]
                        .table
                        .lookup_with_origin(&reverse, hit_ns, 0)
                        .is_some()
                );
                f.workers[2]
                    .table
                    .account_packet_at(&reverse, 64, 0, 0, hit_ns);
            } else {
                assert!(
                    f.workers[2]
                        .table
                        .probe_hit_deferring_state_update_with_ack_rollback(
                            &reverse, hit_ns, 64, 0, 0, 0, None, false,
                        )
                );
            }
            assert_eq!(
                f.indexes
                    .live_served_clocks
                    .read_for_incarnation(&key, id_b),
                0,
                "#19046 ({path}): stale incarnation reverse A must never stamp forward B's live clock"
            );
        }

        // Case B: terminal reverse row (`Reset`) with open forward row of same id.
        {
            let mut f = Fixture::new(0);
            let t0 = f.t0;
            f.activate(t0);
            let key = f.row.key.clone();
            let reverse = crate::session::reverse_session_key(&key, f.row.decision.nat);
            let id = f.row.session_id;
            let mut rev_reset = f.row.clone();
            rev_reset.key = reverse.clone();
            rev_reset.metadata.is_reverse = true;
            rev_reset.origin = SessionOrigin::SyncImport;
            rev_reset.tcp_close_class = crate::session::TcpCloseClass::Reset.to_wire();
            assert!(
                f.workers[2]
                    .table
                    .upsert_synced_with_origin(rev_reset.into_session_install(t0 + SEC), true)
            );
            assert_eq!(
                f.workers[2].table.close_class_wire_for(&key),
                0,
                "FIXTURE: forward row is open"
            );
            assert_eq!(
                f.workers[2].table.close_class_wire_for(&reverse),
                crate::session::TcpCloseClass::Reset.to_wire(),
                "FIXTURE: reverse row is Reset"
            );

            let hit_ns = t0 + 2 * SEC;
            if path == "slow" {
                let _ = f.workers[2].table.lookup_with_origin(&reverse, hit_ns, ack);
                f.workers[2]
                    .table
                    .account_packet_at(&reverse, 64, ack, 0, hit_ns);
            } else {
                let _ = f.workers[2]
                    .table
                    .probe_hit_deferring_state_update_with_ack_rollback(
                        &reverse, hit_ns, 64, ack, 0, 0, None, false,
                    );
            }
            assert_eq!(
                f.indexes.live_served_clocks.read_for_incarnation(&key, id),
                0,
                "#19046 ({path}): terminal reverse row must never fold-stamp forward's live clock"
            );
        }
    }
}

/// #19046 incarnation isolation & non-`SharedPromote` detachment:
/// 1. Direct `id_a -> id_b` replacement (no intervening `id = 0`) detaches A's
///    clock so continuous stale-A service on worker 2 never keeps idle B alive.
/// 2. Unknown `id = 0` between A and B never bridges A's clock into B.
/// 3. Replacing a `SharedPromote` row with a non-`SharedPromote` forward row
///    (new incarnation) or a reverse row detaches the clock and restores
///    `!has_any()`.
#[test]
fn incarnation_replacement_and_non_promote_detach_live_served_clock_19046() {
    // Part 1: direct id_a -> id_b replacement (no id=0 in between).
    {
        let mut f = Fixture::with_key(0, udp_v4_key());
        let t0 = f.t0;
        f.activate(t0);
        let key = f.row.key.clone();
        let id_a = f.row.session_id;
        let id_b = id_a + 1;

        let mut row_b = f.row.clone();
        row_b.session_id = id_b;
        f.row = row_b.clone();
        crate::afxdp::shared_ops::publish_shared_session(
            &f.shared_sessions,
            &f.shared_nat,
            &f.shared_wire,
            &f.indexes,
            &row_b,
        );
        for w in [0usize, 1usize] {
            assert!(
                f.workers[w]
                    .table
                    .upsert_synced_with_origin(row_b.clone().into_session_install(t0), true)
            );
        }
        assert_eq!(f.workers[2].table.session_id_for(&key), id_a);
        assert_eq!(f.workers[0].table.session_id_for(&key), id_b);
        assert_eq!(f.workers[1].table.session_id_for(&key), id_b);

        let horizon = f.idle_close_horizon();
        let mut now = t0;
        while now < horizon {
            now += SEC;
            if f.workers[2].table.session_id_for(&key) == id_a {
                let _ = f.workers[2].table.lookup_with_origin(&key, now, 0);
                f.workers[2].table.account_packet_at(&key, 64, 0, 0, now);
            }
            f.round(now);
        }
        assert!(
            f.rt_flow_closes(id_b) >= 1,
            "#19046: direct id_a -> id_b replacement must isolate live clocks"
        );
        assert!(!f.shared_present());
        assert!(!f.indexes.live_served_clocks.has_any());
    }

    // Part 2: id=0 intermediate never bridges A's clock into B, and a
    // non-SharedPromote replacement detaches B's clock back to !has_any().
    {
        let mut f = Fixture::with_key(0, udp_v4_key());
        let t0 = f.t0;
        f.activate(t0);
        let key = f.row.key.clone();
        let id_a = f.row.session_id;
        let id_b = id_a + 1;
        let id_c = id_a + 2;
        f.serve(2, t0 + 5 * SEC, false);
        assert_eq!(
            f.indexes
                .live_served_clocks
                .read_for_incarnation(&key, id_a),
            t0 + 5 * SEC
        );

        let mut zero_row = f.row.clone();
        zero_row.session_id = 0;
        crate::afxdp::shared_ops::publish_shared_session(
            &f.shared_sessions,
            &f.shared_nat,
            &f.shared_wire,
            &f.indexes,
            &zero_row,
        );
        assert!(
            !f.indexes.live_served_clocks.has_any(),
            "id=0 publish must clear prior incarnation's live clock"
        );

        let mut row_b = f.row.clone();
        row_b.session_id = id_b;
        crate::afxdp::shared_ops::publish_shared_session(
            &f.shared_sessions,
            &f.shared_nat,
            &f.shared_wire,
            &f.indexes,
            &row_b,
        );
        assert_eq!(
            f.indexes
                .live_served_clocks
                .read_for_incarnation(&key, id_b),
            0,
            "B starts with a fresh 0 clock"
        );

        let mut local_c = f.row.clone();
        local_c.session_id = id_c;
        local_c.origin = SessionOrigin::ForwardFlow;
        crate::afxdp::shared_ops::publish_shared_session(
            &f.shared_sessions,
            &f.shared_nat,
            &f.shared_wire,
            &f.indexes,
            &local_c,
        );
        assert!(
            !f.indexes.live_served_clocks.has_any(),
            "non-SharedPromote forward replacement must detach old clock and restore !has_any()"
        );
    }
}

/// #19046 Seat 2 MAJOR #2: `demote_shared_owner_rgs` must detach live-served
/// clocks for demoted RGs so standby RGs release their registry entries and
/// restore `!has_any()`.
#[test]
fn demote_shared_owner_rgs_detaches_live_served_clock_19046() {
    let mut f = Fixture::with_key(0, udp_v4_key());
    let t0 = f.t0;
    f.activate(t0);
    let key = f.row.key.clone();
    let id = f.row.session_id;
    f.serve(2, t0 + 5 * SEC, false);
    assert!(f.indexes.live_served_clocks.has_any());
    assert_eq!(
        f.indexes.live_served_clocks.read_for_incarnation(&key, id),
        t0 + 5 * SEC
    );

    crate::afxdp::shared_ops::demote_shared_owner_rgs(
        &f.shared_sessions,
        &f.shared_nat,
        &f.shared_wire,
        &f.indexes,
        &f.forwarding,
        &f.neighbors,
        &[1],
    );
    assert_eq!(
        f.indexes.live_served_clocks.read_for_incarnation(&key, id),
        0,
        "#19046: demoting owner RG 1 must detach its live-served clock"
    );
    assert!(
        !f.indexes.live_served_clocks.has_any(),
        "#19046: demoting the last SharedPromote RG must restore !has_any()"
    );
}

/// #19046 Seat 1 MAJOR #1: when `handle_upsert_synced` receives a sibling
/// `UpsertSynced` for an active owner RG (`allow_replace_local == false`),
/// `upsert_synced_import` retains a pre-existing local row (returning `false`).
/// `handle_upsert_synced` must still attach the live-served clock to both the
/// retained forward row and its pre-existing reverse companion.
#[test]
fn upsert_synced_retaining_local_row_still_attaches_live_clock_and_companion_19046() {
    let mut f = Fixture::with_key(0, udp_v4_key());
    let t0 = f.t0;
    let key = f.row.key.clone();
    let reverse = crate::session::reverse_session_key(&key, f.row.decision.nat);
    let id = f.row.session_id;

    // Detach registry entries first so worker 1 installs a plain local pair
    // with NO live-served slots yet.
    f.indexes.live_served_clocks.clear();
    assert!(!f.indexes.live_served_clocks.has_any());
    let mut local_fwd = f.row.clone();
    local_fwd.origin = SessionOrigin::ForwardFlow;
    assert!(
        f.workers[1]
            .table
            .upsert_synced_with_origin(local_fwd.into_session_install(t0), true)
    );
    let mut local_rev = f.row.clone();
    local_rev.key = reverse.clone();
    local_rev.metadata.is_reverse = true;
    local_rev.origin = SessionOrigin::ReverseFlow;
    assert!(
        f.workers[1]
            .table
            .upsert_synced_with_origin(local_rev.into_session_install(t0), true)
    );

    // Now publish the SharedPromote incarnation (creating its live clock) and
    // deliver UpsertSynced to worker 1 while RG 1 is active (`allow_replace_local = false`).
    crate::afxdp::shared_ops::publish_shared_session(
        &f.shared_sessions,
        &f.shared_nat,
        &f.shared_wire,
        &f.indexes,
        &f.row,
    );
    assert!(f.indexes.live_served_clocks.has_any());
    {
        let mut q = f.workers[1].queue.lock().expect("worker 1 queue");
        q.push_back(WorkerCommand::UpsertSynced(f.row.clone()));
    }
    f.apply_commands(t0 + SEC);
    // Confirm the local ForwardFlow row was retained (not replaced).
    assert_eq!(
        f.workers[1]
            .table
            .entry_with_origin(&key)
            .map(|(_, _, o)| o),
        Some(SessionOrigin::ForwardFlow),
        "FIXTURE: active-RG UpsertSynced retained the existing local ForwardFlow row"
    );

    // Forward hit on the retained local row stamps the live clock.
    let fwd_hit = t0 + 10 * SEC;
    assert!(
        f.workers[1]
            .table
            .lookup_with_origin(&key, fwd_hit, 0)
            .is_some()
    );
    f.workers[1]
        .table
        .account_packet_at(&key, 64, 0, 0, fwd_hit);
    assert_eq!(
        f.indexes.live_served_clocks.read_for_incarnation(&key, id),
        fwd_hit,
        "#19046: retained local forward row must stamp live clock after UpsertSynced"
    );

    // Delete forward half on worker 1 so reverse-only fallback proves the
    // pre-existing reverse companion was also attached.
    f.workers[1].table.delete(&key);
    let rev_hit = t0 + 15 * SEC;
    assert!(
        f.workers[1]
            .table
            .lookup_with_origin(&reverse, rev_hit, 0)
            .is_some()
    );
    f.workers[1]
        .table
        .account_packet_at(&reverse, 64, 0, 0, rev_hit);
    assert_eq!(
        f.indexes.live_served_clocks.read_for_incarnation(&key, id),
        rev_hit,
        "#19046: pre-existing reverse companion must also be attached after UpsertSynced"
    );
}
