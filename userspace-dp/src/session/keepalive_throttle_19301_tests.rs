//! #19301: Flow-cache keepalive throttle (`SESSION_KEEPALIVE_DIVISOR = 4`)
//! lets `last_seen_ns` lag the last real admitted packet (`last_packet_seen_ns`)
//! by up to `T/4` to avoid per-packet timer-wheel churn. Expiry, liveness,
//! lookup, companion retention, and idle-time reporting MUST consult
//! `effective_last_seen_ns()` so a cache-served session is never reaped or
//! fail-closed after as little as `0.75 * T`, while preserving the `T/4`
//! wheel-relink throttle and the `#10885`/`#14935` fixed close fuses for
//! RST, TIME_WAIT, and FIN-owning bare ACKs.
//!
//! Time is simulated (explicit `now_ns`), never the wall clock (#8218).

use super::tests::{decision, key_v4, metadata};
use super::*;
use crate::ip_proto::{PROTO_ICMP, PROTO_TCP, PROTO_UDP};
use crate::nat::NatDecision;
use crate::tcp_flags::{TCP_ACK, TCP_FIN, TCP_PSH, TCP_RST};
use std::net::{IpAddr, Ipv4Addr};

const SEC: u64 = 1_000_000_000;

fn make_key(proto: u8, src_port: u16, dst_port: u16) -> SessionKey {
    let mut k = key_v4();
    k.protocol = proto;
    k.src_port = src_port;
    k.dst_port = dst_port;
    k
}

fn install_pair(
    table: &mut SessionTable,
    forward: &SessionKey,
    nat: NatDecision,
    app_timeout_ns: Option<u64>,
    now_ns: u64,
    tcp_flags: u8,
) -> SessionKey {
    let mut fwd_dec = decision();
    fwd_dec.nat = nat;
    let mut fwd_meta = metadata();
    fwd_meta.inactivity_timeout_ns = app_timeout_ns;
    assert!(table.install_with_protocol_with_origin(
        forward.clone(),
        fwd_dec,
        fwd_meta,
        SessionOrigin::ForwardFlow,
        now_ns,
        forward.protocol,
        tcp_flags,
    ));
    let session_id = table.session_id_for(forward);
    let reverse = reverse_session_key(forward, nat);
    let mut rev_dec = decision();
    rev_dec.nat = nat.reverse(
        forward.src_ip,
        forward.dst_ip,
        forward.src_port,
        forward.dst_port,
    );
    let mut rev_meta = metadata();
    rev_meta.is_reverse = true;
    rev_meta.inactivity_timeout_ns = app_timeout_ns;
    assert!(
        table.install_with_protocol_with_origin_and_source_nat_with_session_id(
            reverse.clone(),
            rev_dec,
            rev_meta,
            SessionOrigin::ReverseFlow,
            now_ns,
            forward.protocol,
            tcp_flags,
            None,
            session_id,
        )
    );
    let _ = table.drain_deltas(64);
    reverse
}

/// FAIL-ON-REVERT core (#19301): a UDP session (T = 60 s) hit via the
/// flow-cache fused probe at `t0 + T/4 - 1 ns` stays throttled on
/// `last_seen_ns == t0` (zero wheel churn), yet survives liveness probes,
/// slow-path lookup, cache hit, and wheel GC at `t0 + T + 1 ns` (real idle
/// `0.75 * T + 2 ns`), re-bucketing cleanly to `t1 + T` and reaping promptly
/// once real idle crosses `T`.
#[test]
fn udp_cache_hit_inside_quarter_throttle_survives_lookup_probe_and_wheel_19301() {
    let t0 = 100 * SEC;
    let t_timeout = DEFAULT_UDP_SESSION_TIMEOUT_NS; // 60 s
    let quarter = t_timeout / SESSION_KEEPALIVE_DIVISOR; // 15 s
    let t1 = t0 + quarter - 1; // 1 ns below T/4 throttle
    let t2 = t0 + t_timeout + 1; // 0.75 * T + 2 ns real idle since t1
    let zone = metadata().ingress_zone;

    let key = make_key(PROTO_UDP, 40001, 5353);

    // Table A: drives wheel GC and post-GC liveness + eventual reap.
    let mut table_a = SessionTable::new();
    assert!(table_a.install_with_protocol(
        key.clone(),
        decision(),
        metadata(),
        t0,
        PROTO_UDP,
        0,
    ));
    let _ = table_a.drain_deltas(16);

    // Cache hit at t1 = t0 + T/4 - 1 ns: live, but throttled (no touch/wheel push).
    assert!(table_a.probe_hit(&key, t1, 128, 0, 0, 0));
    assert_eq!(
        table_a.last_seen_ns(&key),
        Some(t0),
        "T/4 wheel-churn throttle must leave last_seen_ns at t0 below T/4"
    );

    // At t2 = t0 + T + 1 ns (before GC): every read-only and slow-path liveness
    // probe must recognize the real packet at t1 and NOT fail closed.
    assert!(
        table_a.session_is_live_at(&key, t2),
        "session_is_live_at must stay live at t0 + T + 1ns after hit at t0 + T/4 - 1ns"
    );
    assert!(
        table_a.has_session_hit_at(&key, t2),
        "has_session_hit_at must stay live at t0 + T + 1ns"
    );
    assert!(
        matches!(
            table_a.probe_with_origin_expiry(&key, t2),
            SessionExpiryProbe::Live(_)
        ),
        "probe_with_origin_expiry must return Live, not IdleCrossed"
    );
    assert!(
        matches!(
            table_a.probe_canonical_with_origin_at(&key, t2),
            SessionExpiryProbe::Live(_)
        ),
        "probe_canonical_with_origin_at must return Live"
    );
    assert_eq!(
        table_a.live_ingress_zone_matches_at(&key, t2, zone),
        Some(true),
        "live_ingress_zone_matches_at must remain live"
    );
    assert!(
        matches!(
            table_a.lookup_with_origin_deferring_authority_with_payload(&key, t2, 0, 0),
            SessionExpiryProbe::Live(_)
        ),
        "slow-path lookup must return Live, not IdleCrossed"
    );

    // Wheel sweep past original deadline tick (t0 + T): Case 4 must keep the
    // entry alive and re-bucket it to t1 + T without manufacturing now_ns.
    let gc_at = t0 + t_timeout + 2 * SEC;
    let expired = table_a.expire_stale_entries(gc_at);
    assert!(
        expired.is_empty(),
        "wheel GC must not reap a session whose real idle is 0.75 * T"
    );
    assert!(
        table_a.last_pop_stats().re_bucketed >= 1,
        "wheel GC must re-bucket the surviving entry to t1 + T"
    );
    assert_eq!(
        table_a.last_seen_ns(&key),
        Some(t1),
        "Case 4 re-bucket must sync last_seen_ns to real packet time t1, never now_ns"
    );

    // Still idle until t1 + T + 2 s: must now fail closed and reap promptly,
    // emitting the Close delta with last_seen_ns == t1.
    let past_real_deadline = t1 + t_timeout + 1;
    assert!(
        !table_a.session_is_live_at(&key, past_real_deadline),
        "session must fail closed once real idle since t1 exceeds T"
    );
    let reap_at = t1 + t_timeout + 2 * SEC;
    let reaped = table_a.expire_stale_entries(reap_at);
    assert_eq!(
        reaped.len(),
        1,
        "session must reap promptly once real idle since t1 exceeds T"
    );
    let close_deltas: Vec<_> = table_a
        .drain_deltas(16)
        .into_iter()
        .filter(|d| d.kind == SessionDeltaKind::Close)
        .collect();
    assert_eq!(close_deltas.len(), 1);
    assert_eq!(
        close_deltas[0].last_seen_ns, t1,
        "Close delta must carry the true last packet timestamp t1"
    );

    // Table B: cache hit via probe_hit itself at t2 = t0 + T + 1 ns succeeds
    // AND triggers the throttled touch immediately (since t2 - t0 >= T/4).
    let mut table_b = SessionTable::new();
    assert!(table_b.install_with_protocol(
        key.clone(),
        decision(),
        metadata(),
        t0,
        PROTO_UDP,
        0,
    ));
    assert!(table_b.probe_hit(&key, t1, 128, 0, 0, 0));
    assert_eq!(table_b.last_seen_ns(&key), Some(t0));
    assert!(
        table_b.probe_hit(&key, t2, 128, 0, 0, 0),
        "probe_hit at t0 + T + 1 ns must succeed instead of returning IdleCrossed"
    );
    assert_eq!(
        table_b.last_seen_ns(&key),
        Some(t2),
        "probe_hit past T/4 must now re-stamp last_seen_ns to t2"
    );
}

/// FAIL-ON-REVERT (#19301): `touch_if_stale` itself obeys the same real-packet
/// clock across ICMP (60 s) and reply-promoted custom app timeout (120 s), and
/// `iter_with_idle` / `iter_with_idle_budgeted` report real idle time (`now - t1`).
#[test]
fn touch_if_stale_inside_quarter_throttle_survives_full_timeout_and_reaps_after_19301() {
    let t0 = 200 * SEC;

    // 1. ICMP (60 s default)
    let icmp_key = make_key(PROTO_ICMP, 777, 0);
    let mut table = SessionTable::new();
    assert!(table.install_with_protocol(
        icmp_key.clone(),
        decision(),
        metadata(),
        t0,
        PROTO_ICMP,
        0,
    ));
    let t_icmp = DEFAULT_ICMP_SESSION_TIMEOUT_NS;
    let t1 = t0 + (t_icmp / SESSION_KEEPALIVE_DIVISOR) - 1;
    assert!(table.touch_if_stale(&icmp_key, t1));
    assert_eq!(
        table.last_seen_ns(&icmp_key),
        Some(t0),
        "touch_if_stale must preserve T/4 wheel-relink throttle"
    );

    let t2 = t0 + t_icmp + 1;
    let mut idle_full = None;
    table.iter_with_idle(t2, |k, _, _, idle, _| {
        if k == &icmp_key {
            idle_full = Some(idle);
        }
    });
    assert_eq!(
        idle_full,
        Some(t2 - t1),
        "iter_with_idle must report real idle time since t1"
    );
    let mut idle_budgeted = None;
    let _ = table.iter_with_idle_budgeted(0, 64, t2, |k, _, _, idle, _, _| {
        if k == &icmp_key {
            idle_budgeted = Some(idle);
        }
    });
    assert_eq!(
        idle_budgeted,
        Some(t2 - t1),
        "iter_with_idle_budgeted (show flow session) must report real idle time since t1"
    );

    assert!(table.session_is_live_at(&icmp_key, t2));
    assert!(
        table.expire_stale_entries(t0 + t_icmp + 2 * SEC).is_empty(),
        "ICMP session must survive GC at t0 + T + 2 s"
    );
    assert_eq!(
        table.expire_stale_entries(t1 + t_icmp + 2 * SEC).len(),
        1,
        "ICMP session must reap after t1 + T"
    );

    // 2. UDP with custom app inactivity-timeout (120 s), promoted by reverse reply (#19302)
    let app_timeout = 120 * SEC;
    let fwd = make_key(PROTO_UDP, 41000, 9000);
    let mut table = SessionTable::new();
    let rev = install_pair(
        &mut table,
        &fwd,
        NatDecision::default(),
        Some(app_timeout),
        t0,
        0,
    );
    // Reverse reply promotes both halves to 120 s at t_reply.
    let t_reply = t0 + 2 * SEC;
    assert!(table.lookup(&rev, t_reply, 0).is_some());
    assert_eq!(table.entry_by_key(&fwd).unwrap().expires_after_ns, app_timeout);

    // Cache hit at t_reply + 120s/4 - 1 ns = t_reply + 30s - 1 ns.
    let t_hit = t_reply + (app_timeout / SESSION_KEEPALIVE_DIVISOR) - 1;
    assert!(table.touch_if_stale(&fwd, t_hit));
    assert_eq!(table.last_seen_ns(&fwd), Some(t_reply));

    // At t_reply + 120s + 1 ns, forward is still live and touch_if_stale re-stamps last_seen_ns.
    let t_check = t_reply + app_timeout + 1;
    assert!(table.session_is_live_at(&fwd, t_check));
    assert!(table.touch_if_stale(&fwd, t_check));
    assert_eq!(
        table.last_seen_ns(&fwd),
        Some(t_check),
        "touch_if_stale at t_reply + T + 1 ns must now re-stamp last_seen_ns"
    );
}

/// FAIL-ON-REVERT (#19301): TCP established SNAT flow hit via cache inside T/4
/// survives all NAT/wire/fragment/strict-pre-handshake liveness probes at
/// `t0 + T + 1 ns`, keeps its quiet reverse companion alive via
/// `companion_keeps_alive`, and reaps both halves cleanly once `t1 + T` passes.
#[test]
fn tcp_established_and_nat_probes_respect_last_packet_seen_across_throttle_19301() {
    let t0 = 500 * SEC;
    let t_tcp = DEFAULT_TCP_SESSION_TIMEOUT_NS; // 1800 s
    let t1 = t0 + (t_tcp / SESSION_KEEPALIVE_DIVISOR) - 1; // t0 + 450 s - 1 ns
    let t2 = t0 + t_tcp + 1; // 1350 s + 2 ns real idle

    let fwd = make_key(PROTO_TCP, 50000, 443);
    let snat = NatDecision {
        rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10))),
        rewrite_src_port: Some(60000),
        ..NatDecision::default()
    };
    let mut table = SessionTable::new();
    let rev = install_pair(&mut table, &fwd, snat, None, t0, TCP_ACK);
    assert_eq!(table.entry_by_key(&fwd).unwrap().expires_after_ns, t_tcp);

    // Forward cache hit at t1 (throttled: last_seen_ns remains t0).
    assert!(table.probe_hit(&fwd, t1, 512, TCP_ACK | TCP_PSH, 460, 0));
    assert_eq!(table.last_seen_ns(&fwd), Some(t0));

    let wire_key = forward_wire_key(&fwd, snat);
    let reply_key = reverse_session_key(&fwd, snat);
    let l3_reply = L3ReverseKey {
        addr_family: reply_key.addr_family,
        protocol: reply_key.protocol,
        src: reply_key.src_ip,
        dst: reply_key.dst_ip,
    };

    // All NAT, wire, quote, fragment, and pre-handshake probes must agree fwd is live at t2.
    assert!(
        matches!(
            table.find_forward_wire_match_expiry(&wire_key, t2),
            SessionExpiryProbe::Live(_)
        ),
        "find_forward_wire_match_expiry must return Live at t0 + T + 1ns"
    );
    assert!(
        matches!(
            table.find_forward_nat_match_expiry(&reply_key, t2, |_| 0),
            ForwardNatExpiryProbe::Live(_)
        ),
        "find_forward_nat_match_expiry must return Live at t0 + T + 1ns"
    );
    assert!(
        matches!(
            table.find_forward_nat_quote_match_at(&reply_key, t2),
            ForwardNatQuoteLookup::Unique(_)
        ),
        "find_forward_nat_quote_match_at must return Unique at t0 + T + 1ns"
    );
    assert!(
        table
            .find_unique_established_forward_nat_match_at(&reply_key, t2)
            .is_some(),
        "find_unique_established_forward_nat_match_at must return Some at t0 + T + 1ns"
    );
    assert!(
        table.strict_pre_handshake_state(&fwd, t2).is_some(),
        "strict_pre_handshake_state must return Some at t0 + T + 1ns"
    );
    assert!(
        table.reverse_nat_fragment_requires_translation(&l3_reply, 0, t2, |_| 0),
        "reverse_nat_fragment_requires_translation must see live session at t0 + T + 1ns"
    );

    // Wheel sweep past t0 + T: forward re-buckets via Case 4 to t1 + T, and
    // quiet reverse is retained by companion_keeps_alive using forward's t1.
    let expired = table.expire_stale_entries(t0 + t_tcp + 2 * SEC);
    assert!(
        expired.is_empty(),
        "neither forward nor quiet reverse companion may reap at t0 + T + 2 s"
    );
    assert_eq!(table.last_seen_ns(&fwd), Some(t1));
    assert_eq!(table.last_seen_ns(&rev), Some(t1));

    // Once real idle crosses T after t1, both halves reap together.
    let reaped = table.expire_stale_entries(t1 + t_tcp + 2 * SEC);
    assert_eq!(
        reaped.len(),
        2,
        "both halves must reap promptly once real idle since t1 exceeds T"
    );
    assert!(table.entry_by_key(&fwd).is_none());
    assert!(table.entry_by_key(&rev).is_none());
}

/// Negative control (#19301): truly idle sessions (no packets after install at
/// `t0`, even with the installing packet accounted at `t0`) still fail closed at
/// `t0 + T + 1 ns` and reap promptly at `t0 + T + 2 s`.
#[test]
fn truly_idle_session_reaps_promptly_at_configured_timeout_19301() {
    let t0 = 300 * SEC;
    let udp = make_key(PROTO_UDP, 42001, 53);
    let tcp = make_key(PROTO_TCP, 42002, 443);

    let mut table = SessionTable::new();
    assert!(table.install_with_protocol(udp.clone(), decision(), metadata(), t0, PROTO_UDP, 0));
    table.account_packet_at(&udp, 64, 0, 0, t0);
    assert!(table.install_with_protocol(
        tcp.clone(),
        decision(),
        metadata(),
        t0,
        PROTO_TCP,
        TCP_ACK,
    ));
    table.account_packet_at(&tcp, 64, TCP_ACK, 0, t0);

    let udp_t = DEFAULT_UDP_SESSION_TIMEOUT_NS;
    let tcp_t = DEFAULT_TCP_SESSION_TIMEOUT_NS;

    assert!(!table.session_is_live_at(&udp, t0 + udp_t + 1));
    let expired_udp = table.expire_stale_entries(t0 + udp_t + 2 * SEC);
    assert_eq!(expired_udp.len(), 1, "idle UDP must reap promptly at t0 + T");
    assert_eq!(expired_udp[0].key, udp);

    assert!(table.session_is_live_at(&tcp, t0 + tcp_t));
    assert!(!table.session_is_live_at(&tcp, t0 + tcp_t + 1));
    let expired_tcp = table.expire_stale_entries(t0 + tcp_t + 2 * SEC);
    assert_eq!(expired_tcp.len(), 1, "idle TCP must reap promptly at t0 + T");
    assert_eq!(expired_tcp[0].key, tcp);
}

/// Negative control (#10885/#14935): fixed close fuses for RST, TIME_WAIT, and
/// FIN-owning bare ACKs MUST NOT slide even when matching packets stamp
/// `last_packet_seen_ns` inside the close window; meanwhile single-FIN payload
/// progress (#14935) and non-FINed half hits (#10885) inside T/4 DO preserve
/// their full closing window.
#[test]
fn closing_rst_time_wait_and_fin_own_fixed_fuses_unaffected_by_packet_stamp_19301() {
    let t0 = 400 * SEC;
    let fwd = make_key(PROTO_TCP, 51000, 80);

    // 1. RST fixed 2 s fuse: probe_hit (with payload) + account_packet_at at +1 s
    //    must NOT extend past t_rst + 2 s.
    {
        let mut table = SessionTable::new();
        let rev = install_pair(&mut table, &fwd, NatDecision::default(), None, t0, TCP_ACK);
        let t_rst = t0 + SEC;
        assert!(table.lookup(&fwd, t_rst, TCP_RST).is_some());
        assert!(table.probe_hit(&fwd, t_rst + SEC, 256, TCP_ACK | TCP_PSH, 200, 0));
        assert!(table.probe_hit(&rev, t_rst + SEC, 256, TCP_ACK | TCP_PSH, 200, 0));
        assert_eq!(table.last_seen_ns(&fwd), Some(t_rst));
        assert_eq!(table.last_seen_ns(&rev), Some(t_rst));

        let past_rst = t_rst + TCP_RST_TIMEOUT_NS + 1;
        assert!(
            !table.session_is_live_at(&fwd, past_rst),
            "RST forward must fail closed at fixed 2 s fuse despite later packet stamp"
        );
        assert!(
            !table.session_is_live_at(&rev, past_rst),
            "RST reverse must fail closed at fixed 2 s fuse despite later packet stamp"
        );
        assert!(
            !table.probe_hit(&fwd, past_rst, 64, TCP_ACK, 0, 0),
            "RST probe_hit must fail closed past fixed 2 s fuse"
        );
        let reaped = table.expire_stale_entries(t_rst + TCP_RST_TIMEOUT_NS + 2 * SEC);
        assert_eq!(reaped.len(), 2, "both RST halves must reap on fixed 2 s fuse");
    }

    // 2. TIME_WAIT (both FINs) fixed 30 s fuse: cache hit at +5 s (< T/4 = 7.5 s)
    //    with payload must NOT extend past t_tw + 30 s.
    {
        let mut table = SessionTable::new();
        let rev = install_pair(&mut table, &fwd, NatDecision::default(), None, t0, TCP_ACK);
        let t_fin1 = t0 + SEC;
        let t_tw = t0 + 2 * SEC;
        assert!(table.lookup(&fwd, t_fin1, TCP_FIN | TCP_ACK).is_some());
        assert!(table.lookup(&rev, t_tw, TCP_FIN | TCP_ACK).is_some());

        assert!(table.probe_hit(&fwd, t_tw + 5 * SEC, 256, TCP_ACK | TCP_PSH, 200, 0));
        assert!(table.probe_hit(&rev, t_tw + 5 * SEC, 256, TCP_ACK | TCP_PSH, 200, 0));
        let past_tw = t_tw + TCP_CLOSING_TIMEOUT_NS + 1;
        assert!(
            !table.session_is_live_at(&fwd, past_tw),
            "TIME_WAIT forward must keep fixed 30 s fuse"
        );
        assert!(
            !table.session_is_live_at(&rev, past_tw),
            "TIME_WAIT reverse must keep fixed 30 s fuse"
        );
        let reaped = table.expire_stale_entries(t_tw + TCP_CLOSING_TIMEOUT_NS + 2 * SEC);
        assert_eq!(reaped.len(), 2, "both TIME_WAIT halves must reap on fixed fuse");
    }

    // 3. Single-FIN CLOSING, FIN-owning half receiving a BARE ACK at +5 s (< 7.5 s):
    //    must keep fixed 30 s fuse and reap at t_fin + 30 s.
    {
        let mut table = SessionTable::new();
        let _rev = install_pair(&mut table, &fwd, NatDecision::default(), None, t0, TCP_ACK);
        let t_fin = t0 + SEC;
        assert!(table.lookup(&fwd, t_fin, TCP_FIN | TCP_ACK).is_some());
        // Seed baseline with the FIN packet itself as production does (#16489).
        table.account_packet_at(&fwd, 52, TCP_FIN | TCP_ACK, 0, t_fin);

        // Bare ACK from FIN-owning side at +5 s (no payload progress).
        assert!(table.touch_if_stale_with_payload(&fwd, t_fin + 5 * SEC, TCP_ACK, 0));
        assert_eq!(table.last_seen_ns(&fwd), Some(t_fin));

        let past_fin = t_fin + TCP_CLOSING_TIMEOUT_NS + 1;
        assert!(
            !table.session_is_live_at(&fwd, past_fin),
            "FIN-owning bare ACK must not slide closing deadline"
        );
        let reaped = table.expire_stale_entries(t_fin + TCP_CLOSING_TIMEOUT_NS + 2 * SEC);
        assert_eq!(
            reaped.len(),
            2,
            "quiet single-FIN pair with only FIN-owning bare ACK must reap at t_fin + 30 s"
        );
    }

    // 4. Single-FIN CLOSING, FIN-owning half receiving PAYLOAD at +5 s (< 7.5 s):
    //    #14935 payload progress slides the closing deadline to t_fin + 5 s.
    {
        let mut table = SessionTable::new();
        let _rev = install_pair(&mut table, &fwd, NatDecision::default(), None, t0, TCP_ACK);
        let t_fin = t0 + SEC;
        assert!(table.lookup(&fwd, t_fin, TCP_FIN | TCP_ACK).is_some());
        table.account_packet_at(&fwd, 52, TCP_FIN | TCP_ACK, 0, t_fin);

        let t_data = t_fin + 5 * SEC;
        assert!(table.probe_hit(&fwd, t_data, 308, TCP_ACK | TCP_PSH, 256, 0));
        assert!(
            table.session_is_live_at(&fwd, t_fin + TCP_CLOSING_TIMEOUT_NS + 1),
            "FIN-owning data segment inside T/4 must preserve full closing window (#14935)"
        );
        assert!(
            !table.session_is_live_at(&fwd, t_data + TCP_CLOSING_TIMEOUT_NS + 1),
            "FIN-owning half must still expire after t_data + 30 s"
        );
    }

    // 5. Single-FIN CLOSING, NON-FINed reverse half receiving a cache hit at +5 s (< 7.5 s):
    //    throttled on last_seen_ns == t_fin, yet survives t_fin + 30 s and keeps forward alive.
    {
        let mut table = SessionTable::new();
        let rev = install_pair(&mut table, &fwd, NatDecision::default(), None, t0, TCP_ACK);
        let t_fin = t0 + SEC;
        assert!(table.lookup(&fwd, t_fin, TCP_FIN | TCP_ACK).is_some());
        table.account_packet_at(&fwd, 52, TCP_FIN | TCP_ACK, 0, t_fin);

        let t_rev_hit = t_fin + 5 * SEC;
        assert!(table.touch_if_stale_with_payload(&rev, t_rev_hit, TCP_ACK, 0));
        assert_eq!(
            table.last_seen_ns(&rev),
            Some(t_fin),
            "non-FINed half below T/4 keeps wheel throttle"
        );
        assert!(
            table.session_is_live_at(&rev, t_fin + TCP_CLOSING_TIMEOUT_NS + 1),
            "non-FINed half hit inside T/4 must stay live past t_fin + 30 s"
        );
        let expired = table.expire_stale_entries(t_fin + TCP_CLOSING_TIMEOUT_NS + 2 * SEC);
        assert!(
            expired.is_empty(),
            "non-FINed half hit inside T/4 must survive GC and keep FIN-owning peer alive"
        );
        let reaped = table.expire_stale_entries(t_rev_hit + TCP_CLOSING_TIMEOUT_NS + 2 * SEC);
        assert_eq!(
            reaped.len(),
            2,
            "both halves must reap promptly once real idle since t_rev_hit exceeds 30 s"
        );
    }
}

/// Negative control (#15947 rollback + #19301): a deferring cache probe inside
/// `T/4` that is rolled back (output filter/policer drop) restores
/// `last_packet_seen_ns` and MUST NOT extend the session's idle deadline.
#[test]
fn dropped_probe_rollback_does_not_extend_deadline_19301() {
    let t0 = 600 * SEC;
    let t_udp = DEFAULT_UDP_SESSION_TIMEOUT_NS;
    let t1 = t0 + (t_udp / SESSION_KEEPALIVE_DIVISOR) - 1;
    let key = make_key(PROTO_UDP, 43001, 5353);

    let mut table = SessionTable::new();
    assert!(table.install_with_protocol(
        key.clone(),
        decision(),
        metadata(),
        t0,
        PROTO_UDP,
        0,
    ));

    assert!(table.probe_hit_deferring_state_update_with_ack_rollback(
        &key, t1, 128, 0, 0, 0, None, true
    ));
    let _ = table.rollback_dropped_probe_hit(&key, 128, 0);

    assert!(
        !table.session_is_live_at(&key, t0 + t_udp + 1),
        "rolled-back dropped packet inside T/4 must not extend session liveness"
    );
    let reaped = table.expire_stale_entries(t0 + t_udp + 2 * SEC);
    assert_eq!(
        reaped.len(),
        1,
        "session with only rolled-back probe inside T/4 must reap at t0 + T"
    );
}

/// FAIL-ON-REVERT (#19301): bidirectional UDP pair where forward is quiet and
/// reverse takes a throttled cache hit at `t0 + T/4 - 1 ns`. At `t0 + T + 2 s`,
/// `companion_keeps_alive` retains forward using reverse's `t1`, reverse
/// re-buckets in Case 4, `owed_pair_companions` does not reap either half, and
/// both halves reap together after `t1 + T`.
#[test]
fn companion_keeps_alive_and_owed_pair_respect_cache_hit_inside_throttle_19301() {
    let t0 = 700 * SEC;
    let t_udp = DEFAULT_UDP_SESSION_TIMEOUT_NS;
    let t1 = t0 + (t_udp / SESSION_KEEPALIVE_DIVISOR) - 1;
    let fwd = make_key(PROTO_UDP, 44001, 12345);

    let mut table = SessionTable::new();
    let rev = install_pair(&mut table, &fwd, NatDecision::default(), None, t0, 0);

    assert!(table.probe_hit(&rev, t1, 96, 0, 0, 0));
    assert_eq!(table.last_seen_ns(&rev), Some(t0));
    assert_eq!(table.last_seen_ns(&fwd), Some(t0));

    let expired = table.expire_stale_entries(t0 + t_udp + 2 * SEC);
    assert!(
        expired.is_empty(),
        "reverse hit inside T/4 must keep both reverse and quiet forward alive at t0 + T + 2 s"
    );
    assert_eq!(table.last_seen_ns(&fwd), Some(t1));
    assert_eq!(table.last_seen_ns(&rev), Some(t1));

    let reaped = table.expire_stale_entries(t1 + t_udp + 2 * SEC);
    assert_eq!(
        reaped.len(),
        2,
        "both halves must reap together after t1 + T"
    );
}

/// FAIL-ON-REVERT (#19301 fold cycle 1, Seats 1 & 2): a same-incarnation
/// `Closing` re-import (`upsert_synced_with_origin`) over a `closing && fin_own`
/// row stamped by a bare ACK inside its close window (live OR standby-HELD),
/// as well as a `WorkerLocalImport` `Reset -> Closing` re-import (#19175 B3),
/// MUST NOT leak the ineligible `last_packet_seen_ns`, slide the `#10885` fixed
/// close fuse, resurrect an idle-crossed row, or invalidate `#16881`
/// `held_wheel_last_seen_ns`.
#[test]
fn same_id_closing_reimport_does_not_leak_packet_stamp_or_slide_fuse_19301() {
    let t0 = 800 * SEC;
    let fwd = make_key(PROTO_TCP, 52000, 443);

    let closing_install = |origin: SessionOrigin, sid: u64, now_ns: u64| SessionInstall {
        key: fwd.clone(),
        decision: decision(),
        metadata: metadata(),
        source_nat_static: None,
        origin,
        now_ns,
        protocol: PROTO_TCP,
        tcp_flags: 0,
        generation: 0,
        session_id: sid,
        tcp_close_class: TcpCloseClass::Closing.to_wire(),
        tcp_handshake_state: TcpHandshakeState::Established.to_wire(),
        persistent_lease_hold: None,
        fwd_packets: 1,
        rev_packets: 1,
    };

    // Subcase A: live `closing && fin_own` row receives a bare ACK at +15 s,
    // then a same-id `SyncImport` with `wire_close = Closing` arrives at +20 s.
    {
        let mut table = SessionTable::new();
        let _rev = install_pair(&mut table, &fwd, NatDecision::default(), None, t0, TCP_ACK);
        let sid = table.session_id_for(&fwd);
        let t_fin = t0 + SEC;
        assert!(table.lookup(&fwd, t_fin, TCP_FIN | TCP_ACK).is_some());
        table.account_packet_at(&fwd, 52, TCP_FIN | TCP_ACK, 0, t_fin);

        let t_ack = t_fin + 15 * SEC;
        assert!(table.touch_if_stale_with_payload(&fwd, t_ack, TCP_ACK, 0));
        assert_eq!(table.last_seen_ns(&fwd), Some(t_fin));

        // Same-id Closing snapshot re-import (e.g. allow_replace_local = true).
        let t_reimport = t_fin + 20 * SEC;
        assert!(table.upsert_synced_with_origin(
            closing_install(SessionOrigin::SyncImport, sid, t_reimport),
            true,
        ));
        let (closing, reset, fin_own, fin_peer, expires_after) =
            table.close_state_for_test(&fwd).expect("fwd after reimport");
        assert!(closing && !reset && fin_own && !fin_peer);
        assert_eq!(expires_after, TCP_CLOSING_TIMEOUT_NS);
        assert_eq!(table.last_seen_ns(&fwd), Some(t_fin));
        assert_eq!(
            table.entry_by_key(&fwd).expect("fwd").effective_last_seen_ns(),
            t_fin,
            "Closing re-import must not leak ineligible bare-ACK last_packet_seen_ns"
        );
        assert!(
            table.entry_by_key(&fwd).expect("fwd").last_packet_seen_ns <= t_fin,
            "clamped last_packet_seen_ns must not exceed effective_last_seen_ns"
        );

        // Follow-up bare ACK after re-import still must not slide the fuse.
        assert!(table.touch_if_stale_with_payload(&fwd, t_fin + 25 * SEC, TCP_ACK, 0));
        assert_eq!(table.last_seen_ns(&fwd), Some(t_fin));

        let past_fuse = t_fin + TCP_CLOSING_TIMEOUT_NS + 1;
        assert!(
            !table.session_is_live_at(&fwd, past_fuse),
            "closing && fin_own row must fail closed on original t_fin + 30 s fuse after re-import"
        );
        let reaped = table.expire_stale_entries(t_fin + TCP_CLOSING_TIMEOUT_NS + 2 * SEC);
        assert_eq!(
            reaped.len(),
            2,
            "both halves must reap on original t_fin + 30 s fuse after re-import"
        );
    }

    // Subcase B: standby-HELD idle-crossed `closing && fin_own` row receives a
    // same-id `SyncImport` with `wire_close = Closing`; must stay idle-crossed
    // and preserve `#16043` `first_held_ns` and `#16881` `held_wheel_tick`.
    {
        let mut table = SessionTable::new();
        let mut sync_meta = metadata();
        sync_meta.owner_rg_id = 1;
        let sid = 91_9301u64;
        assert!(table.upsert_synced_with_origin(
            SessionInstall {
                key: fwd.clone(),
                decision: decision(),
                metadata: sync_meta.clone(),
                source_nat_static: None,
                origin: SessionOrigin::SyncImport,
                now_ns: t0,
                protocol: PROTO_TCP,
                tcp_flags: 0,
                generation: 0,
                session_id: sid,
                tcp_close_class: 0,
                tcp_handshake_state: TcpHandshakeState::Established.to_wire(),
                persistent_lease_hold: None,
                fwd_packets: 1,
                rev_packets: 1,
            },
            true,
        ));
        let t_fin = t0 + SEC;
        assert!(table.lookup(&fwd, t_fin, TCP_FIN | TCP_ACK).is_some());
        table.account_packet_at(&fwd, 52, TCP_FIN | TCP_ACK, 0, t_fin);
        let t_ack = t_fin + 15 * SEC;
        assert!(table.touch_if_stale_with_payload(&fwd, t_ack, TCP_ACK, 0));

        // Standby GC puts the idle-crossed row into HOLD at t_fin + 32 s.
        let t_hold = t_fin + TCP_CLOSING_TIMEOUT_NS + 2 * SEC;
        let forwards_rg = |_: i32| false;
        let epoch_of = |_: i32| 1u32;
        let node_served = |_: &SessionKey| NodeServedEvidence::default();
        let shared_row = |_: &SessionKey| None;
        let ha = ExpireHaContext {
            forwards_rg: &forwards_rg,
            epoch_of: &epoch_of,
            node_active: false,
            ceiling_mult: STALE_SYNCED_CEILING_MULT,
            ceiling_abs_ns: STALE_SYNCED_CEILING_ABS_NS,
            node_served: &node_served,
            shared_row: &shared_row,
            fence_evidence_cadence_ns: NODE_SERVED_EVIDENCE_DEFAULT_CADENCE_NS,
        };
        let expired = table.expire_stale_entries_ha(t_hold, Some(&ha));
        assert!(expired.is_empty(), "standby must HOLD idle-crossed SyncImport");
        let held_at = table.first_held_ns_for(&fwd).expect("held");
        let held_tick = table.held_wheel_tick_for(&fwd).expect("held_tick");
        assert_eq!(held_at, t_hold);
        assert_ne!(held_tick, 0);

        // Same-id Closing re-import during HOLD must neither resurrect nor
        // invalidate the pending `#16881` held wheel tick.
        let t_reimport = t_hold + 3 * SEC;
        assert!(table.upsert_synced_with_origin(
            SessionInstall {
                metadata: sync_meta,
                ..closing_install(SessionOrigin::SyncImport, sid, t_reimport)
            },
            true,
        ));
        assert!(
            !table.session_is_live_at(&fwd, t_reimport),
            "same-id Closing re-import during HOLD must not resurrect an idle-crossed row"
        );
        assert_eq!(
            table.first_held_ns_for(&fwd),
            Some(held_at),
            "#16043: first_held_ns must stay anchored"
        );
        assert_eq!(
            table.held_wheel_tick_for(&fwd),
            Some(held_tick),
            "#16881: held_wheel_tick must stay valid across same-id Closing re-import"
        );
    }

    // Subcase C: `WorkerLocalImport` `Reset -> Closing` re-import (#19175 B3)
    // must clamp ineligible post-RST `last_packet_seen_ns` even before
    // `carry_close_progress` restores `Reset`.
    {
        let mut table = SessionTable::new();
        let sid = 92_9301u64;
        assert!(table.upsert_synced_with_origin(
            SessionInstall {
                key: fwd.clone(),
                decision: decision(),
                metadata: metadata(),
                source_nat_static: None,
                origin: SessionOrigin::WorkerLocalImport,
                now_ns: t0,
                protocol: PROTO_TCP,
                tcp_flags: 0,
                generation: 0,
                session_id: sid,
                tcp_close_class: 0,
                tcp_handshake_state: TcpHandshakeState::Established.to_wire(),
                persistent_lease_hold: None,
                fwd_packets: 1,
                rev_packets: 1,
            },
            true,
        ));
        let t_rst = t0 + SEC;
        assert!(table.lookup(&fwd, t_rst, TCP_RST).is_some());
        let t_post_rst = t_rst + SEC;
        assert!(table.probe_hit(&fwd, t_post_rst, 128, TCP_ACK | TCP_PSH, 80, 0));
        let carried = table
            .same_incarnation_close_progress(&fwd, sid, decision().nat)
            .expect("carried close progress");
        assert!(carried.reset);

        // Retransmitted RST re-materializes the WorkerLocalImport with downgraded
        // wire_close = Closing (#18537/#19175 B3).
        let t_reimport = t_rst + SEC + 500_000_000;
        assert!(table.upsert_synced_with_origin(
            closing_install(SessionOrigin::WorkerLocalImport, sid, t_reimport),
            true,
        ));
        let e = table.entry_by_key(&fwd).expect("fwd");
        assert_eq!(e.last_seen_ns, t_rst);
        assert!(
            e.last_packet_seen_ns <= t_rst,
            "Reset -> Closing re-import must clamp ineligible post-RST last_packet_seen_ns"
        );
        assert_eq!(
            e.effective_last_seen_ns(),
            t_rst,
            "effective_last_seen_ns must stay anchored at t_rst even before carry_close_progress"
        );

        table.carry_close_progress(&fwd, carried, t_reimport);
        let past_rst = t_rst + TCP_RST_TIMEOUT_NS + 1;
        assert!(!table.session_is_live_at(&fwd, past_rst));
        let reaped = table.expire_stale_entries(t_rst + TCP_RST_TIMEOUT_NS + 2 * SEC);
        assert_eq!(reaped.len(), 1, "WorkerLocalImport Reset row must reap on original 2 s fuse");
    }
}
