//! #19300: owner worker must respect sibling worker `node_served` /
//! `shared_sibling_last_seen_ns` for live non-TCP flows (UDP, ICMP, IPv6,
//! SNAT/DNAT, custom app timeouts) without breaking fixed closing fuses
//! (`#10885`, `#14935`), `#18780` lock/probe bounds on peer-synced or
//! unanswered UDP cohorts, `#19063` restore fences, or leaking truly idle
//! flows once the sibling goes quiet.
//!
//! Time is simulated (explicit `now_ns`), never the wall clock (#8218).

use super::tests::{decision, key_v4, metadata};
use super::wheel::WHEEL_TICK_NS;
use super::*;
use crate::ip_proto::{PROTO_ICMP, PROTO_ICMPV6, PROTO_TCP, PROTO_UDP};
use crate::nat::NatDecision;
use crate::tcp_flags::{TCP_ACK, TCP_FIN, TCP_RST};
use std::cell::{Cell, RefCell};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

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

fn non_tcp_key_v4(proto: u8, src_port: u16, dst_port: u16) -> SessionKey {
    let mut k = key_v4();
    k.protocol = proto;
    k.src_port = src_port;
    k.dst_port = dst_port;
    k
}

fn non_tcp_key_v6(proto: u8, src_port: u16, dst_port: u16) -> SessionKey {
    SessionKey {
        addr_family: 10,
        protocol: proto,
        src_ip: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0x10)),
        dst_ip: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 0x20)),
        src_port,
        dst_port,
        discriminator: Default::default(),
        routing_domain: 0,
    }
}

fn install_local_non_tcp_pair(
    table: &mut SessionTable,
    forward: &SessionKey,
    nat: NatDecision,
    app_timeout_ns: Option<u64>,
    now_ns: u64,
) -> (SessionKey, u64) {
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
        0,
    ));
    let session_id = table.session_id_for(forward);
    assert_ne!(
        session_id, 0,
        "premise: owner forward row has nonzero session_id"
    );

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
            0,
            None,
            session_id,
        )
    );
    let _ = table.drain_deltas(64);
    (reverse, session_id)
}

fn count_closes(
    table: &mut SessionTable,
    expired: &[ExpiredSession],
    forward: &SessionKey,
) -> usize {
    let drained = table
        .drain_deltas(64)
        .into_iter()
        .filter(|d| d.kind == SessionDeltaKind::Close && d.key == *forward)
        .count();
    let overflow = expired
        .iter()
        .filter(|e| e.key == *forward && e.overflow_close.is_some())
        .count();
    drained + overflow
}

/// #19300 core contract: a locally-owned non-TCP pair across IPv4/IPv6,
/// UDP/ICMP/ICMPv6, plain/SNAT/DNAT survives past `expires_after_ns` with zero
/// Close deltas while a sibling worker publishes fresh
/// `shared_sibling_last_seen_ns` for `(session_id, 0)`. Once the sibling goes
/// quiet, both halves reap cleanly at `last_sibling_packet + window` with
/// exactly one Close.
///
/// Also pins Junos single-session idle fidelity (#4380): a sibling reply at
/// `t0 + 40 s` (21 s old when `A_f` crosses at `t0 + 61 s` — older than the
/// 15 s TCP cadence grace, but inside the 60 s UDP idle window) retains the
/// flow until `t0 + 100 s` (`40 s + 60 s`).
#[test]
fn non_tcp_owner_survives_sibling_activity_and_reaps_when_quiet_19300() {
    let snat = NatDecision {
        rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9))),
        rewrite_src_port: Some(41_930),
        ..NatDecision::default()
    };
    let dnat = NatDecision {
        rewrite_dst: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 99, 50))),
        rewrite_dst_port: Some(8080),
        ..NatDecision::default()
    };
    let cases = [
        (
            "udp-v4-plain",
            non_tcp_key_v4(PROTO_UDP, 50_001, 5201),
            NatDecision::default(),
        ),
        ("udp-v4-snat", non_tcp_key_v4(PROTO_UDP, 50_002, 5201), snat),
        ("udp-v4-dnat", non_tcp_key_v4(PROTO_UDP, 50_003, 5201), dnat),
        (
            "icmp-v4-plain",
            non_tcp_key_v4(PROTO_ICMP, 0x1930, 0x1930),
            NatDecision::default(),
        ),
        (
            "udp-v6-plain",
            non_tcp_key_v6(PROTO_UDP, 50_004, 5201),
            NatDecision::default(),
        ),
        (
            "icmp-v6-plain",
            non_tcp_key_v6(PROTO_ICMPV6, 0x1936, 0x1936),
            NatDecision::default(),
        ),
    ];

    for (label, forward, nat) in cases {
        let t0 = 1_000 * SEC;
        let mut table = SessionTable::new();
        table.set_session_id_namespace(0, 1);
        let (reverse, session_id) =
            install_local_non_tcp_pair(&mut table, &forward, nat, None, t0);
        let window = table
            .entry_by_key(&forward)
            .expect("forward")
            .expires_after_ns;
        assert_eq!(window, 60 * SEC, "{label}: premise, 60 s non-TCP window");

        let sibling_last_seen = Cell::new(t0 + 40 * SEC);
        let node_served = |_: &SessionKey| NodeServedEvidence {
            handshake_wire: TcpHandshakeState::Established.to_wire(),
            shared_established: true,
            shared_incarnation: Some((session_id, 0)),
            shared_served: Some(100),
            shared_sibling_last_seen_ns: Some(sibling_last_seen.get()),
            shared_evidence_max_cadence_ns: Some(NODE_SERVED_EVIDENCE_DEFAULT_CADENCE_NS),
            ..NodeServedEvidence::default()
        };
        let forwards = |_: i32| true;
        let epoch = |_: i32| 0u32;
        let ha = ha_with(&node_served, &forwards, &epoch);

        let mut kept = 0usize;
        let mut now = t0;
        let quiet_at = t0 + 160 * SEC;
        while now < quiet_at {
            now += SEC;
            if now == t0 + 90 * SEC || now == t0 + 140 * SEC || now == quiet_at {
                sibling_last_seen.set(now);
            }
            let expired = table.expire_stale_entries_ha(now, Some(&ha));
            kept += table.last_pop_stats().kept_alive_by_companion;
            assert_eq!(
                count_closes(&mut table, &expired, &forward),
                0,
                "#19300 {label}: owner must not emit Close at +{} s while sibling is active",
                (now - t0) / SEC
            );
            assert!(
                table.entry_by_key(&forward).is_some() && table.entry_by_key(&reverse).is_some(),
                "#19300 {label}: owner must retain both halves at +{} s while sibling is active",
                (now - t0) / SEC
            );
        }
        assert!(
            kept >= 2,
            "#19300 {label}: anti-vacuity, sibling keepalive must have retained the pair (kept={kept})"
        );

        let mut reaped_at = None;
        let mut total_closes = 0usize;
        while now < quiet_at + 3 * window {
            now += SEC;
            let expired = table.expire_stale_entries_ha(now, Some(&ha));
            total_closes += count_closes(&mut table, &expired, &forward);
            if table.entry_by_key(&forward).is_none() && table.entry_by_key(&reverse).is_none() {
                reaped_at = Some(now);
                break;
            }
        }
        let reaped_at = reaped_at.unwrap_or_else(|| {
            panic!("#19300 {label}: owner failed to reap after sibling went quiet")
        });
        assert!(
            reaped_at > quiet_at + window && reaped_at <= quiet_at + window + 2 * SEC,
            "#19300 {label}: expected reap one window after last sibling reply (+{}..={} s), got +{} s",
            (quiet_at + window - t0) / SEC,
            (quiet_at + window + 2 * SEC - t0) / SEC,
            (reaped_at - t0) / SEC,
        );
        assert_eq!(
            total_closes, 1,
            "#19300 {label}: reaped owner forward row must emit exactly one Close"
        );
    }
}

/// #19300 custom app-timeout promotion on sibling reply evidence:
/// 1. Long custom timeout (`T = 300 s > 60 s` global): sibling replies at +5 s;
///    at +61 s owner promotes both halves (`established = true`, `expires_after_ns
///    = 300 s`), survives a 120 s quiet pause, and reaps cleanly at +306 s.
/// 2. Short custom timeout (`T = 10 s < 60 s` global):
///    (a) sibling replies at +58 s then stops: at +61 s owner promotes both
///        halves to 10 s and reaps once the 10 s window + cadence grace elapse
///        (never held 60 s);
///    (b) sibling replied at +5 s then stopped: at +61 s `56 s > max(10 s, 15 s)`
///        reaps immediately with zero keeps.
#[test]
fn non_tcp_custom_app_timeout_promotes_both_longer_and_shorter_windows_19300() {
    let t0 = 1_000 * SEC;
    let forwards = |_: i32| true;
    let epoch = |_: i32| 0u32;

    // 1. T = 300 s (> 60 s global): survives a 120 s quiet pause, reaps at +306 s.
    {
        let mut table = SessionTable::new();
        table.set_session_id_namespace(0, 1);
        let forward = non_tcp_key_v4(PROTO_UDP, 50_110, 5353);
        let (reverse, session_id) = install_local_non_tcp_pair(
            &mut table,
            &forward,
            NatDecision::default(),
            Some(300 * SEC),
            t0,
        );
        assert!(
            !table.entry_by_key(&forward).expect("fwd").established,
            "premise: unestablished on owner before reply"
        );
        assert_eq!(
            table.entry_by_key(&forward).expect("fwd").expires_after_ns,
            60 * SEC,
            "premise: global 60 s window before promotion"
        );
        let reply_at = t0 + 5 * SEC;
        let node_served = |_: &SessionKey| NodeServedEvidence {
            handshake_wire: TcpHandshakeState::Established.to_wire(),
            shared_established: true,
            shared_incarnation: Some((session_id, 0)),
            shared_served: Some(10),
            shared_sibling_last_seen_ns: Some(reply_at),
            shared_evidence_max_cadence_ns: Some(NODE_SERVED_EVIDENCE_DEFAULT_CADENCE_NS),
            ..NodeServedEvidence::default()
        };
        let ha = ha_with(&node_served, &forwards, &epoch);

        // First crossing at +61 s promotes both halves to 300 s and keeps alive.
        let expired = table.expire_stale_entries_ha(t0 + 61 * SEC, Some(&ha));
        assert_eq!(count_closes(&mut table, &expired, &forward), 0);
        for key in [&forward, &reverse] {
            let e = table.entry_by_key(key).expect("promoted half");
            assert!(e.established, "#19300: sibling reply promotes established=true");
            assert_eq!(
                e.expires_after_ns,
                300 * SEC,
                "#19300: sibling reply promotes custom 300 s timeout"
            );
        }
        // Still alive after a 120 s quiet pause (+125 s) — would have died at +61 s without promotion.
        let expired = table.expire_stale_entries_ha(t0 + 125 * SEC, Some(&ha));
        assert_eq!(count_closes(&mut table, &expired, &forward), 0);
        assert!(table.entry_by_key(&forward).is_some() && table.entry_by_key(&reverse).is_some());

        // Reaps cleanly right after reply_at + 300 s = t0 + 305 s.
        let mut reaped_at = None;
        let mut closes = 0usize;
        let mut now = t0 + 125 * SEC;
        while now < t0 + 400 * SEC {
            now += SEC;
            let expired = table.expire_stale_entries_ha(now, Some(&ha));
            closes += count_closes(&mut table, &expired, &forward);
            if table.entry_by_key(&forward).is_none() && table.entry_by_key(&reverse).is_none() {
                reaped_at = Some(now);
                break;
            }
        }
        let reaped_at = reaped_at.expect("300 s promoted flow must reap once idle");
        assert!(
            reaped_at > reply_at + 300 * SEC && reaped_at <= reply_at + 302 * SEC,
            "#19300: expected reap at +306..=+307 s, got +{} s",
            (reaped_at - t0) / SEC
        );
        assert_eq!(closes, 1);
    }

    // 2a. T = 10 s (< 60 s global), sibling stops at +58 s: promotes to 10 s at +61 s
    //     and reaps strictly within cadence grace (~+74 s), never held 60 s (+118 s).
    {
        let mut table = SessionTable::new();
        table.set_session_id_namespace(0, 1);
        let forward = non_tcp_key_v4(PROTO_UDP, 50_111, 5353);
        let (reverse, session_id) = install_local_non_tcp_pair(
            &mut table,
            &forward,
            NatDecision::default(),
            Some(10 * SEC),
            t0,
        );
        let reply_at = t0 + 58 * SEC;
        let cadence = 10 * SEC;
        let node_served = |_: &SessionKey| NodeServedEvidence {
            handshake_wire: TcpHandshakeState::Established.to_wire(),
            shared_established: true,
            shared_incarnation: Some((session_id, 0)),
            shared_served: Some(10),
            shared_sibling_last_seen_ns: Some(reply_at),
            shared_evidence_max_cadence_ns: Some(cadence),
            ..NodeServedEvidence::default()
        };
        let ha = ha_with(&node_served, &forwards, &epoch);

        let expired = table.expire_stale_entries_ha(t0 + 61 * SEC, Some(&ha));
        assert_eq!(count_closes(&mut table, &expired, &forward), 0);
        for key in [&forward, &reverse] {
            let e = table.entry_by_key(key).expect("promoted half");
            assert!(e.established);
            assert_eq!(e.expires_after_ns, 10 * SEC);
        }
        let mut reaped_at = None;
        let mut closes = 0usize;
        let mut now = t0 + 61 * SEC;
        while now < t0 + 100 * SEC {
            now += SEC;
            let expired = table.expire_stale_entries_ha(now, Some(&ha));
            closes += count_closes(&mut table, &expired, &forward);
            if table.entry_by_key(&forward).is_none() && table.entry_by_key(&reverse).is_none() {
                reaped_at = Some(now);
                break;
            }
        }
        let reaped_at = reaped_at.expect("10 s promoted flow must reap quickly");
        let freshness = cadence + SESSION_GC_INTERVAL_NS + WHEEL_TICK_NS;
        assert!(
            reaped_at <= reply_at + freshness + 2 * SEC,
            "#19300: 10 s custom-timeout flow held too long: reaped at +{} s (bound +{} s)",
            (reaped_at - t0) / SEC,
            (reply_at + freshness + 2 * SEC - t0) / SEC,
        );
        assert_eq!(closes, 1);
    }

    // 2b. T = 10 s (< 60 s global), sibling stopped at +5 s: at +61 s reaps immediately.
    {
        let mut table = SessionTable::new();
        table.set_session_id_namespace(0, 1);
        let forward = non_tcp_key_v4(PROTO_UDP, 50_112, 5353);
        let (reverse, session_id) = install_local_non_tcp_pair(
            &mut table,
            &forward,
            NatDecision::default(),
            Some(10 * SEC),
            t0,
        );
        let node_served = |_: &SessionKey| NodeServedEvidence {
            handshake_wire: TcpHandshakeState::Established.to_wire(),
            shared_established: true,
            shared_incarnation: Some((session_id, 0)),
            shared_served: Some(10),
            shared_sibling_last_seen_ns: Some(t0 + 5 * SEC),
            shared_evidence_max_cadence_ns: Some(NODE_SERVED_EVIDENCE_DEFAULT_CADENCE_NS),
            ..NodeServedEvidence::default()
        };
        let ha = ha_with(&node_served, &forwards, &epoch);
        let expired = table.expire_stale_entries_ha(t0 + 61 * SEC, Some(&ha));
        assert!(
            table.entry_by_key(&forward).is_none() && table.entry_by_key(&reverse).is_none(),
            "#19300: 10 s app-timeout flow idle since +5 s must reap immediately at +61 s"
        );
        assert_eq!(count_closes(&mut table, &expired, &forward), 1);
    }
}

/// #19300 visit-order invariance + canonical forward probe key: when `A_r`
/// (`ReverseFlow`) crosses and is visited strictly before `A_f` (`ForwardFlow`),
/// `A_r` probes `node_served` with the canonical forward key `A_f`, retains
/// both halves from sibling evidence, aligns `A_f.last_seen_ns`, and pays only
/// one `node_served` probe for the pair.
#[test]
fn non_tcp_reverse_visited_before_forward_aligns_pair_19300() {
    let t0 = 1_000 * SEC;
    let mut table = SessionTable::new();
    table.set_session_id_namespace(0, 1);
    let snat = NatDecision {
        rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 29))),
        rewrite_src_port: Some(41_931),
        ..NatDecision::default()
    };
    let forward = non_tcp_key_v4(PROTO_UDP, 50_099, 5201);
    let (reverse, session_id) = install_local_non_tcp_pair(&mut table, &forward, snat, None, t0);
    // Advance A_f by 2 s so A_r (bucket t0+60) is visited strictly before A_f (bucket t0+62)
    // when both are idle-crossed at t0 + 63 s.
    assert!(table.lookup_with_origin(&forward, t0 + 2 * SEC, 0).is_some());
    let window = table
        .entry_by_key(&reverse)
        .expect("reverse")
        .expires_after_ns;
    let sibling_ts = t0 + 50 * SEC;
    let probed_keys: RefCell<Vec<SessionKey>> = RefCell::new(Vec::new());
    let node_served = |key: &SessionKey| {
        probed_keys.borrow_mut().push(key.clone());
        NodeServedEvidence {
            handshake_wire: TcpHandshakeState::Established.to_wire(),
            shared_established: true,
            shared_incarnation: Some((session_id, 0)),
            shared_served: Some(77),
            shared_sibling_last_seen_ns: Some(sibling_ts),
            shared_evidence_max_cadence_ns: Some(NODE_SERVED_EVIDENCE_DEFAULT_CADENCE_NS),
            ..NodeServedEvidence::default()
        }
    };
    let forwards = |_: i32| true;
    let epoch = |_: i32| 0u32;
    let ha = ha_with(&node_served, &forwards, &epoch);

    let expired = table.expire_stale_entries_ha(t0 + window + 3 * SEC, Some(&ha));
    assert_eq!(count_closes(&mut table, &expired, &forward), 0);
    assert!(
        table.entry_by_key(&reverse).is_some() && table.entry_by_key(&forward).is_some(),
        "#19300: reverse-before-forward crossing must retain both halves"
    );
    assert_eq!(
        table.entry_by_key(&reverse).expect("reverse").last_seen_ns,
        sibling_ts,
        "#19300: reverse half re-stamped to real sibling packet time"
    );
    assert_eq!(
        table.entry_by_key(&forward).expect("forward").last_seen_ns,
        sibling_ts,
        "#19300: forward companion aligned to real sibling packet time"
    );
    assert_eq!(
        *probed_keys.borrow(),
        vec![forward],
        "#19300: reverse crossing must probe canonical forward key once and align forward"
    );
}

/// #19300 negative control: wrong session_id, nonzero generation, missing
/// `shared_established`, absent or zero `shared_sibling_last_seen_ns`,
/// `e_closing == true`, `e_session_id == 0`, and non-reciprocal companions
/// must fail closed. Also pins dead-pair single-probe deduplication: an
/// unanswered `(A_f, A_r)` pair probes `node_served` at most ONCE per sweep.
#[test]
fn non_tcp_owner_rejects_mismatched_or_absent_sibling_evidence_19300() {
    let t0 = 1_000 * SEC;
    let forwards = |_: i32| true;
    let epoch = |_: i32| 0u32;

    for case in [
        "wrong-session-id",
        "nonzero-generation",
        "not-shared-established",
        "no-sibling-timestamp",
        "zero-sibling-timestamp",
    ] {
        let mut table = SessionTable::new();
        table.set_session_id_namespace(0, 1);
        let forward = non_tcp_key_v4(PROTO_UDP, 51_000, 53);
        let (reverse, session_id) =
            install_local_non_tcp_pair(&mut table, &forward, NatDecision::default(), None, t0);
        let window = table
            .entry_by_key(&forward)
            .expect("forward")
            .expires_after_ns;
        let now_ref = Cell::new(t0);
        let probes = Cell::new(0u64);
        let node_served = |_: &SessionKey| {
            probes.set(probes.get() + 1);
            let mut ev = NodeServedEvidence {
                handshake_wire: TcpHandshakeState::Established.to_wire(),
                shared_established: true,
                shared_incarnation: Some((session_id, 0)),
                shared_served: Some(50),
                shared_sibling_last_seen_ns: Some(now_ref.get()),
                shared_evidence_max_cadence_ns: Some(NODE_SERVED_EVIDENCE_DEFAULT_CADENCE_NS),
                ..NodeServedEvidence::default()
            };
            match case {
                "wrong-session-id" => ev.shared_incarnation = Some((session_id.wrapping_add(1), 0)),
                "nonzero-generation" => ev.shared_incarnation = Some((session_id, 1)),
                "not-shared-established" => ev.shared_established = false,
                "no-sibling-timestamp" => ev.shared_sibling_last_seen_ns = None,
                "zero-sibling-timestamp" => ev.shared_sibling_last_seen_ns = Some(0),
                _ => unreachable!(),
            }
            ev
        };
        let ha = ha_with(&node_served, &forwards, &epoch);
        let past = t0 + window + 2 * SEC;
        now_ref.set(past);
        let expired = table.expire_stale_entries_ha(past, Some(&ha));
        assert_eq!(
            probes.get(),
            1,
            "#19300 {case}: dead non-TCP pair must probe node_served at most ONCE per sweep"
        );
        assert_eq!(
            table.last_pop_stats().kept_alive_by_companion,
            0,
            "#19300 {case}: invalid sibling evidence must not retain idle UDP owner"
        );
        assert!(
            table.entry_by_key(&forward).is_none() && table.entry_by_key(&reverse).is_none(),
            "#19300 {case}: both halves must reap at t0 + window"
        );
        assert_eq!(
            count_closes(&mut table, &expired, &forward),
            1,
            "#19300 {case}: idle UDP owner must emit exactly one Close"
        );
    }

    // e_closing == true and e_session_id == 0 on a non-TCP row never probe node_served.
    for case in ["closing-set", "zero-session-id"] {
        let mut table = SessionTable::new();
        table.set_session_id_namespace(0, 1);
        let forward = non_tcp_key_v4(PROTO_UDP, 51_009, 53);
        let (_reverse, session_id) =
            install_local_non_tcp_pair(&mut table, &forward, NatDecision::default(), None, t0);
        if case == "closing-set" {
            table.entry_by_key_mut(&forward).expect("fwd").closing = true;
        } else {
            table.entry_by_key_mut(&forward).expect("fwd").session_id = 0;
        }
        let probes = Cell::new(0u64);
        let node_served = |_: &SessionKey| {
            probes.set(probes.get() + 1);
            NodeServedEvidence {
                handshake_wire: TcpHandshakeState::Established.to_wire(),
                shared_established: true,
                shared_incarnation: Some((session_id, 0)),
                shared_served: Some(50),
                shared_sibling_last_seen_ns: Some(t0 + 61 * SEC),
                ..NodeServedEvidence::default()
            }
        };
        let ha = ha_with(&node_served, &forwards, &epoch);
        let _ = table.expire_stale_entries_ha(t0 + 62 * SEC, Some(&ha));
        assert!(
            table.entry_by_key(&forward).is_none(),
            "#19300 {case}: forward row must reap"
        );
        if case == "zero-session-id" {
            assert_eq!(
                probes.get(),
                0,
                "#19300: e_session_id == 0 must never probe node_served"
            );
        }
    }

    // Non-reciprocal companion must NOT be aligned:
    // (a) mismatched session_id: forward keeps itself at t0 + 50 s without
    //     moving reverse's last_seen_ns (t0 + 5 s -> stays t0 + 5 s);
    // (b) non-inverse NAT on reverse: forward does not align it and reverse reaps.
    {
        let mut table = SessionTable::new();
        table.set_session_id_namespace(0, 1);
        let forward = non_tcp_key_v4(PROTO_UDP, 51_010, 53);
        let (reverse, session_id) =
            install_local_non_tcp_pair(&mut table, &forward, NatDecision::default(), None, t0);
        // Touch reverse at t0 + 5 s (not crossed at t0 + 62 s), mark it
        // unestablished so local companion_keeps_alive skips it, and give it a
        // mismatched session_id so only alignment from forward could move it.
        assert!(table.lookup_with_origin(&reverse, t0 + 5 * SEC, 0).is_some());
        {
            let rev = table.entry_by_key_mut(&reverse).expect("rev");
            rev.established = false;
            rev.session_id = session_id.wrapping_add(99);
        }
        let node_served = |_: &SessionKey| NodeServedEvidence {
            handshake_wire: TcpHandshakeState::Established.to_wire(),
            shared_established: true,
            shared_incarnation: Some((session_id, 0)),
            shared_served: Some(50),
            shared_sibling_last_seen_ns: Some(t0 + 50 * SEC),
            ..NodeServedEvidence::default()
        };
        let ha = ha_with(&node_served, &forwards, &epoch);
        let _ = table.expire_stale_entries_ha(t0 + 62 * SEC, Some(&ha));
        assert_eq!(
            table.entry_by_key(&forward).expect("fwd").last_seen_ns,
            t0 + 50 * SEC,
            "premise: forward row kept at t0 + 50 s by its own sibling evidence"
        );
        assert_eq!(
            table.entry_by_key(&reverse).expect("rev").last_seen_ns,
            t0 + 5 * SEC,
            "#19300: mismatched-id companion must NOT be aligned to t0 + 50 s"
        );
    }
    {
        let mut table = SessionTable::new();
        table.set_session_id_namespace(0, 1);
        let forward = non_tcp_key_v4(PROTO_UDP, 51_011, 53);
        let (reverse, session_id) =
            install_local_non_tcp_pair(&mut table, &forward, NatDecision::default(), None, t0);
        // Point reverse's NAT back to a different flow (non-reciprocal NAT reuse).
        table
            .entry_by_key_mut(&reverse)
            .expect("rev")
            .decision
            .nat
            .rewrite_dst_port = Some(60_000);
        let node_served = |_: &SessionKey| NodeServedEvidence {
            handshake_wire: TcpHandshakeState::Established.to_wire(),
            shared_established: true,
            shared_incarnation: Some((session_id, 0)),
            shared_served: Some(50),
            shared_sibling_last_seen_ns: Some(t0 + 50 * SEC),
            ..NodeServedEvidence::default()
        };
        let ha = ha_with(&node_served, &forwards, &epoch);
        let _ = table.expire_stale_entries_ha(t0 + 62 * SEC, Some(&ha));
        assert!(
            table.entry_by_key(&forward).is_some(),
            "premise: forward row kept by its own sibling evidence"
        );
        assert!(
            table.entry_by_key(&reverse).is_none(),
            "#19300: non-reciprocal NAT companion must NOT be aligned and must reap"
        );
    }
}

/// #19300 short-window controls (Finding 4):
/// 1. ZERO unanswered-flood amplification: a 5 s UDP owner row with
///    `shared_established = true` and `sibling_last_seen_ns = None` (e.g.
///    unanswered default-UDP flow stamped by A's own ct-slice) reaps at +6 s,
///    NEVER held for `cadence + 1 s`.
/// 2. ZERO double-deferral: a 5 s UDP owner row with 30 s cadence (`freshness
///    = 32 s`) survives while sibling publishes fresh timestamps at cadence,
///    and once sibling stops at `quiet_at = t0 + 60 s`, reaps strictly within
///    ONE cadence grace (`<= quiet_at + 32 s + 2 s`), never double-deferred.
#[test]
fn non_tcp_short_window_owner_waits_for_cadence_floor_and_reaps_when_quiet_19300() {
    let t0 = 1_000 * SEC;
    let window = 5 * SEC;
    let cadence = 30 * SEC;
    let freshness = cadence + SESSION_GC_INTERVAL_NS + WHEEL_TICK_NS;
    let forwards = |_: i32| true;
    let epoch = |_: i32| 0u32;

    // 1. Unanswered 5 s UDP flow: zero flood amplification (reaps at +6 s).
    {
        let mut table = SessionTable::new();
        table.set_session_id_namespace(0, 1);
        let forward = non_tcp_key_v4(PROTO_UDP, 52_000, 5201);
        let (reverse, session_id) =
            install_local_non_tcp_pair(&mut table, &forward, NatDecision::default(), None, t0);
        for key in [&forward, &reverse] {
            table.entry_by_key_mut(key).expect("half").expires_after_ns = window;
            table.push_to_wheel(key, t0);
        }
        let node_served = |_: &SessionKey| NodeServedEvidence {
            handshake_wire: TcpHandshakeState::Established.to_wire(),
            shared_established: true,
            shared_incarnation: Some((session_id, 0)),
            shared_served: Some(1),
            shared_sibling_last_seen_ns: None,
            shared_evidence_max_cadence_ns: Some(cadence),
            ..NodeServedEvidence::default()
        };
        let ha = ha_with(&node_served, &forwards, &epoch);
        let expired = table.expire_stale_entries_ha(t0 + window + SEC, Some(&ha));
        assert!(
            table.entry_by_key(&forward).is_none() && table.entry_by_key(&reverse).is_none(),
            "#19300: unanswered 5 s UDP flow must reap at +6 s with zero cadence-floor amplification"
        );
        assert_eq!(count_closes(&mut table, &expired, &forward), 1);
    }

    // 2. Live 5 s UDP flow with 30 s cadence: survives while sibling restamps
    //    at +30 s and +60 s, then reaps within ONE cadence grace after +60 s.
    {
        let mut table = SessionTable::new();
        table.set_session_id_namespace(0, 1);
        let forward = non_tcp_key_v4(PROTO_UDP, 52_001, 5201);
        let (reverse, session_id) =
            install_local_non_tcp_pair(&mut table, &forward, NatDecision::default(), None, t0);
        for key in [&forward, &reverse] {
            table.entry_by_key_mut(key).expect("half").expires_after_ns = window;
            table.push_to_wheel(key, t0);
        }
        // Sibling already served and published initial timestamp at t0 + 3 s.
        let sibling_last_seen = Cell::new(t0 + 3 * SEC);
        let node_served = |_: &SessionKey| NodeServedEvidence {
            handshake_wire: TcpHandshakeState::Established.to_wire(),
            shared_established: true,
            shared_incarnation: Some((session_id, 0)),
            shared_served: Some(10),
            shared_sibling_last_seen_ns: Some(sibling_last_seen.get()),
            shared_evidence_max_cadence_ns: Some(cadence),
            ..NodeServedEvidence::default()
        };
        let ha = ha_with(&node_served, &forwards, &epoch);

        let quiet_at = t0 + 60 * SEC;
        let mut kept = 0usize;
        let mut now = t0;
        while now < quiet_at + 4 * SEC {
            now += SEC;
            if now == t0 + 30 * SEC || now == quiet_at {
                sibling_last_seen.set(now);
            }
            let expired = table.expire_stale_entries_ha(now, Some(&ha));
            kept += table.last_pop_stats().kept_alive_by_companion;
            assert_eq!(count_closes(&mut table, &expired, &forward), 0);
            assert!(
                table.entry_by_key(&forward).is_some() && table.entry_by_key(&reverse).is_some(),
                "#19300: live 5 s UDP owner reaped prematurely at +{} s",
                (now - t0) / SEC
            );
        }
        assert!(kept >= 1, "anti-vacuity: sibling KeepAlive ran (kept={kept})");

        let mut reaped_at = None;
        let mut closes = 0usize;
        while now < quiet_at + 3 * cadence {
            now += SEC;
            let expired = table.expire_stale_entries_ha(now, Some(&ha));
            closes += count_closes(&mut table, &expired, &forward);
            if table.entry_by_key(&forward).is_none() && table.entry_by_key(&reverse).is_none() {
                reaped_at = Some(now);
                break;
            }
        }
        let reaped_at =
            reaped_at.expect("#19300: short-window UDP owner must reap once sibling goes quiet");
        assert!(
            reaped_at > quiet_at + freshness && reaped_at <= quiet_at + freshness + 2 * SEC,
            "#19300: expected reap right after ONE cadence grace (+{}..={} s, no double deferral), got +{} s",
            (quiet_at + freshness - t0) / SEC,
            (quiet_at + freshness + 2 * SEC - t0) / SEC,
            (reaped_at - t0) / SEC,
        );
        assert_eq!(closes, 1);
    }
}

/// #19300 HA/sync, whole-node standby, `SharedPromote`, & closing-fuse controls:
/// 1. Peer-synced UDP replicas (`SyncImport`, `WorkerLocalImport`) never probe `node_served`.
/// 2. Standby stale-synced ceiling (`ReapStaleSynced`) never probes `node_served` and emits no Close.
/// 3. Whole-node HA standby (`node_active: false, forwards_rg: false`) never probes
///    `node_served` and never retains pre-demote `ForwardFlow` or `MissingNeighborSeed` rows.
/// 4. `SharedPromote` (BOTH forward and reverse) never enters `#19300` (`probes == 0`)
///    and cannot disturb `#19063` restore-fence holds.
/// 5. Closing TCP rows (`#10885` RST / FIN) keep their fixed fuse and never probe `node_served`.
#[test]
fn non_tcp_replicas_deliberate_reaps_and_tcp_closing_fuses_stay_intact_19300() {
    let t0 = 1_000 * SEC;

    // 1. Peer-synced UDP replicas never probe node_served.
    for origin in [SessionOrigin::SyncImport, SessionOrigin::WorkerLocalImport] {
        let mut table = SessionTable::new();
        let forward = non_tcp_key_v4(PROTO_UDP, 53_001, 53);
        let reverse = reverse_session_key(&forward, NatDecision::default());
        for (key, is_reverse) in [(&forward, false), (&reverse, true)] {
            let mut md = metadata();
            md.is_reverse = is_reverse;
            assert!(table.upsert_synced_with_origin(
                SessionInstall {
                    key: key.clone(),
                    decision: decision(),
                    metadata: md,
                    source_nat_static: None,
                    origin,
                    now_ns: t0,
                    protocol: PROTO_UDP,
                    tcp_flags: 0,
                    generation: 0,
                    session_id: 0x19300,
                    tcp_close_class: 0,
                    tcp_handshake_state: 0,
                    persistent_lease_hold: None,
                    fwd_packets: 10,
                    rev_packets: 10,
                },
                false,
            ));
        }
        let probes = Cell::new(0u64);
        let node_served = |_: &SessionKey| {
            probes.set(probes.get() + 1);
            NodeServedEvidence {
                handshake_wire: TcpHandshakeState::Established.to_wire(),
                shared_established: true,
                shared_incarnation: Some((0x19300, 0)),
                shared_served: Some(100),
                shared_sibling_last_seen_ns: Some(t0 + 61 * SEC),
                ..NodeServedEvidence::default()
            }
        };
        let forwards = |_: i32| true;
        let epoch = |_: i32| 0u32;
        let ha = ha_with(&node_served, &forwards, &epoch);
        let _ = table.expire_stale_entries_ha(t0 + 62 * SEC, Some(&ha));
        assert_eq!(
            probes.get(),
            0,
            "#19300/#18780: {origin:?} UDP replica must never probe node_served"
        );
        assert!(
            table.entry_by_key(&forward).is_none() && table.entry_by_key(&reverse).is_none(),
            "#19300/#18722: {origin:?} UDP replica reaps on its own window"
        );
    }

    // 2. Standby stale-synced ceiling (`ReapStaleSynced`) never probes `node_served`.
    {
        let mut table = SessionTable::new();
        table.set_session_id_namespace(0, 1);
        let forward = non_tcp_key_v4(PROTO_UDP, 53_002, 53);
        let (reverse, session_id) =
            install_local_non_tcp_pair(&mut table, &forward, NatDecision::default(), None, t0);
        let window = table
            .entry_by_key(&forward)
            .expect("forward")
            .expires_after_ns;
        let probes = Cell::new(0u64);
        let node_served = |_: &SessionKey| {
            probes.set(probes.get() + 1);
            NodeServedEvidence {
                handshake_wire: TcpHandshakeState::Established.to_wire(),
                shared_established: true,
                shared_incarnation: Some((session_id, 0)),
                shared_served: Some(100),
                shared_sibling_last_seen_ns: Some(t0 + 500 * SEC),
                ..NodeServedEvidence::default()
            }
        };
        let forwards = |_: i32| false;
        let epoch = |_: i32| 0u32;
        let ha = ha_with(&node_served, &forwards, &epoch);
        let _ = table.expire_stale_entries_ha(t0 + window + 2 * SEC, Some(&ha));
        assert!(table.entry_by_key(&forward).is_some(), "premise: standby HOLD");
        let ceiling = ha.stale_ceiling_ns(window);
        let expired = table.expire_stale_entries_ha(t0 + window + ceiling + 5 * SEC, Some(&ha));
        assert_eq!(probes.get(), 0);
        assert!(table.entry_by_key(&forward).is_none() && table.entry_by_key(&reverse).is_none());
        assert_eq!(count_closes(&mut table, &expired, &forward), 0);
    }

    // 3. Whole-node HA standby (`node_active: false, forwards_rg: false`) never
    //    probes `node_served` or retains `ForwardFlow` / `MissingNeighborSeed`.
    for origin in [SessionOrigin::ForwardFlow, SessionOrigin::MissingNeighborSeed] {
        let mut table = SessionTable::new();
        table.set_session_id_namespace(0, 1);
        let forward = non_tcp_key_v4(PROTO_UDP, 53_003, 53);
        assert!(table.install_with_protocol_with_origin(
            forward.clone(),
            decision(),
            metadata(),
            origin,
            t0,
            PROTO_UDP,
            0,
        ));
        let session_id = table.session_id_for(&forward);
        let probes = Cell::new(0u64);
        let node_served = |_: &SessionKey| {
            probes.set(probes.get() + 1);
            NodeServedEvidence {
                handshake_wire: TcpHandshakeState::Established.to_wire(),
                shared_established: true,
                shared_incarnation: Some((session_id, 0)),
                shared_served: Some(100),
                shared_sibling_last_seen_ns: Some(t0 + 61 * SEC),
                ..NodeServedEvidence::default()
            }
        };
        let forwards = |_: i32| false;
        let epoch = |_: i32| 0u32;
        let ha = ExpireHaContext {
            node_active: false,
            forwards_rg: &forwards,
            epoch_of: &epoch,
            ceiling_mult: STALE_SYNCED_CEILING_MULT,
            ceiling_abs_ns: STALE_SYNCED_CEILING_ABS_NS,
            node_served: &node_served,
            shared_row: &|_| None,
            fence_evidence_cadence_ns: 0,
        };
        let _ = table.expire_stale_entries_ha(t0 + 62 * SEC, Some(&ha));
        assert_eq!(
            probes.get(),
            0,
            "#19300: whole-node standby must never probe node_served for {origin:?}"
        );
        assert!(
            table.entry_by_key(&forward).is_none(),
            "#19300: whole-node standby must not retain {origin:?} from stale pre-demote sibling evidence"
        );
    }

    // 4. SharedPromote (BOTH forward and reverse) never enters `#19300`.
    {
        let mut table = SessionTable::new();
        table.set_session_id_namespace(0, 1);
        let forward = non_tcp_key_v4(PROTO_UDP, 53_004, 53);
        let reverse = reverse_session_key(&forward, NatDecision::default());
        for (key, is_reverse) in [(&forward, false), (&reverse, true)] {
            let mut md = metadata();
            md.is_reverse = is_reverse;
            assert!(table.upsert_synced_with_origin(
                SessionInstall {
                    key: key.clone(),
                    decision: decision(),
                    metadata: md,
                    source_nat_static: None,
                    origin: SessionOrigin::SharedPromote,
                    now_ns: t0,
                    protocol: PROTO_UDP,
                    tcp_flags: 0,
                    generation: 0,
                    session_id: 0x5_19300,
                    tcp_close_class: 0,
                    tcp_handshake_state: 0,
                    persistent_lease_hold: None,
                    fwd_packets: 10,
                    rev_packets: 10,
                },
                false,
            ));
        }
        let probes = Cell::new(0u64);
        let node_served = |_: &SessionKey| {
            probes.set(probes.get() + 1);
            NodeServedEvidence {
                handshake_wire: TcpHandshakeState::Established.to_wire(),
                shared_established: true,
                shared_incarnation: Some((0x5_19300, 0)),
                shared_served: Some(100),
                shared_sibling_last_seen_ns: Some(t0 + 61 * SEC),
                ..NodeServedEvidence::default()
            }
        };
        let forwards = |_: i32| true;
        let epoch = |_: i32| 0u32;
        let ha = ha_with(&node_served, &forwards, &epoch);
        let _ = table.expire_stale_entries_ha(t0 + 62 * SEC, Some(&ha));
        assert_eq!(
            probes.get(),
            0,
            "#19300: SharedPromote (forward and reverse) must bypass #19300 and stay on #19063"
        );
    }

    // 5. Closing TCP rows (RST and FIN, #10885/#14935) keep their fixed fuse.
    for (label, flags) in [
        ("tcp-rst", TCP_RST | TCP_ACK),
        ("tcp-fin", TCP_FIN | TCP_ACK),
    ] {
        let mut table = SessionTable::new();
        table.set_session_id_namespace(0, 1);
        let forward = key_v4();
        assert_eq!(forward.protocol, PROTO_TCP);
        assert!(table.install_with_protocol_with_origin(
            forward.clone(),
            decision(),
            metadata(),
            SessionOrigin::ForwardFlow,
            t0,
            PROTO_TCP,
            flags,
        ));
        let window = table
            .entry_by_key(&forward)
            .expect("closing")
            .expires_after_ns;
        let session_id = table.session_id_for(&forward);
        let probes = Cell::new(0u64);
        let node_served = |_: &SessionKey| {
            probes.set(probes.get() + 1);
            NodeServedEvidence {
                handshake_wire: TcpHandshakeState::Established.to_wire(),
                shared_established: true,
                shared_incarnation: Some((session_id, 0)),
                shared_served: Some(100),
                shared_sibling_last_seen_ns: Some(t0 + window + SEC),
                ..NodeServedEvidence::default()
            }
        };
        let forwards = |_: i32| true;
        let epoch = |_: i32| 0u32;
        let ha = ha_with(&node_served, &forwards, &epoch);
        let _ = table.expire_stale_entries_ha(t0 + window + 2 * SEC, Some(&ha));
        assert_eq!(probes.get(), 0, "#19300/#10885: {label} never probes node_served");
        assert!(table.entry_by_key(&forward).is_none());
    }
}

/// #19300 Fold Cycle 2: an orphaned/replaced reverse row `R_stale`
/// (`session_id = S1`) that points to a live replacement forward row `A_f`
/// (`session_id = S2`) and crosses strictly BEFORE `A_f` in the same sweep
/// must NOT probe or poison `non_tcp_dead_probed` for `A_f`. `R_stale` reaps
/// cleanly while `A_f` (`S2`) still probes `node_served` once, survives at
/// `sibling_ts`, and emits zero Close deltas.
#[test]
fn orphaned_reverse_row_does_not_poison_dead_probed_for_replacement_forward_19300() {
    let t0 = 1_000 * SEC;
    let mut table = SessionTable::new();
    table.set_session_id_namespace(0, 1);
    let forward = non_tcp_key_v4(PROTO_UDP, 54_001, 5201);
    let (reverse, s2) =
        install_local_non_tcp_pair(&mut table, &forward, NatDecision::default(), None, t0);
    // Advance A_f by 2 s so R_stale (bucket t0+60) is visited strictly BEFORE
    // A_f (bucket t0+62) in the same sweep at t0 + 63 s.
    assert!(table.lookup_with_origin(&forward, t0 + 2 * SEC, 0).is_some());
    // Tag R_stale with an older incarnation id S1 != S2.
    let s1 = s2.wrapping_sub(1);
    assert_ne!(s1, 0);
    table.entry_by_key_mut(&reverse).expect("reverse").session_id = s1;

    let sibling_ts = t0 + 50 * SEC;
    let probes = Cell::new(0u64);
    let node_served = |_: &SessionKey| {
        probes.set(probes.get() + 1);
        NodeServedEvidence {
            handshake_wire: TcpHandshakeState::Established.to_wire(),
            shared_established: true,
            shared_incarnation: Some((s2, 0)),
            shared_served: Some(120),
            shared_sibling_last_seen_ns: Some(sibling_ts),
            shared_evidence_max_cadence_ns: Some(NODE_SERVED_EVIDENCE_DEFAULT_CADENCE_NS),
            ..NodeServedEvidence::default()
        }
    };
    let forwards = |_: i32| true;
    let epoch = |_: i32| 0u32;
    let ha = ha_with(&node_served, &forwards, &epoch);

    let expired = table.expire_stale_entries_ha(t0 + 63 * SEC, Some(&ha));
    assert!(
        table.entry_by_key(&reverse).is_none(),
        "#19300: orphaned R_stale (S1) must reap cleanly"
    );
    assert!(
        table.entry_by_key(&forward).is_some(),
        "#19300: live replacement A_f (S2) must NOT be poisoned by R_stale in non_tcp_dead_probed"
    );
    assert_eq!(
        table.entry_by_key(&forward).expect("forward").last_seen_ns,
        sibling_ts,
        "#19300: live A_f (S2) re-stamped to sibling packet time"
    );
    assert_eq!(
        count_closes(&mut table, &expired, &forward),
        0,
        "#19300: live A_f (S2) must emit zero Close deltas"
    );
    assert_eq!(
        probes.get(),
        1,
        "#19300: R_stale must not probe; only live A_f (S2) probes once"
    );
}
