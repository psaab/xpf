//! #19302: cross-worker RSS-steered non-TCP reply promotion and HA SyncImport
//! preservation of per-application `inactivity_timeout_ns` when `rev_packets > 0`
//! (while keeping `rev_packets == 0` gated on the global timeout per `#10889`).
//!
//! Time is simulated (explicit `now_ns`), never the wall clock (#8218).

use super::tests::{decision, key_v4, metadata};
use super::*;
use crate::ip_proto::{PROTO_ICMP, PROTO_ICMPV6, PROTO_UDP};
use crate::nat::NatDecision;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const SEC: u64 = 1_000_000_000;
const APP_LONG_TIMEOUT_NS: u64 = 3_600 * SEC;
const APP_SHORT_TIMEOUT_NS: u64 = 10 * SEC;
const GLOBAL_UDP_TIMEOUT_NS: u64 = DEFAULT_UDP_SESSION_TIMEOUT_NS;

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
    assert_ne!(session_id, 0);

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

fn install_worker_local_replica_pair(
    table: &mut SessionTable,
    forward: &SessionKey,
    reverse: &SessionKey,
    nat: NatDecision,
    app_timeout_ns: Option<u64>,
    session_id: u64,
    now_ns: u64,
    install_forward: bool,
) {
    let mut fwd_dec = decision();
    fwd_dec.nat = nat;
    let mut fwd_meta = metadata();
    fwd_meta.inactivity_timeout_ns = app_timeout_ns;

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

    if install_forward {
        assert!(table.upsert_synced_with_origin(
            SessionInstall {
                key: forward.clone(),
                decision: fwd_dec,
                metadata: fwd_meta,
                source_nat_static: None,
                origin: SessionOrigin::WorkerLocalImport,
                now_ns,
                protocol: forward.protocol,
                tcp_flags: 0,
                generation: 0,
                session_id,
                tcp_close_class: 0,
                tcp_handshake_state: 0,
                persistent_lease_hold: None,
                fwd_packets: 1,
                rev_packets: 0,
            },
            false,
        ));
    }
    assert!(table.upsert_synced_with_origin(
        SessionInstall {
            key: reverse.clone(),
            decision: rev_dec,
            metadata: rev_meta,
            source_nat_static: None,
            origin: SessionOrigin::WorkerLocalImport,
            now_ns,
            protocol: reverse.protocol,
            tcp_flags: 0,
            generation: 0,
            session_id,
            tcp_close_class: 0,
            tcp_handshake_state: 0,
            persistent_lease_hold: None,
            fwd_packets: 1,
            rev_packets: 0,
        },
        false,
    ));
}

#[test]
fn split_worker_udp_app_timeout_reply_promotes_owner_immediately_19302() {
    let snat = NatDecision {
        rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42))),
        rewrite_src_port: Some(49_302),
        ..NatDecision::default()
    };
    for (label, nat, install_forward_on_b) in [
        ("udp-plain-both-halves", NatDecision::default(), true),
        ("udp-snat-both-halves", snat, true),
        ("udp-snat-reverse-only-materialized", snat, false),
    ] {
        let t0 = 1_000 * SEC;
        let mut worker_a = SessionTable::new();
        worker_a.set_session_id_namespace(0, 1);
        let mut worker_b = SessionTable::new();
        worker_b.set_session_id_namespace(0, 2);

        let forward = non_tcp_key_v4(PROTO_UDP, 55_001, 5060);
        let (reverse, session_id) = install_local_non_tcp_pair(
            &mut worker_a,
            &forward,
            nat,
            Some(APP_LONG_TIMEOUT_NS),
            t0,
        );
        for key in [&forward, &reverse] {
            let entry = worker_a.entry_by_key(key).expect("owner half");
            assert!(!entry.established, "{label}: owner starts unestablished");
            assert_eq!(entry.expires_after_ns, GLOBAL_UDP_TIMEOUT_NS);
        }

        install_worker_local_replica_pair(
            &mut worker_b,
            &forward,
            &reverse,
            nat,
            Some(APP_LONG_TIMEOUT_NS),
            session_id,
            t0,
            install_forward_on_b,
        );

        // Reverse reply lands on sibling Worker B.
        let reply_ns = t0 + 5 * SEC;
        assert!(
            worker_b.lookup_with_origin(&reverse, reply_ns, 0).is_some(),
            "{label}: reverse reply must hit Worker B replica"
        );
        let b_rev = worker_b.entry_by_key(&reverse).expect("B reverse");
        assert!(b_rev.established, "{label}: B reverse promoted");
        assert_eq!(b_rev.expires_after_ns, APP_LONG_TIMEOUT_NS);

        let mut relays = Vec::new();
        worker_b.drain_handshake_relays_into(&mut relays);
        assert_eq!(
            relays.len(),
            1,
            "#19302 {label}: sibling non-TCP reply promotion must queue one relay to owner"
        );
        assert_eq!(relays[0].forward_key, forward);
        assert_eq!(relays[0].session_id, session_id);
        assert_eq!(relays[0].stage, HandshakeRelayStage::NonTcpPromoted);
        assert_eq!(
            relays[0].target_worker, None,
            "#19302 {label}: terminal NonTcpPromoted relay broadcasts to live siblings (matching Completed/Closed)"
        );

        // Second reply on Worker B must NOT queue a duplicate relay.
        assert!(
            worker_b
                .lookup_with_origin(&reverse, reply_ns + SEC, 0)
                .is_some()
        );
        let mut second_relays = Vec::new();
        worker_b.drain_handshake_relays_into(&mut second_relays);
        assert!(
            second_relays.is_empty(),
            "#19302 {label}: non-TCP promotion relay must be strictly one-shot"
        );

        // Worker A applies the relay immediately (well before 60s GC).
        let relay_ns = reply_ns + 1_000_000;
        assert!(
            worker_a.apply_handshake_relay(&relays[0], relay_ns),
            "#19302 {label}: owner A must accept non-TCP promotion relay"
        );
        for key in [&forward, &reverse] {
            let entry = worker_a.entry_by_key(key).expect("owner promoted half");
            assert!(entry.established, "#19302 {label}: owner half must promote");
            assert_eq!(
                entry.expires_after_ns, APP_LONG_TIMEOUT_NS,
                "#19302 {label}: owner half must adopt 3600s app timeout"
            );
        }
        assert_eq!(
            worker_a.conntrack_state_for(&forward),
            crate::afxdp::bpf_map::SESS_STATE_ESTABLISHED,
            "#19302 {label}: promoted owner forward conntrack state must be ESTABLISHED"
        );

        // Subsequent forward hit on Worker A keeps the 3600s app window (never reverts to 60s).
        let fwd_hit_ns = t0 + 20 * SEC;
        assert!(
            worker_a
                .lookup_with_origin(&forward, fwd_hit_ns, 0)
                .is_some()
        );
        assert_eq!(
            worker_a
                .entry_by_key(&forward)
                .expect("owner fwd")
                .expires_after_ns,
            APP_LONG_TIMEOUT_NS,
            "#19302 {label}: forward hit on owner must keep promoted app timeout"
        );

        // Survives well past the 60s global window with NO further traffic and NO HA shared fallback.
        let past_global = fwd_hit_ns + GLOBAL_UDP_TIMEOUT_NS + 30 * SEC;
        worker_a.last_gc_ns = past_global - SESSION_GC_INTERVAL_NS;
        assert!(
            worker_a.expire_stale_entries(past_global).is_empty(),
            "#19302 {label}: promoted owner must survive past global UDP timeout"
        );
        assert!(worker_a.entry_by_key(&forward).is_some());
        assert!(worker_a.entry_by_key(&reverse).is_some());

        // Reaps cleanly after the 3600s app timeout.
        let past_app = fwd_hit_ns + APP_LONG_TIMEOUT_NS + 5 * SEC;
        worker_a.last_gc_ns = past_app - SESSION_GC_INTERVAL_NS;
        let _ = worker_a.expire_stale_entries(past_app);
        assert!(
            worker_a.entry_by_key(&forward).is_none(),
            "#19302 {label}: owner forward must reap after 3600s app timeout"
        );
        assert!(
            worker_a.entry_by_key(&reverse).is_none(),
            "#19302 {label}: owner reverse must reap after 3600s app timeout"
        );
    }
}

#[test]
fn split_worker_short_non_tcp_app_timeout_reply_promotes_and_reaps_promptly_19302() {
    // Exercise both reply_ns < T (t0 + 2s) and idle > T < global (t0 + 15s with
    // T = 10s < 60s global): the reply starts the 10s app window from reply_ns
    // so owner survives at reply_ns + 5s and reaps cleanly at reply_ns + 12s,
    // and pressure_shed_unreplied is cleared on promotion.
    for (label, reply_offset_secs) in [("reply-before-T", 2u64), ("reply-after-T-before-global", 15u64)] {
        let t0 = 1_000 * SEC;
        let mut worker_a = SessionTable::new();
        worker_a.set_session_id_namespace(0, 1);
        let mut worker_b = SessionTable::new();
        worker_b.set_session_id_namespace(0, 2);

        let forward = non_tcp_key_v4(PROTO_UDP, 55_002, 5353);
        let (reverse, session_id) = install_local_non_tcp_pair(
            &mut worker_a,
            &forward,
            NatDecision::default(),
            Some(APP_SHORT_TIMEOUT_NS),
            t0,
        );
        assert!(
            worker_a.pressure_shed_unreplied.contains_key(&forward),
            "#19302 {label}: premise, unreplied owner starts in pressure_shed_unreplied"
        );
        install_worker_local_replica_pair(
            &mut worker_b,
            &forward,
            &reverse,
            NatDecision::default(),
            Some(APP_SHORT_TIMEOUT_NS),
            session_id,
            t0,
            true,
        );

        let reply_ns = t0 + reply_offset_secs * SEC;
        assert!(worker_b.lookup_with_origin(&reverse, reply_ns, 0).is_some());
        let mut relays = Vec::new();
        worker_b.drain_handshake_relays_into(&mut relays);
        assert_eq!(relays.len(), 1);
        assert_eq!(relays[0].stage, HandshakeRelayStage::NonTcpPromoted);
        assert_eq!(relays[0].target_worker, None);
        assert!(worker_a.apply_handshake_relay(&relays[0], reply_ns));

        for key in [&forward, &reverse] {
            let entry = worker_a.entry_by_key(key).expect("promoted half");
            assert!(entry.established);
            assert_eq!(entry.expires_after_ns, APP_SHORT_TIMEOUT_NS);
            assert_eq!(entry.last_seen_ns, reply_ns);
        }
        assert!(
            !worker_a.pressure_shed_unreplied.contains_key(&forward),
            "#19302 {label}: NonTcpPromoted relay must clear pressure_shed_unreplied"
        );
        assert!(
            !SessionTable::is_pressure_shed_unreplied(
                &forward,
                worker_a.entry_by_key(&forward).expect("fwd"),
                false,
            ),
            "#19302 {label}: promoted app-timeout non-TCP row must stay excluded from is_pressure_shed_unreplied"
        );

        // Must survive mid-window at reply_ns + 5s (even when reply_ns + 5s - t0 == 20s > T!).
        let mid_short = reply_ns + 5 * SEC;
        worker_a.last_gc_ns = mid_short - SESSION_GC_INTERVAL_NS;
        assert!(
            worker_a.expire_stale_entries(mid_short).is_empty(),
            "#19302 {label}: promoted short-app owner must survive inside app window from reply_ns"
        );
        assert!(worker_a.entry_by_key(&forward).is_some());
        assert!(worker_a.entry_by_key(&reverse).is_some());

        // Must reap promptly after the 10s app timeout rather than lingering for 60s global.
        let past_short = reply_ns + APP_SHORT_TIMEOUT_NS + 2 * SEC;
        worker_a.last_gc_ns = past_short - SESSION_GC_INTERVAL_NS;
        let _ = worker_a.expire_stale_entries(past_short);
        assert!(
            worker_a.entry_by_key(&forward).is_none() && worker_a.entry_by_key(&reverse).is_none(),
            "#19302 {label}: short app timeout (10s) must reap promptly on owner instead of holding 60s"
        );
    }
}

#[test]
fn split_worker_non_tcp_promotion_reaches_serving_shared_promote_sibling_19302() {
    let t0 = 1_000 * SEC;
    let mut worker_a = SessionTable::new();
    worker_a.set_session_id_namespace(0, 1);
    let mut worker_b = SessionTable::new();
    worker_b.set_session_id_namespace(0, 2);
    let mut worker_c = SessionTable::new();
    worker_c.set_session_id_namespace(0, 3);
    let mut worker_d = SessionTable::new();
    worker_d.set_session_id_namespace(0, 4);

    let forward = non_tcp_key_v4(PROTO_UDP, 55_302, 5060);
    let (reverse, session_id) = install_local_non_tcp_pair(
        &mut worker_a,
        &forward,
        NatDecision::default(),
        Some(APP_LONG_TIMEOUT_NS),
        t0,
    );
    install_worker_local_replica_pair(
        &mut worker_b,
        &forward,
        &reverse,
        NatDecision::default(),
        Some(APP_LONG_TIMEOUT_NS),
        session_id,
        t0,
        true,
    );
    // Worker C holds a serving SharedPromote forward copy (e.g. post-HA-activation
    // or fabric-promoted serving sibling) with served_here == true.
    let mut fwd_meta_c = metadata();
    fwd_meta_c.inactivity_timeout_ns = Some(APP_LONG_TIMEOUT_NS);
    assert!(worker_c.upsert_synced_with_origin(
        SessionInstall {
            key: forward.clone(),
            decision: decision(),
            metadata: fwd_meta_c,
            source_nat_static: None,
            origin: SessionOrigin::SharedPromote,
            now_ns: t0,
            protocol: PROTO_UDP,
            tcp_flags: 0,
            generation: 0,
            session_id,
            tcp_close_class: 0,
            tcp_handshake_state: 0,
            persistent_lease_hold: None,
            fwd_packets: 1,
            rev_packets: 0,
        },
        false,
    ));
    assert!(worker_c.lookup_with_origin(&forward, t0 + SEC, 0).is_some());
    assert!(
        !worker_c.entry_by_key(&forward).expect("C fwd").established,
        "premise: forward hit on SharedPromote does not promote without reverse reply"
    );

    // Worker D holds an idle replica (served_here == false).
    install_worker_local_replica_pair(
        &mut worker_d,
        &forward,
        &reverse,
        NatDecision::default(),
        Some(APP_LONG_TIMEOUT_NS),
        session_id,
        t0,
        true,
    );

    // Reverse reply lands on Worker B -> broadcasts NonTcpPromoted (target_worker: None).
    let reply_ns = t0 + 3 * SEC;
    assert!(worker_b.lookup_with_origin(&reverse, reply_ns, 0).is_some());
    let mut relays = Vec::new();
    worker_b.drain_handshake_relays_into(&mut relays);
    assert_eq!(relays.len(), 1);
    assert_eq!(relays[0].stage, HandshakeRelayStage::NonTcpPromoted);
    assert_eq!(relays[0].target_worker, None);

    // Both authoring Worker A and serving SharedPromote Worker C accept and promote to 3600s.
    assert!(worker_a.apply_handshake_relay(&relays[0], reply_ns));
    assert!(worker_c.apply_handshake_relay(&relays[0], reply_ns));
    assert!(worker_a.entry_by_key(&forward).expect("A fwd").established);
    assert_eq!(
        worker_a.entry_by_key(&forward).expect("A fwd").expires_after_ns,
        APP_LONG_TIMEOUT_NS
    );
    assert!(worker_c.entry_by_key(&forward).expect("C fwd").established);
    assert_eq!(
        worker_c.entry_by_key(&forward).expect("C fwd").expires_after_ns,
        APP_LONG_TIMEOUT_NS
    );

    // Idle Worker D refuses and stays on 60s global window.
    assert!(!worker_d.apply_handshake_relay(&relays[0], reply_ns));
    assert!(!worker_d.entry_by_key(&forward).expect("D fwd").established);
    assert_eq!(
        worker_d.entry_by_key(&forward).expect("D fwd").expires_after_ns,
        GLOBAL_UDP_TIMEOUT_NS
    );
}

#[test]
fn ha_sync_import_non_tcp_promotes_with_rev_packets_and_gates_zero_19302() {
    let cases = [
        (
            "udp-v4-long",
            non_tcp_key_v4(PROTO_UDP, 56_001, 5060),
            APP_LONG_TIMEOUT_NS,
            DEFAULT_UDP_SESSION_TIMEOUT_NS,
        ),
        (
            "udp-v4-short",
            non_tcp_key_v4(PROTO_UDP, 56_002, 5353),
            APP_SHORT_TIMEOUT_NS,
            DEFAULT_UDP_SESSION_TIMEOUT_NS,
        ),
        (
            "icmp-v4-long",
            non_tcp_key_v4(PROTO_ICMP, 0x1932, 0x1932),
            APP_LONG_TIMEOUT_NS,
            DEFAULT_ICMP_SESSION_TIMEOUT_NS,
        ),
        (
            "icmp-v6-long",
            non_tcp_key_v6(PROTO_ICMPV6, 0x1936, 0x1936),
            APP_LONG_TIMEOUT_NS,
            DEFAULT_ICMP_SESSION_TIMEOUT_NS,
        ),
        (
            "gre-v4-long",
            non_tcp_key_v4(47, 0, 0),
            APP_LONG_TIMEOUT_NS,
            OTHER_SESSION_TIMEOUT_NS,
        ),
    ];

    for (label, forward, app_timeout_ns, global_timeout_ns) in cases {
        let t0 = 2_000 * SEC;
        let reverse = reverse_session_key(&forward, NatDecision::default());
        let session_id = (1u64 << 48) | 77;

        let mk_install = |key: &SessionKey, is_reverse: bool, sid: u64, rev_packets: u64, now_ns: u64| {
            let mut meta = metadata();
            meta.is_reverse = is_reverse;
            meta.inactivity_timeout_ns = Some(app_timeout_ns);
            SessionInstall {
                key: key.clone(),
                decision: decision(),
                metadata: meta,
                source_nat_static: None,
                origin: SessionOrigin::SyncImport,
                now_ns,
                protocol: key.protocol,
                tcp_flags: 0,
                generation: 1,
                session_id: sid,
                tcp_close_class: 0,
                tcp_handshake_state: 0,
                persistent_lease_hold: None,
                fwd_packets: 1,
                rev_packets,
            }
        };

        // 1. Fresh HA import with rev_packets > 0 promotes immediately to app_timeout_ns.
        let mut standby_replied = SessionTable::new();
        assert!(standby_replied.upsert_synced_with_origin(
            mk_install(&forward, false, session_id, 2, t0),
            false,
        ));
        assert!(standby_replied.upsert_synced_with_origin(
            mk_install(&reverse, true, session_id, 2, t0),
            false,
        ));
        for key in [&forward, &reverse] {
            let entry = standby_replied.entry_by_key(key).expect("replied import");
            assert!(
                entry.established,
                "#19302 {label}: HA import with rev_packets > 0 must be established"
            );
            assert_eq!(
                entry.expires_after_ns, app_timeout_ns,
                "#19302 {label}: HA import with rev_packets > 0 must use app timeout"
            );
        }

        // After HA activation (refresh_for_ha_transition), the promoted app timeout persists.
        let activate_ns = t0 + 5 * SEC;
        let mut fwd_meta = metadata();
        fwd_meta.inactivity_timeout_ns = Some(app_timeout_ns);
        assert!(standby_replied.refresh_for_ha_transition(
            &forward,
            decision(),
            fwd_meta,
            activate_ns,
        ));
        let mut rev_meta = metadata();
        rev_meta.is_reverse = true;
        rev_meta.inactivity_timeout_ns = Some(app_timeout_ns);
        assert!(standby_replied.refresh_for_ha_transition(
            &reverse,
            decision(),
            rev_meta,
            activate_ns,
        ));
        if app_timeout_ns > global_timeout_ns {
            let past_global = activate_ns + global_timeout_ns + 10 * SEC;
            standby_replied.last_gc_ns = past_global - SESSION_GC_INTERVAL_NS;
            assert!(
                standby_replied.expire_stale_entries(past_global).is_empty(),
                "#19302 {label}: activated HA import must survive past global timeout"
            );
            assert!(standby_replied.entry_by_key(&forward).is_some());
        }
        let past_app = activate_ns + app_timeout_ns + 5 * SEC;
        standby_replied.last_gc_ns = past_app - SESSION_GC_INTERVAL_NS;
        let _ = standby_replied.expire_stale_entries(past_app);
        assert!(
            standby_replied.entry_by_key(&forward).is_none()
                && standby_replied.entry_by_key(&reverse).is_none(),
            "#19302 {label}: activated HA import must reap after app timeout"
        );

        // 2. HA import with rev_packets == 0 remains gated on global timeout (#10889),
        //    then promotes monotonically when a same-id update arrives with rev_packets > 0,
        //    and does not regress or slide anchor on a stale same-id rev_packets == 0 resend.
        let mut standby = SessionTable::new();
        assert!(standby.upsert_synced_with_origin(
            mk_install(&forward, false, session_id, 0, t0),
            false,
        ));
        assert!(standby.upsert_synced_with_origin(
            mk_install(&reverse, true, session_id, 0, t0),
            false,
        ));
        for key in [&forward, &reverse] {
            let entry = standby.entry_by_key(key).expect("unreplied import");
            assert!(
                !entry.established,
                "#19302/#10889 {label}: rev_packets == 0 must remain unestablished"
            );
            assert_eq!(entry.expires_after_ns, global_timeout_ns);
        }

        // Same-id rev=0 snapshot resend preserves last_seen_ns (#16043).
        let resend_zero_ns = t0 + 15 * SEC;
        assert!(standby.upsert_synced_with_origin(
            mk_install(&forward, false, session_id, 0, resend_zero_ns),
            false,
        ));
        assert_eq!(
            standby.entry_by_key(&forward).expect("fwd").last_seen_ns,
            t0,
            "#16043 {label}: rev=0 snapshot resend must preserve anchor"
        );

        // Same-id update with rev_packets > 0 promotes and re-anchors.
        let promote_ns = t0 + 25 * SEC;
        assert!(standby.upsert_synced_with_origin(
            mk_install(&forward, false, session_id, 3, promote_ns),
            false,
        ));
        assert!(standby.upsert_synced_with_origin(
            mk_install(&reverse, true, session_id, 3, promote_ns),
            false,
        ));
        for key in [&forward, &reverse] {
            let entry = standby.entry_by_key(key).expect("promoted import");
            assert!(entry.established, "#19302 {label}: same-id rev>0 must promote");
            assert_eq!(entry.expires_after_ns, app_timeout_ns);
            assert_eq!(entry.last_seen_ns, promote_ns);
        }

        // Stale same-id resend with rev_packets == 0 must stay promoted and preserve anchor.
        let stale_resend_ns = t0 + 40 * SEC;
        assert!(standby.upsert_synced_with_origin(
            mk_install(&forward, false, session_id, 0, stale_resend_ns),
            false,
        ));
        let fwd_after_stale = standby.entry_by_key(&forward).expect("fwd");
        assert!(
            fwd_after_stale.established,
            "#19302 {label}: stale rev=0 resend must not regress promoted state"
        );
        assert_eq!(fwd_after_stale.expires_after_ns, app_timeout_ns);
        assert_eq!(
            fwd_after_stale.last_seen_ns, promote_ns,
            "#16043/#19302 {label}: stale resend must not slide inactivity anchor"
        );

        // New incarnation (different session_id) with rev_packets == 0 resets to gated.
        let new_sid = session_id + 1;
        let new_inc_ns = t0 + 50 * SEC;
        assert!(standby.upsert_synced_with_origin(
            mk_install(&forward, false, new_sid, 0, new_inc_ns),
            false,
        ));
        let fwd_new = standby.entry_by_key(&forward).expect("new inc");
        assert!(
            !fwd_new.established,
            "#19302 {label}: new incarnation with rev=0 must start gated"
        );
        assert_eq!(fwd_new.expires_after_ns, global_timeout_ns);

        // 3. Opposite-direction companion monotonicity (install.rs): when the
        //    reverse half is already promoted for S1, a subsequent forward
        //    import carrying S1 and rev_packets == 0 inherits promoted state.
        let mut standby_companion = SessionTable::new();
        assert!(standby_companion.upsert_synced_with_origin(
            mk_install(&reverse, true, session_id, 2, t0),
            false,
        ));
        assert!(standby_companion.upsert_synced_with_origin(
            mk_install(&forward, false, session_id, 0, t0 + 5 * SEC),
            false,
        ));
        let fwd_from_rev = standby_companion.entry_by_key(&forward).expect("fwd from rev");
        assert!(
            fwd_from_rev.established,
            "#19302 {label}: forward import with rev=0 must inherit same-id promoted reverse companion"
        );
        assert_eq!(fwd_from_rev.expires_after_ns, app_timeout_ns);

        // 4. Plain non-TCP (inactivity_timeout_ns: None) same-id resend
        //    preserves #16043 anchor, and a None -> Some(app) transition with
        //    rev_packets == 0 does NOT falsely inherit established=true from
        //    the prior None row.
        let mut standby_none = SessionTable::new();
        let mut plain_install = mk_install(&forward, false, session_id, 0, t0);
        plain_install.metadata.inactivity_timeout_ns = None;
        assert!(standby_none.upsert_synced_with_origin(plain_install, false));
        let mut plain_resend = mk_install(&forward, false, session_id, 0, t0 + 15 * SEC);
        plain_resend.metadata.inactivity_timeout_ns = None;
        assert!(standby_none.upsert_synced_with_origin(plain_resend, false));
        assert_eq!(
            standby_none.entry_by_key(&forward).expect("plain").last_seen_ns,
            t0,
            "#16043 {label}: inactivity_timeout_ns=None resend must preserve last_seen_ns anchor"
        );
        assert!(standby_none.upsert_synced_with_origin(
            mk_install(&forward, false, session_id, 0, t0 + 20 * SEC),
            false,
        ));
        let transitioned = standby_none.entry_by_key(&forward).expect("None->Some");
        assert!(
            !transitioned.established,
            "#19302 {label}: None -> Some(app) with rev_packets==0 must NOT falsely inherit established=true"
        );
        assert_eq!(transitioned.expires_after_ns, global_timeout_ns);
    }
}

#[test]
fn update_session_non_tcp_reverse_propagates_to_companion_and_relays_19302() {
    let t0 = 1_000 * SEC;
    let mut worker_a = SessionTable::new();
    worker_a.set_session_id_namespace(0, 1);
    let mut worker_b = SessionTable::new();
    worker_b.set_session_id_namespace(0, 2);

    let forward = non_tcp_key_v4(PROTO_UDP, 57_001, 5060);
    let (reverse, session_id) = install_local_non_tcp_pair(
        &mut worker_a,
        &forward,
        NatDecision::default(),
        Some(APP_LONG_TIMEOUT_NS),
        t0,
    );
    install_worker_local_replica_pair(
        &mut worker_b,
        &forward,
        &reverse,
        NatDecision::default(),
        Some(APP_LONG_TIMEOUT_NS),
        session_id,
        t0,
        true,
    );

    let reply_ns = t0 + 3 * SEC;
    let mut rev_meta = metadata();
    rev_meta.is_reverse = true;
    rev_meta.inactivity_timeout_ns = Some(APP_LONG_TIMEOUT_NS);
    assert!(worker_b.update_session(
        SessionUpdate {
            key: &reverse,
            decision: decision(),
            metadata: rev_meta,
            origin: SessionOrigin::SharedPromote,
            now_ns: reply_ns,
            protocol: PROTO_UDP,
            tcp_flags: 0,
            ack: None,
        },
        false,
    ));

    // Local forward companion on Worker B must be promoted too, and
    // pressure_shed_unreplied cleared.
    let b_fwd = worker_b.entry_by_key(&forward).expect("B forward");
    assert!(
        b_fwd.established,
        "#19302: update_session on non-TCP reverse must promote local forward companion"
    );
    assert_eq!(b_fwd.expires_after_ns, APP_LONG_TIMEOUT_NS);
    assert!(
        !worker_b.pressure_shed_unreplied.contains_key(&forward),
        "#19302: update_session non-TCP reverse promotion must clear pressure_shed_unreplied"
    );

    // And a relay must propagate to authoring Worker A (clearing A's pressure-shed mark too).
    assert!(
        worker_a.pressure_shed_unreplied.contains_key(&forward),
        "premise: owner A starts in pressure_shed_unreplied"
    );
    let mut relays = Vec::new();
    worker_b.drain_handshake_relays_into(&mut relays);
    assert_eq!(relays.len(), 1);
    assert_eq!(relays[0].stage, HandshakeRelayStage::NonTcpPromoted);
    assert_eq!(relays[0].target_worker, None);
    assert!(worker_a.apply_handshake_relay(&relays[0], reply_ns));
    assert!(worker_a.entry_by_key(&forward).expect("A fwd").established);
    assert_eq!(
        worker_a.entry_by_key(&forward).expect("A fwd").expires_after_ns,
        APP_LONG_TIMEOUT_NS
    );
    assert!(
        !worker_a.pressure_shed_unreplied.contains_key(&forward),
        "#19302: relayed promotion must clear owner A's pressure_shed_unreplied"
    );
    // Subsequent forward update_session on owner A must NOT re-insert into pressure_shed_unreplied.
    let mut fwd_meta_a = metadata();
    fwd_meta_a.inactivity_timeout_ns = Some(APP_LONG_TIMEOUT_NS);
    assert!(worker_a.update_session(
        SessionUpdate {
            key: &forward,
            decision: decision(),
            metadata: fwd_meta_a,
            origin: SessionOrigin::ForwardFlow,
            now_ns: reply_ns + SEC,
            protocol: PROTO_UDP,
            tcp_flags: 0,
            ack: None,
        },
        false,
    ));
    assert!(
        !worker_a.pressure_shed_unreplied.contains_key(&forward),
        "#19302: promoted non-TCP owner must not re-enter pressure_shed_unreplied on forward update_session"
    );
}

#[test]
fn ct_slice_emit_carries_shared_rev_packets_for_split_non_tcp_19302() {
    let t0 = 1_000 * SEC;
    let mut worker_a = SessionTable::new();
    worker_a.set_session_id_namespace(0, 1);
    let forward = non_tcp_key_v4(PROTO_UDP, 58_001, 5060);
    let (_reverse, _session_id) = install_local_non_tcp_pair(
        &mut worker_a,
        &forward,
        NatDecision::default(),
        Some(APP_LONG_TIMEOUT_NS),
        t0,
    );
    let identity = worker_a
        .ct_slice_emit_identity_for(&forward)
        .expect("forward identity");
    assert_eq!(
        worker_a.entry_by_key(&forward).expect("fwd").counters.rev_packets,
        0,
        "premise: owner A has 0 local rev_packets when sibling B serves all replies"
    );

    let established = TcpHandshakeState::Established.to_wire();
    assert!(worker_a.emit_ct_slice_state_update(&forward, identity, established, 5, 2));
    let updates: Vec<_> = worker_a
        .drain_deltas(16)
        .into_iter()
        .filter(|d| d.kind == SessionDeltaKind::Update)
        .collect();
    assert_eq!(updates.len(), 1);
    assert_eq!(
        updates[0].counters.rev_packets, 5,
        "#19302: ct-slice HA Update must carry shared rev_packets so standby promotes on import"
    );
    assert_eq!(updates[0].counters.fwd_packets, 2);
    assert_eq!(
        updates[0].tcp_handshake_state, 0,
        "#19302: non-TCP ct-slice HA Update must not leak TCP handshake wire state"
    );
}

#[test]
fn non_tcp_promotion_relay_rejects_wrong_incarnation_idle_replica_and_tcp_19302() {
    let t0 = 1_000 * SEC;
    let mut worker_a = SessionTable::new();
    worker_a.set_session_id_namespace(0, 1);
    let mut worker_c = SessionTable::new();
    worker_c.set_session_id_namespace(0, 3);

    let forward = non_tcp_key_v4(PROTO_UDP, 59_001, 5060);
    let (reverse, session_id) = install_local_non_tcp_pair(
        &mut worker_a,
        &forward,
        NatDecision::default(),
        Some(APP_LONG_TIMEOUT_NS),
        t0,
    );
    install_worker_local_replica_pair(
        &mut worker_c,
        &forward,
        &reverse,
        NatDecision::default(),
        Some(APP_LONG_TIMEOUT_NS),
        session_id,
        t0,
        true,
    );

    let mk_relay = |forward_key: SessionKey, sid: u64, stage: HandshakeRelayStage| HandshakeRelay {
        reverse_key: reverse_session_key(&forward_key, NatDecision::default()),
        forward_key,
        session_id: sid,
        stage,
        target_worker: Some(1),
        synack_ack: None,
        server_ack_end: None,
        close_bits: 0,
        emit_ha_update: false,
    };

    // 1. Wrong session_id and session_id == 0 must be rejected.
    assert!(!worker_a.apply_handshake_relay(
        &mk_relay(forward.clone(), session_id.wrapping_add(1), HandshakeRelayStage::NonTcpPromoted),
        t0 + SEC,
    ));
    assert!(!worker_a.apply_handshake_relay(
        &mk_relay(forward.clone(), 0, HandshakeRelayStage::NonTcpPromoted),
        t0 + SEC,
    ));
    assert!(!worker_a.entry_by_key(&forward).expect("fwd").established);

    // 2. TCP relay stages must be rejected on non-TCP rows.
    for tcp_stage in [
        HandshakeRelayStage::Promoted,
        HandshakeRelayStage::Completed,
        HandshakeRelayStage::Closed,
    ] {
        assert!(!worker_a.apply_handshake_relay(
            &mk_relay(forward.clone(), session_id, tcp_stage),
            t0 + SEC,
        ));
    }

    // 3. Idle sibling replica (served_here == false) must reject NonTcpPromoted.
    assert!(!worker_c.apply_handshake_relay(
        &mk_relay(forward.clone(), session_id, HandshakeRelayStage::NonTcpPromoted),
        t0 + SEC,
    ));
    assert!(!worker_c.entry_by_key(&forward).expect("C fwd").established);
    assert_eq!(
        worker_c.entry_by_key(&forward).expect("C fwd").expires_after_ns,
        GLOBAL_UDP_TIMEOUT_NS
    );

    // 4. Valid relay applies once; duplicate relay is idempotent and does NOT slide last_seen_ns.
    let first_ns = t0 + 2 * SEC;
    assert!(worker_a.apply_handshake_relay(
        &mk_relay(forward.clone(), session_id, HandshakeRelayStage::NonTcpPromoted),
        first_ns,
    ));
    assert_eq!(
        worker_a.entry_by_key(&forward).expect("fwd").last_seen_ns,
        first_ns
    );
    assert!(!worker_a.apply_handshake_relay(
        &mk_relay(forward.clone(), session_id, HandshakeRelayStage::NonTcpPromoted),
        first_ns + 50 * SEC,
    ));
    assert_eq!(
        worker_a.entry_by_key(&forward).expect("fwd").last_seen_ns,
        first_ns,
        "#19302: duplicate NonTcpPromoted relay must not slide last_seen_ns"
    );

    // 5. NonTcpPromoted must be rejected on TCP rows.
    let tcp_fwd = key_v4();
    assert_eq!(tcp_fwd.protocol, PROTO_TCP);
    let mut tcp_meta = metadata();
    tcp_meta.inactivity_timeout_ns = Some(APP_LONG_TIMEOUT_NS);
    assert!(worker_a.install_with_protocol_with_origin(
        tcp_fwd.clone(),
        decision(),
        tcp_meta,
        SessionOrigin::ForwardFlow,
        t0,
        PROTO_TCP,
        crate::tcp_flags::TCP_SYN,
    ));
    let tcp_sid = worker_a.session_id_for(&tcp_fwd);
    assert!(!worker_a.apply_handshake_relay(
        &mk_relay(tcp_fwd.clone(), tcp_sid, HandshakeRelayStage::NonTcpPromoted),
        t0 + SEC,
    ));
    assert!(!worker_a.entry_by_key(&tcp_fwd).expect("tcp fwd").established);

    // 6. Single-worker (non-split) UDP reverse hit queues ZERO relays.
    let local_fwd = non_tcp_key_v4(PROTO_UDP, 59_002, 5060);
    let (local_rev, _) = install_local_non_tcp_pair(
        &mut worker_a,
        &local_fwd,
        NatDecision::default(),
        Some(APP_LONG_TIMEOUT_NS),
        t0,
    );
    assert!(worker_a.lookup_with_origin(&local_rev, t0 + 3 * SEC, 0).is_some());
    let mut local_relays = Vec::new();
    worker_a.drain_handshake_relays_into(&mut local_relays);
    assert!(
        local_relays.is_empty(),
        "#19302: single-worker non-split non-TCP reply must queue zero relays"
    );

    // 7. A closing non-TCP row must reject NonTcpPromoted.
    let closing_fwd = non_tcp_key_v4(PROTO_UDP, 59_003, 5060);
    let (_closing_rev, closing_sid) = install_local_non_tcp_pair(
        &mut worker_a,
        &closing_fwd,
        NatDecision::default(),
        Some(APP_LONG_TIMEOUT_NS),
        t0,
    );
    worker_a.mark_closing_for_test(&closing_fwd);
    assert!(!worker_a.apply_handshake_relay(
        &mk_relay(closing_fwd.clone(), closing_sid, HandshakeRelayStage::NonTcpPromoted),
        t0 + 4 * SEC,
    ));
    assert!(
        !worker_a.entry_by_key(&closing_fwd).expect("closing fwd").established,
        "#19302: closing non-TCP row must reject NonTcpPromoted"
    );
}
