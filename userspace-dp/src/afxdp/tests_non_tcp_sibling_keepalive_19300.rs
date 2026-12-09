//! #19300: two-worker production evidence chain for non-TCP sessions (UDP
//! plain/SNAT/DNAT, IPv6 UDP, ICMPv4/ICMPv6, custom long/short app timeouts,
//! SNAT reverse-before-forward, and unanswered-UDP lock-budget pin).
//!
//! Models the exact multi-queue RSS / SNAT split described in #19300:
//! - Owner worker A (namespace 1) installs authoritative `(A_f, A_r)` and
//!   publishes both to `shared_sessions` via `publish_shared_session`, then
//!   receives zero further packets after `t0`.
//! - Sibling worker B (namespace 2) holds `WorkerLocalImport` replicas
//!   `(B_f, B_r)` carrying A's `session_id`, serves all reply packets on `B_r`,
//!   and runs the production ct-slice shared-evidence leg
//!   (`ct_slice_forward_pairs` -> `restamp_shared_packet_counts_batch`, plus
//!   `established_forward_slice` / `node_served_forward_slice` ->
//!   `restamp_shared_handshakes_established`).
//! - Worker A runs `expire_stale_entries_ha` wired to the production
//!   `shared_node_served_evidence` closure.

use super::*;
use crate::afxdp::testfx::{test_key, test_metadata, test_resolution};
use crate::ip_proto::{PROTO_ICMP, PROTO_ICMPV6, PROTO_UDP};
use crate::nat::NatDecision;
use crate::session::{
    ExpireHaContext, NODE_SERVED_EVIDENCE_DEFAULT_CADENCE_NS, STALE_SYNCED_CEILING_ABS_NS,
    STALE_SYNCED_CEILING_MULT, SessionDecision, SessionDeltaKind, SessionOrigin, SessionTable,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const SEC: u64 = 1_000_000_000;
const RESTAMP_EVERY: u64 = 10 * SEC;

fn base_decision(nat: NatDecision) -> SessionDecision {
    SessionDecision {
        resolution: test_resolution(),
        nat,
        install_table_domain: 0,
        install_table_check: 0,
    }
}

fn key_v6(proto: u8, src_port: u16, dst_port: u16) -> SessionKey {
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

/// Drive sibling worker B's production ct-slice shared-evidence leg.
fn run_sibling_ct_slice_restamp(
    worker_b: &SessionTable,
    shared_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_forward_wire_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
) {
    let mut counted = Vec::new();
    let _ = worker_b.ct_slice_forward_pairs(0, 128, &mut counted);
    counted.retain(|(_, _, fwd, rev, _, _)| *fwd > 0 || *rev > 0);
    let source_namespace = worker_b.session_id_namespace();
    crate::afxdp::shared_ops::restamp_shared_packet_counts_batch(
        shared_sessions,
        shared_forward_wire_sessions,
        source_namespace,
        &counted,
    );

    let mut established = Vec::new();
    let _ = worker_b.established_forward_slice(0, 128, &mut established);
    let mut node_served = Vec::new();
    let shared_evidence = |candidates: &mut [crate::session::NodeServedForwardCandidate]| {
        crate::afxdp::shared_ops::shared_completion_evidence_batch(
            shared_sessions,
            shared_forward_wire_sessions,
            candidates,
        );
    };
    let _ = worker_b.node_served_forward_slice(0, 128, &shared_evidence, &mut node_served);
    for pair in node_served {
        if !established.contains(&pair) {
            established.push(pair);
        }
    }
    let _ = crate::afxdp::shared_ops::restamp_shared_handshakes_established(
        shared_sessions,
        &established,
    );
}

fn served_work_since(before: (u64, u64)) -> (u64, u64) {
    crate::afxdp::shared_ops::NODE_SERVED_WORK_18663.with(|stats| {
        let after = stats.get();
        (after.0 - before.0, after.1 - before.1)
    })
}

fn close_count_for(
    table: &mut SessionTable,
    expired: &[crate::session::ExpiredSession],
    forward: &SessionKey,
) -> usize {
    table
        .drain_deltas(64)
        .into_iter()
        .filter(|d| d.kind == SessionDeltaKind::Close && d.key == *forward)
        .count()
        + expired
            .iter()
            .filter(|e| e.key == *forward && e.overflow_close.is_some())
            .count()
}

#[test]
fn two_worker_non_tcp_session_owner_retains_flow_while_sibling_serves_replies_19300() {
    let snat = NatDecision {
        rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 19))),
        rewrite_src_port: Some(41_930),
        ..NatDecision::default()
    };
    let dnat = NatDecision {
        rewrite_dst: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 99, 77))),
        rewrite_dst_port: Some(9000),
        ..NatDecision::default()
    };
    let v4 = |proto: u8, sport: u16, dport: u16| {
        let mut k = test_key();
        k.protocol = proto;
        k.src_port = sport;
        k.dst_port = dport;
        k
    };
    let cases = [
        (
            "udp-v4-plain",
            v4(PROTO_UDP, 50_100, 5201),
            NatDecision::default(),
            None,
            60 * SEC,
        ),
        ("udp-v4-snat", v4(PROTO_UDP, 50_101, 5201), snat, None, 60 * SEC),
        ("udp-v4-dnat", v4(PROTO_UDP, 50_102, 5201), dnat, None, 60 * SEC),
        (
            "icmp-v4-plain",
            v4(PROTO_ICMP, 0x1930, 0x1930),
            NatDecision::default(),
            None,
            60 * SEC,
        ),
        (
            "udp-v6-plain",
            key_v6(PROTO_UDP, 50_103, 5201),
            NatDecision::default(),
            None,
            60 * SEC,
        ),
        (
            "icmp-v6-plain",
            key_v6(PROTO_ICMPV6, 0x1936, 0x1936),
            NatDecision::default(),
            None,
            60 * SEC,
        ),
        // Custom long app timeout (300 s): owner promotes on sibling reply,
        // survives past 60 s and reaps at quiet_at + 300 s.
        (
            "udp-custom-long-app-timeout",
            v4(PROTO_UDP, 50_104, 5353),
            snat,
            Some(300 * SEC),
            300 * SEC,
        ),
        // Custom short app timeout (5 s < 10 s restamp cadence): starts at 60 s
        // global -> promotes to 5 s at +61 s -> bridges 10 s restamp cadence via
        // production ct-slice -> reaps within ONE cadence grace after quiet_at.
        (
            "udp-custom-short-app-timeout",
            v4(PROTO_UDP, 50_105, 5353),
            snat,
            Some(5 * SEC),
            5 * SEC,
        ),
    ];

    for (label, forward, nat, app_timeout_ns, expected_promoted_window) in cases {
        let t0 = 1_000 * SEC;
        let proto = forward.protocol;
        let reverse = crate::session::reverse_session_key(&forward, nat);
        let reverse_nat = nat.reverse(
            forward.src_ip,
            forward.dst_ip,
            forward.src_port,
            forward.dst_port,
        );

        let mut worker_a = SessionTable::new();
        worker_a.set_session_id_namespace(0, 1);
        let mut worker_b = SessionTable::new();
        worker_b.set_session_id_namespace(0, 2);

        // 1. Owner worker A creates authoritative (A_f, A_r) at t0.
        let mut fwd_meta = test_metadata();
        fwd_meta.inactivity_timeout_ns = app_timeout_ns;
        assert!(worker_a.install_with_protocol_with_origin(
            forward.clone(),
            base_decision(nat),
            fwd_meta,
            SessionOrigin::ForwardFlow,
            t0,
            proto,
            0,
        ));
        let session_id = worker_a.session_id_for(&forward);
        let mut rev_meta = test_metadata();
        rev_meta.is_reverse = true;
        rev_meta.inactivity_timeout_ns = app_timeout_ns;
        assert!(
            worker_a.install_with_protocol_with_origin_and_source_nat_with_session_id(
                reverse.clone(),
                base_decision(reverse_nat),
                rev_meta,
                SessionOrigin::ReverseFlow,
                t0,
                proto,
                0,
                None,
                session_id,
            )
        );
        worker_a.account_packet_at(&forward, 128, 0, 0, t0);
        let _ = worker_a.drain_deltas(64);
        assert_eq!(
            u64::from(worker_a.timeout_secs_for(&forward)) * SEC,
            60 * SEC,
            "{label}: premise, 60 s initial non-TCP window"
        );

        // 2. Publish A's pair to production shared maps and fan
        //    WorkerLocalImport replicas (B_f, B_r) to sibling worker B.
        let shared_sessions: Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>> =
            Arc::new(Mutex::new(FastMap::default()));
        let shared_nat_sessions: Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>> =
            Arc::new(Mutex::new(FastMap::default()));
        let shared_forward_wire_sessions: Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>> =
            Arc::new(Mutex::new(FastMap::default()));
        let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();

        let shared_fwd = worker_a
            .synced_entry_for(&forward)
            .expect("owner forward synced entry");
        let shared_rev = worker_a
            .synced_entry_for(&reverse)
            .expect("owner reverse synced entry");
        crate::afxdp::shared_ops::publish_shared_session(
            &shared_sessions,
            &shared_nat_sessions,
            &shared_forward_wire_sessions,
            &shared_owner_rg_indexes,
            &shared_fwd,
        );
        crate::afxdp::shared_ops::publish_shared_session(
            &shared_sessions,
            &shared_nat_sessions,
            &shared_forward_wire_sessions,
            &shared_owner_rg_indexes,
            &shared_rev,
        );

        let mut replica_fwd = shared_fwd.clone();
        replica_fwd.origin = shared_fwd.origin.worker_replica_origin();
        let mut replica_rev = shared_rev.clone();
        replica_rev.origin = shared_rev.origin.worker_replica_origin();
        assert!(worker_b.upsert_synced_with_origin(replica_fwd.into_session_install(t0), false));
        assert!(worker_b.upsert_synced_with_origin(replica_rev.into_session_install(t0), false));

        let node_served = |key: &SessionKey| {
            let mut ev = crate::afxdp::shared_ops::shared_node_served_evidence(
                &shared_sessions,
                &shared_owner_rg_indexes,
                key,
            );
            ev.shared_evidence_max_cadence_ns = Some(NODE_SERVED_EVIDENCE_DEFAULT_CADENCE_NS);
            ev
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

        // 3. Only sibling B serves replies on B_r for 180 s (3x default window).
        let quiet_at = t0 + 180 * SEC;
        let mut kept_on_a = 0usize;
        let mut now = t0;
        while now < quiet_at {
            now += SEC;
            assert!(
                worker_b.lookup_with_origin(&reverse, now, 0).is_some(),
                "{label}: B_r must stay live at +{} s",
                (now - t0) / SEC
            );
            worker_b.account_packet_at(&reverse, 1400, 0, 0, now);
            if (now - t0) % RESTAMP_EVERY == 0 {
                run_sibling_ct_slice_restamp(
                    &worker_b,
                    &shared_sessions,
                    &shared_forward_wire_sessions,
                );
            }
            let _ = worker_b.expire_stale_entries_ha(now, Some(&ha));
            let expired_a = worker_a.expire_stale_entries_ha(now, Some(&ha));
            kept_on_a += worker_a.last_pop_stats().kept_alive_by_companion;

            assert_eq!(
                close_count_for(&mut worker_a, &expired_a, &forward),
                0,
                "#19300 {label}: owner A emitted Close at +{} s while sibling B served replies",
                (now - t0) / SEC
            );
            assert!(
                worker_a.entry_with_origin(&forward).is_some()
                    && worker_a.entry_with_origin(&reverse).is_some(),
                "#19300 {label}: owner A reaped flow at +{} s while sibling B served replies",
                (now - t0) / SEC
            );
            assert!(
                worker_b.entry_with_origin(&forward).is_some()
                    && worker_b.entry_with_origin(&reverse).is_some(),
                "#19300 {label}: sibling B lost replicas at +{} s",
                (now - t0) / SEC
            );
        }
        assert!(
            kept_on_a >= 1,
            "#19300 {label}: anti-vacuity, owner A must have been kept by sibling evidence (kept={kept_on_a})"
        );
        assert_eq!(
            u64::from(worker_a.timeout_secs_for(&forward)) * SEC,
            expected_promoted_window,
            "#19300 {label}: owner A must carry the promoted timeout"
        );

        // 4. Sibling B stops serving after `quiet_at`. Owner A must reap both
        //    halves cleanly after max(expected_promoted_window, cadence_grace)
        //    and emit exactly one Close.
        let freshness =
            NODE_SERVED_EVIDENCE_DEFAULT_CADENCE_NS + crate::session::SESSION_GC_INTERVAL_NS + SEC;
        let expected_reap_after = expected_promoted_window.max(freshness);
        let mut reaped_a_at = None;
        let mut total_closes_a = 0usize;
        while now < quiet_at + expected_reap_after + 60 * SEC {
            now += SEC;
            let _ = worker_b.expire_stale_entries_ha(now, Some(&ha));
            let expired_a = worker_a.expire_stale_entries_ha(now, Some(&ha));
            total_closes_a += close_count_for(&mut worker_a, &expired_a, &forward);
            if worker_a.entry_with_origin(&forward).is_none()
                && worker_a.entry_with_origin(&reverse).is_none()
            {
                reaped_a_at = Some(now);
                break;
            }
        }
        let reaped_a_at = reaped_a_at.unwrap_or_else(|| {
            panic!("#19300 {label}: owner A leaked flow after sibling B went quiet")
        });
        assert!(
            reaped_a_at > quiet_at + expected_reap_after
                && reaped_a_at <= quiet_at + expected_reap_after + 2 * SEC,
            "#19300 {label}: expected owner A reap at +{}..={} s, got +{} s",
            (quiet_at + expected_reap_after - t0) / SEC,
            (quiet_at + expected_reap_after + 2 * SEC - t0) / SEC,
            (reaped_a_at - t0) / SEC,
        );
        assert_eq!(
            total_closes_a, 1,
            "#19300 {label}: owner A must emit exactly one Close once B goes quiet"
        );
    }
}

/// #19300 production lock-budget & SNAT reverse-before-forward pin (Finding 1):
/// 1. Unanswered locally-authored UDP burst (`N = 32` pairs = 64 rows):
///    expiring all 64 rows calls `shared_node_served_evidence` exactly ONCE
///    per pair (`calls == 32`, NOT 64) and performs `work == 1` per call
///    (direct primary `sessions.get`, ZERO `served_aliases` mutex locks!).
/// 2. Live SNAT UDP pair where `A_r` crosses strictly before `A_f`: probes
///    the canonical forward key through production `shared_node_served_evidence`
///    in `calls == 1, work == 1` (zero `served_aliases` locks) and retains both halves.
#[test]
fn two_worker_non_tcp_session_reverse_first_and_unanswered_lock_budget_19300() {
    let t0 = 1_000 * SEC;
    let forwards = |_: i32| true;
    let epoch = |_: i32| 0u32;

    // 1. Unanswered locally-authored UDP burst: 32 pairs (64 rows).
    {
        const PAIRS: u16 = 32;
        let mut worker_a = SessionTable::new();
        worker_a.set_session_id_namespace(0, 1);
        let shared_sessions: Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>> =
            Arc::new(Mutex::new(FastMap::default()));
        let shared_nat_sessions: Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>> =
            Arc::new(Mutex::new(FastMap::default()));
        let shared_forward_wire_sessions: Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>> =
            Arc::new(Mutex::new(FastMap::default()));
        let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();

        for i in 0..PAIRS {
            let mut forward = test_key();
            forward.protocol = PROTO_UDP;
            forward.src_port = 40_000 + i;
            forward.dst_port = 53;
            let nat = NatDecision {
                rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55))),
                rewrite_src_port: Some(50_000 + i),
                ..NatDecision::default()
            };
            let reverse = crate::session::reverse_session_key(&forward, nat);
            let reverse_nat = nat.reverse(
                forward.src_ip,
                forward.dst_ip,
                forward.src_port,
                forward.dst_port,
            );
            assert!(worker_a.install_with_protocol_with_origin(
                forward.clone(),
                base_decision(nat),
                test_metadata(),
                SessionOrigin::ForwardFlow,
                t0,
                PROTO_UDP,
                0,
            ));
            let sid = worker_a.session_id_for(&forward);
            let mut rev_meta = test_metadata();
            rev_meta.is_reverse = true;
            assert!(
                worker_a.install_with_protocol_with_origin_and_source_nat_with_session_id(
                    reverse.clone(),
                    base_decision(reverse_nat),
                    rev_meta,
                    SessionOrigin::ReverseFlow,
                    t0,
                    PROTO_UDP,
                    0,
                    None,
                    sid,
                )
            );
            let sf = worker_a.synced_entry_for(&forward).expect("sf");
            let sr = worker_a.synced_entry_for(&reverse).expect("sr");
            crate::afxdp::shared_ops::publish_shared_session(
                &shared_sessions,
                &shared_nat_sessions,
                &shared_forward_wire_sessions,
                &shared_owner_rg_indexes,
                &sf,
            );
            crate::afxdp::shared_ops::publish_shared_session(
                &shared_sessions,
                &shared_nat_sessions,
                &shared_forward_wire_sessions,
                &shared_owner_rg_indexes,
                &sr,
            );
        }

        let node_served = |key: &SessionKey| {
            crate::afxdp::shared_ops::shared_node_served_evidence(
                &shared_sessions,
                &shared_owner_rg_indexes,
                key,
            )
        };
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
        let before =
            crate::afxdp::shared_ops::NODE_SERVED_WORK_18663.with(|stats| stats.get());
        let expired = worker_a.expire_stale_entries_ha(t0 + 62 * SEC, Some(&ha));
        let (calls, work) = served_work_since(before);
        assert_eq!(expired.len(), 2 * usize::from(PAIRS), "all 64 rows reaped");
        assert_eq!(
            calls,
            u64::from(PAIRS),
            "#19300: unanswered UDP burst must probe node_served once per pair (not twice), got {calls}"
        );
        assert_eq!(
            work,
            u64::from(PAIRS),
            "#19300: each unanswered UDP probe must do 1 direct primary get (0 served_aliases locks), got {work}"
        );
    }

    // 2. Live SNAT UDP pair with A_r crossing strictly before A_f via real
    //    `shared_node_served_evidence`: 1 call, 1 work unit, both halves survive.
    {
        let mut forward = test_key();
        forward.protocol = PROTO_UDP;
        forward.src_port = 55_193;
        forward.dst_port = 5201;
        let nat = NatDecision {
            rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 88))),
            rewrite_src_port: Some(44_193),
            ..NatDecision::default()
        };
        let reverse = crate::session::reverse_session_key(&forward, nat);
        let reverse_nat = nat.reverse(
            forward.src_ip,
            forward.dst_ip,
            forward.src_port,
            forward.dst_port,
        );
        let mut worker_a = SessionTable::new();
        worker_a.set_session_id_namespace(0, 1);
        let mut worker_b = SessionTable::new();
        worker_b.set_session_id_namespace(0, 2);

        assert!(worker_a.install_with_protocol_with_origin(
            forward.clone(),
            base_decision(nat),
            test_metadata(),
            SessionOrigin::ForwardFlow,
            t0,
            PROTO_UDP,
            0,
        ));
        let sid = worker_a.session_id_for(&forward);
        let mut rev_meta = test_metadata();
        rev_meta.is_reverse = true;
        assert!(
            worker_a.install_with_protocol_with_origin_and_source_nat_with_session_id(
                reverse.clone(),
                base_decision(reverse_nat),
                rev_meta,
                SessionOrigin::ReverseFlow,
                t0,
                PROTO_UDP,
                0,
                None,
                sid,
            )
        );
        // Advance A_f by 2 s so A_r crosses strictly before A_f at t0 + 63 s.
        assert!(worker_a.lookup_with_origin(&forward, t0 + 2 * SEC, 0).is_some());

        let shared_sessions: Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>> =
            Arc::new(Mutex::new(FastMap::default()));
        let shared_nat_sessions: Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>> =
            Arc::new(Mutex::new(FastMap::default()));
        let shared_forward_wire_sessions: Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>> =
            Arc::new(Mutex::new(FastMap::default()));
        let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
        let sf = worker_a.synced_entry_for(&forward).expect("sf");
        let sr = worker_a.synced_entry_for(&reverse).expect("sr");
        crate::afxdp::shared_ops::publish_shared_session(
            &shared_sessions,
            &shared_nat_sessions,
            &shared_forward_wire_sessions,
            &shared_owner_rg_indexes,
            &sf,
        );
        crate::afxdp::shared_ops::publish_shared_session(
            &shared_sessions,
            &shared_nat_sessions,
            &shared_forward_wire_sessions,
            &shared_owner_rg_indexes,
            &sr,
        );
        let mut rf = sf.clone();
        rf.origin = sf.origin.worker_replica_origin();
        let mut rr = sr.clone();
        rr.origin = sr.origin.worker_replica_origin();
        assert!(worker_b.upsert_synced_with_origin(rf.into_session_install(t0), false));
        assert!(worker_b.upsert_synced_with_origin(rr.into_session_install(t0), false));

        // B serves a reply at t0 + 50 s and runs production ct-slice restamp.
        assert!(worker_b.lookup_with_origin(&reverse, t0 + 50 * SEC, 0).is_some());
        worker_b.account_packet_at(&reverse, 1200, 0, 0, t0 + 50 * SEC);
        run_sibling_ct_slice_restamp(&worker_b, &shared_sessions, &shared_forward_wire_sessions);

        let node_served = |key: &SessionKey| {
            crate::afxdp::shared_ops::shared_node_served_evidence(
                &shared_sessions,
                &shared_owner_rg_indexes,
                key,
            )
        };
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
        let _ = worker_a.drain_deltas(64);
        let before =
            crate::afxdp::shared_ops::NODE_SERVED_WORK_18663.with(|stats| stats.get());
        let expired = worker_a.expire_stale_entries_ha(t0 + 63 * SEC, Some(&ha));
        let (calls, work) = served_work_since(before);
        assert_eq!(close_count_for(&mut worker_a, &expired, &forward), 0);
        assert!(
            worker_a.entry_with_origin(&forward).is_some()
                && worker_a.entry_with_origin(&reverse).is_some(),
            "#19300: SNAT reverse-before-forward must retain both halves via production shared_node_served_evidence"
        );
        assert_eq!((calls, work), (1, 1), "#19300: single canonical primary lookup, zero alias locks");
    }
}
