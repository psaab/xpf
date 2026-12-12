// transactional flow-cache admission, hit reclassification, and pool/reply-repair.
//
// Split out of afxdp/tests.rs (#4840) as a sibling `#[path]` test module
// loaded from afxdp/mod.rs. Pre-existing tests remain verbatim; #10566
// regression cells below pin seed charging and cache-declined per-packet behavior.
#![allow(unused_imports)]

use super::test_fixtures::*;
use super::tests_support::*;
use super::worker::WorkerTxPipeline;
use super::*;
use crate::test_zone_ids::*;
use crate::xsk_ffi::IfInfo;
use crate::{
    ClassOfServiceSnapshot, CoSDSCPClassifierEntrySnapshot, CoSDSCPClassifierSnapshot,
    CoSDSCPRewriteRuleEntrySnapshot, CoSDSCPRewriteRuleSnapshot, CoSForwardingClassSnapshot,
    CoSIEEE8021ClassifierEntrySnapshot, CoSIEEE8021ClassifierSnapshot,
    CoSSchedulerMapEntrySnapshot, CoSSchedulerMapSnapshot, CoSSchedulerSnapshot,
    DestinationNATRuleSnapshot, FirewallFilterSnapshot, FirewallTermSnapshot,
    InterfaceAddressSnapshot, NeighborSnapshot, PolicyRuleSnapshot, RouteSnapshot,
    SourceNATRuleSnapshot, StaticNATRuleSnapshot, ThreeColorPolicerSnapshot, ZoneSnapshot,
};

const TCP_FLAG_ACK: u8 = crate::tcp_flags::TCP_ACK;

// I1/I2/I3: at cap, a NAT'd new flow is REFUSED — trigger packet dropped
// (not forwarded), nothing installed (forward NOR reverse), nothing
// flow-cached, refusal counted.
#[test]
fn txn_admission_refusal_at_cap_drops_and_leaks_nothing() {
    let forwarding = build_forwarding_state(&nat_snapshot());
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();
    sessions.set_max_sessions_for_test(0);

    let frame = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(8, 8, 8, 8),
        12345,
        443,
        TCP_FLAG_SYN,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let meta = txn_meta_v4(24, TCP_FLAG_SYN, frame.len() as u16);
    let (batch, dbg) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame,
        meta,
        true,
    );

    assert_eq!(
        dbg.tx, 0,
        "refused flow's trigger packet must NOT be forwarded"
    );
    assert!(
        binding.scratch.scratch_recycle.contains(&128),
        "refused flow's trigger frame must be recycled"
    );
    assert_eq!(sessions.len(), 0, "no forward or reverse entry may leak");
    assert_eq!(sessions.admission_refused(), 1);
    assert_eq!(sessions.install_partial(), 0);
    assert_eq!(
        txn_flow_cache_entries(&binding),
        0,
        "a refused flow's (rolled-back) NAT decision must never be cached"
    );
    assert_eq!(batch.session_creates, 0);
    // #4800: a REFUSED flow is not an install. This is the over-reach half of
    // the per-binding new-flow counter — see
    // `txn_new_flow_install_counts_on_the_binding_4800` below for the positive
    // cell. It stays GREEN under that cell's revert (deleting the poll-path
    // `fetch_add` pins the counter at 0, and 0 is what this asserts).
    assert_eq!(
        binding.live.new_flow_installs.load(Ordering::Relaxed),
        0,
        "an admission-refused flow must not be counted as a new-flow install \
         — folding refusals in would inflate the very rate the ceiling \
         analysis divides by"
    );
}

/// #14643 (Y32-02): on the session-miss arm, a TTL<=1 packet whose Time
/// Exceeded is SUPPRESSED (here: the per-zone TE limiter is drained) must
/// be dropped WITHOUT installing a forward+reverse session pair and
/// WITHOUT forwarding — mirroring the flow-cache-hit sibling
/// (`flow_cache_hit.rs`), which drops explicitly. Pre-fix the miss arm
/// conflated "not expiring" with "expiring but suppressed" (both are
/// `build_local_time_exceeded_request -> None`) and fell through to
/// session install + a queued Live forward that the rewrite path later
/// refuses for TTL<=1.
///
/// Witness: drain the LAN zone TE bucket (resolved via the PHYSICAL
/// ingress ifindex 24 -> lan), then drive a TTL=1 TCP SYN through the
/// real descriptor path with pool-mode SNAT so the NAT rollback is
/// observable via `source_nat_pool_statuses`. Control 1: same TTL=1 SYN
/// with a fresh bucket queues exactly one prebuilt TE, creates no
/// session, and also rolls back SNAT. Control 2: TTL=64 installs the
/// pair and forwards.
#[test]
fn txn_ttl1_suppressed_te_installs_no_session_14643() {
    use crate::afxdp::icmp_ratelimit::global_bucket_test_lock;
    let _g = global_bucket_test_lock();
    let src = Ipv4Addr::new(10, 0, 61, 102);
    let dst = Ipv4Addr::new(8, 8, 8, 8);

    fn snapshot_pool() -> crate::ConfigSnapshot {
        let mut snapshot = nat_snapshot();
        snapshot.source_nat_rules = vec![SourceNATRuleSnapshot {
            name: "snat-pool".to_string(),
            from_zone: "lan".to_string(),
            to_zone: "wan".to_string(),
            source_addresses: vec!["0.0.0.0/0".to_string()],
            pool_name: "pool-a".to_string(),
            pool_addresses: vec!["172.16.80.100".to_string()],
            port_low: 20000,
            port_high: 20999,
            ..Default::default()
        }];
        snapshot
    }

    let run = |ttl: u8, drain_te: bool| {
        let forwarding = build_forwarding_state(&snapshot_pool());
        if drain_te {
            let bucket = forwarding
                .time_exceeded_buckets
                .get(&TEST_LAN_ZONE_ID)
                .expect("nat_snapshot must build a per-zone TE bucket for lan")
                .clone();
            bucket.drain_aggregate_for_test(u64::MAX / 2, 1000, 1000);
        }
        let ha_state = txn_ha_state();
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
        binding.interface = Arc::<str>::from("reth1.0");
        let mut sessions = SessionTable::new();
        let mut frame = build_txn_tcp_syn_frame_v4(
            src,
            dst,
            12345,
            443,
            TCP_FLAG_SYN,
            crate::afxdp::tests_support::TEST_LAN_MAC,
        );
        frame[14 + 8] = ttl;
        let csum = checksum16(&frame[14..34]);
        frame[24] = (csum >> 8) as u8;
        frame[25] = csum as u8;
        let meta = txn_meta_v4(24, TCP_FLAG_SYN, frame.len() as u16);
        let (batch, dbg) = txn_run_descriptor_checked(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &frame,
            meta,
            true,
        );
        let pools = crate::nat::source_nat_pool_statuses(&forwarding.source_nat_rules);
        (binding, sessions, batch, dbg, pools)
    };

    let (binding, sessions, batch, dbg, pools) = run(1, true);
    assert_eq!(dbg.rx, 1, "witness descriptor must reach the poll path");
    assert_eq!(
        batch.session_creates, 0,
        "#14643: suppressed-TE TTL=1 miss must not create sessions"
    );
    assert_eq!(
        sessions.len(),
        0,
        "#14643: suppressed-TE TTL=1 miss must not install fwd/rev pair"
    );
    assert_eq!(
        dbg.forward, 0,
        "#14643: TTL=1 packet must not count as forwarded"
    );
    assert!(
        binding.scratch.scratch_forwards.is_empty(),
        "#14643: suppressed TE must not queue a forward or a TE reply"
    );
    assert_eq!(
        binding
            .scratch
            .scratch_recycle
            .iter()
            .filter(|&&a| a == 128)
            .count(),
        1,
        "#14643: suppressed-TE TTL=1 frame must be recycled exactly once"
    );
    assert_eq!(pools.len(), 1, "pool fixture must expose one pool");
    assert_eq!(
        pools[0].live_flows, 0,
        "#14643: SNAT allocation must be rolled back on suppressed TE"
    );
    assert_eq!(pools[0].used_ports, 0);

    let (binding, sessions, batch, _dbg, pools) = run(1, false);
    assert_eq!(
        binding
            .scratch
            .scratch_forwards
            .iter()
            .filter(|f| matches!(f.frame, PendingForwardFrame::Prebuilt(_)))
            .count(),
        1,
        "control: buildable TE must queue exactly one prebuilt reply"
    );
    // #14831: the buildable-TE arm must consume the descriptor — exactly
    // one Prebuilt TE, no Live forward, not counted as forwarded.
    assert_eq!(
        binding
            .scratch
            .scratch_forwards
            .iter()
            .filter(|f| matches!(f.frame, PendingForwardFrame::Live))
            .count(),
        0,
        "#14831: buildable TE must not also queue a Live forward"
    );
    assert_eq!(
        binding.scratch.scratch_forwards.len(),
        1,
        "#14831: buildable TE must queue exactly one forward request"
    );
    assert_eq!(
        batch.session_creates, 0,
        "control TE must create no session"
    );
    assert_eq!(sessions.len(), 0, "control TE must install no session");
    assert_eq!(
        pools[0].live_flows, 0,
        "control TE must also roll back SNAT"
    );
    assert_eq!(pools[0].used_ports, 0);

    let (_binding, sessions, batch, dbg, pools) = run(64, true);
    assert_eq!(
        batch.session_creates, 2,
        "TTL=64 control must install forward+reverse pair"
    );
    assert_eq!(sessions.len(), 2);
    assert_eq!(dbg.tx, 1, "TTL=64 control must forward");
    assert_eq!(
        pools[0].live_flows, 1,
        "TTL=64 control retains its SNAT hold"
    );
}

/// #14831: on the session-miss arm, a buildable TTL=1 packet must queue
/// ONLY the Prebuilt Time Exceeded — not also a Live forward. Pre-fix the
/// miss arm set `recycle_now = false` after queueing the TE and fell
/// through to the trailing Live-forward tail, which counted the packet
/// as forwarded (`dbg.forward == 1`, `dbg.tx == 1`) and queued a Live
/// request holding TX state until the rewrite path refused it for
/// TTL<=1. The session-hit TE arm already continues; the flow-cache
/// sibling returns Consumed. This cell drives the same descriptor
/// harness as the #14643 witness (nat_snapshot, pool SNAT, ifindex 24)
/// with a fresh TE bucket so the reply is buildable.
#[test]
fn txn_ttl1_buildable_te_queues_no_live_forward_14831() {
    use crate::afxdp::icmp_ratelimit::global_bucket_test_lock;
    let _g = global_bucket_test_lock();
    let src = Ipv4Addr::new(10, 0, 61, 102);
    let dst = Ipv4Addr::new(8, 8, 8, 8);

    let mut snapshot = nat_snapshot();
    snapshot.source_nat_rules = vec![SourceNATRuleSnapshot {
        name: "snat-pool".to_string(),
        from_zone: "lan".to_string(),
        to_zone: "wan".to_string(),
        source_addresses: vec!["0.0.0.0/0".to_string()],
        pool_name: "pool-a".to_string(),
        pool_addresses: vec!["172.16.80.100".to_string()],
        port_low: 20000,
        port_high: 20999,
        ..Default::default()
    }];
    let forwarding = build_forwarding_state(&snapshot);
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();
    let mut frame = build_txn_tcp_syn_frame_v4(
        src,
        dst,
        12345,
        443,
        TCP_FLAG_SYN,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    frame[14 + 8] = 1;
    frame[24..26].fill(0);
    let csum = checksum16(&frame[14..34]);
    frame[24] = (csum >> 8) as u8;
    frame[25] = csum as u8;
    let meta = txn_meta_v4(24, TCP_FLAG_SYN, frame.len() as u16);
    let (batch, dbg) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame,
        meta,
        true,
    );
    let pools = crate::nat::source_nat_pool_statuses(&forwarding.source_nat_rules);

    assert_eq!(dbg.rx, 1, "witness descriptor must reach the poll path");
    assert_eq!(
        binding
            .scratch
            .scratch_forwards
            .iter()
            .filter(|f| matches!(f.frame, PendingForwardFrame::Prebuilt(_)))
            .count(),
        1,
        "#14831: buildable TE must queue exactly one prebuilt reply"
    );
    assert_eq!(
        binding
            .scratch
            .scratch_forwards
            .iter()
            .filter(|f| matches!(f.frame, PendingForwardFrame::Live))
            .count(),
        0,
        "#14831: buildable TE must not also queue a Live forward"
    );
    assert_eq!(
        binding.scratch.scratch_forwards.len(),
        1,
        "#14831: exactly one forward request may be queued"
    );
    assert_eq!(
        dbg.forward, 0,
        "#14831: TTL=1 packet must not count as forwarded"
    );
    assert_eq!(dbg.tx, 0, "#14831: no Live forward may be queued for TX");
    assert_eq!(batch.forward_candidate_packets, 0);
    assert_eq!(batch.snat_packets, 0);
    assert_eq!(txn_flow_cache_entries(&binding), 0);
    assert!(
        binding.scratch.scratch_recycle.is_empty(),
        "#14831: only the queued TE owns the ingress descriptor recycle"
    );
    let reply = &binding.scratch.scratch_forwards[0];
    assert_eq!(reply.target_ifindex, 24);
    assert_eq!(reply.desc.addr, 128);
    let PendingForwardFrame::Prebuilt(bytes) = &reply.frame else {
        panic!("expected Time Exceeded reply");
    };
    assert_eq!(&bytes[34..36], &[11, 0], "ICMP Time Exceeded type/code");
    assert_eq!(
        batch.session_creates, 0,
        "#14831: TE must create no session"
    );
    assert_eq!(sessions.len(), 0, "#14831: TE must install no session");
    assert_eq!(pools.len(), 1, "pool fixture must expose one pool");
    assert_eq!(
        pools[0].live_flows, 0,
        "#14831: SNAT allocation must be rolled back on buildable TE"
    );
    assert_eq!(pools[0].used_ports, 0);
}

/// #10890: run a real validated TCP SYN through the worker admission path at
/// 90% of a table's cap. Opening local flows are shed as whole forward/reverse
/// pairs before the new flow installs; established pairs remain live.
#[test]
fn txn_pressure_sheds_openings_before_admitting_syn_10890() {
    fn key(port: u16) -> SessionKey {
        SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_TCP,
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            src_port: port,
            dst_port: 443,
            discriminator: Default::default(),
            routing_domain: 0,
        }
    }

    fn metadata(is_reverse: bool) -> SessionMetadata {
        let mut metadata = icmp_err_metadata();
        metadata.is_reverse = is_reverse;
        metadata
    }

    fn install_pair(
        sessions: &mut SessionTable,
        forward: &SessionKey,
        decision: SessionDecision,
        now_ns: u64,
        tcp_flags: u8,
    ) -> SessionKey {
        let reverse = crate::session::reverse_session_key(forward, decision.nat);
        assert!(sessions.install_with_protocol(
            forward.clone(),
            decision,
            metadata(false),
            now_ns,
            PROTO_TCP,
            tcp_flags,
        ));
        assert!(sessions.install_with_protocol(
            reverse.clone(),
            decision,
            metadata(true),
            now_ns,
            PROTO_TCP,
            tcp_flags,
        ));
        reverse
    }

    let forwarding = build_forwarding_state(&nat_snapshot());
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();
    sessions.set_max_sessions_for_test(10);
    let stored_decision = tunnel_marked_decision(ForwardingDisposition::ForwardCandidate);
    let now_ns = 1_000_000_000u64;

    let opening_a = key(31_001);
    let opening_a_reverse = install_pair(
        &mut sessions,
        &opening_a,
        stored_decision,
        now_ns,
        TCP_FLAG_SYN,
    );
    let opening_b = key(31_002);
    let opening_b_reverse = install_pair(
        &mut sessions,
        &opening_b,
        stored_decision,
        now_ns,
        TCP_FLAG_SYN,
    );
    assert!(
        sessions
            .lookup(
                &opening_b_reverse,
                now_ns + 1_000_000,
                crate::tcp_flags::TCP_SYN | crate::tcp_flags::TCP_ACK,
            )
            .is_some()
    );

    let established_a = key(31_003);
    let established_a_reverse = install_pair(
        &mut sessions,
        &established_a,
        stored_decision,
        now_ns,
        crate::tcp_flags::TCP_ACK,
    );
    let established_b = key(31_004);
    let established_b_reverse = install_pair(
        &mut sessions,
        &established_b,
        stored_decision,
        now_ns,
        crate::tcp_flags::TCP_ACK,
    );
    let established_single = key(31_005);
    assert!(sessions.install_with_protocol(
        established_single.clone(),
        stored_decision,
        metadata(false),
        now_ns,
        PROTO_TCP,
        crate::tcp_flags::TCP_ACK,
    ));

    // #12862: a pressure shed must retire shared state synchronously, before
    // this worker processes another RX descriptor (the Close delta is only
    // flushed after the batch). Seed both opening rows as if their original
    // SYNs had already published them.
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    for key in [&opening_a, &opening_b] {
        let victim_id = sessions.session_id_for(key);
        shared_sessions.lock().expect("shared sessions").insert(
                key.clone(),
            SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
                sibling_last_seen_ns: 0, last_served_ns: 0,
                key: key.clone(),
                decision: stored_decision,
                metadata: metadata(false),
                persistent_lease_hold: None,
                source_nat_static: None,
                leak_incarnation: 0,
                origin: SessionOrigin::ForwardFlow,
                protocol: PROTO_TCP,
                tcp_flags: TCP_FLAG_SYN,
                generation: 0,
                session_id: victim_id,
                tcp_close_class: 0,
                tcp_handshake_state: 1,
                rev_packets: 0u64,
                fwd_packets: 0,
                pptp_call_ids: 0,
            },
            );
    }
    assert_eq!(sessions.len(), 9);
    // #12862 e2e incarnation fence: both shared rows are same-tuple
    // REPLACEMENT (different session_id) published in the shed window.
    // Whichever opening the shed selects, the replacement row must survive
    // the descriptor-path teardown (the Declined branch), while the true
    // victim's row is removed.
    {
        let mut shared = shared_sessions.lock().expect("shared sessions");
        for k in [&opening_a, &opening_b] {
            let row = shared.get_mut(k).expect("shared row");
            row.session_id = row.session_id.wrapping_add(999);
        }
    }

    let frame = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(8, 8, 8, 8),
        31_006,
        443,
        TCP_FLAG_SYN,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let meta = txn_meta_v4(24, TCP_FLAG_SYN, frame.len() as u16);
    let (batch, dbg) = txn_run_descriptor_with_shared_sessions(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame,
        meta,
        &shared_sessions,
    );

    assert_eq!(dbg.tx, 1, "the admitted SYN must be forwarded");
    assert_eq!(
        batch.session_creates, 2,
        "the admitted SYN must install both session halves"
    );
    assert_eq!(
        sessions.len(),
        9,
        "one opening pair trades for the new pair"
    );
    assert_eq!(sessions.admission_refused(), 0);
    let admitted = key(31_006);
    let opening_a_removed = sessions.probe_with_origin(&opening_a).is_none();
    let opening_b_removed = sessions.probe_with_origin(&opening_b).is_none();
    assert_ne!(
        opening_a_removed, opening_b_removed,
        "exactly one handshake-incomplete flow should be selected"
    );
    let shed_key = if opening_a_removed {
        &opening_a
    } else {
        &opening_b
    };
    assert!(
        shared_sessions
            .lock()
            .expect("shared sessions")
            .contains_key(shed_key),
        "#12862: a replacement shared row (different session_id) must survive the shed teardown"
    );
    let surviving_opening = if opening_a_removed {
        &opening_b
    } else {
        &opening_a
    };
    let shared = shared_sessions.lock().expect("shared sessions");
    assert!(
        shared.contains_key(surviving_opening),
        "shedding one opening must retain the unselected shared session"
    );
    assert!(
        shared.contains_key(&admitted),
        "the replacement SYN must publish its own shared session"
    );
    let mut established_replacement = shared
        .get(surviving_opening)
        .expect("surviving opening")
        .clone();
    established_replacement.key = shed_key.clone();
    established_replacement.tcp_handshake_state = 4;
    let replacement_shed = crate::session::PressureShedSession {
        key: shed_key.clone(),
        session_id: established_replacement.session_id,
        decision: established_replacement.decision,
        is_reverse: established_replacement.metadata.is_reverse,
        ingress_zone: established_replacement.metadata.ingress_zone,
        egress_zone: established_replacement.metadata.egress_zone,
        ingress_zone_check: established_replacement.metadata.ingress_zone_check,
        egress_zone_check: established_replacement.metadata.egress_zone_check,
        ingress_ifindex: established_replacement.metadata.ingress_ifindex,
        ingress_vlan_id: established_replacement.metadata.ingress_vlan_id,
        owner_rg_id: established_replacement.metadata.owner_rg_id,
        persistent_lease_hold: established_replacement.persistent_lease_hold,
        policy_id: established_replacement.metadata.policy_id,
    };
    assert!(
        !super::poll_descriptor::is_pressure_shed_shared_unreplied(
            &established_replacement,
            &replacement_shed,
        ),
        "a same-decision established replacement must not match a shed opening"
    );
    // #12862 incarnation fence: same tuple, same decision, still OPENING,
    // but a different session_id is a replacement incarnation — the shed
    // predicate must decline it (victim id = replacement id + 1).
    let mut opening_replacement = established_replacement.clone();
    opening_replacement.tcp_handshake_state = 1;
    let victim_shed = crate::session::PressureShedSession {
        key: replacement_shed.key.clone(),
        decision: replacement_shed.decision,
        is_reverse: replacement_shed.is_reverse,
        ingress_zone: replacement_shed.ingress_zone,
        egress_zone: replacement_shed.egress_zone,
        ingress_zone_check: replacement_shed.ingress_zone_check,
        egress_zone_check: replacement_shed.egress_zone_check,
        ingress_ifindex: replacement_shed.ingress_ifindex,
        ingress_vlan_id: replacement_shed.ingress_vlan_id,
        owner_rg_id: replacement_shed.owner_rg_id,
        persistent_lease_hold: replacement_shed.persistent_lease_hold,
        policy_id: replacement_shed.policy_id,
        session_id: opening_replacement.session_id.wrapping_add(1),
    };
    assert!(
        !super::poll_descriptor::is_pressure_shed_shared_unreplied(
            &opening_replacement,
            &victim_shed,
        ),
        "a same-tuple OPENING replacement with a different session_id must survive the shed"
    );
    assert!(
        super::poll_descriptor::is_pressure_shed_shared_unreplied(
            &opening_replacement,
            &replacement_shed,
        ),
        "the victim incarnation itself (same session_id) must still match"
    );
    // #16019: a non-TCP shared row carries handshake state 0 by
    // construction and must still match its own shed victim (the
    // session_id/decision/metadata fence is the incarnation guard);
    // a different session_id must not match.
    let mut udp_shared = opening_replacement.clone();
    udp_shared.key.protocol = crate::ip_proto::PROTO_UDP;
    udp_shared.tcp_handshake_state = 0;
    let udp_shed = crate::session::PressureShedSession {
        key: udp_shared.key.clone(),
        session_id: udp_shared.session_id,
        decision: udp_shared.decision,
        is_reverse: udp_shared.metadata.is_reverse,
        ingress_zone: udp_shared.metadata.ingress_zone,
        egress_zone: udp_shared.metadata.egress_zone,
        ingress_zone_check: udp_shared.metadata.ingress_zone_check,
        egress_zone_check: udp_shared.metadata.egress_zone_check,
        ingress_ifindex: udp_shared.metadata.ingress_ifindex,
        ingress_vlan_id: udp_shared.metadata.ingress_vlan_id,
        persistent_lease_hold: udp_shared.persistent_lease_hold,
        owner_rg_id: udp_shared.metadata.owner_rg_id,
        policy_id: udp_shared.metadata.policy_id,
    };
    assert!(
        super::poll_descriptor::is_pressure_shed_shared_unreplied(&udp_shared, &udp_shed),
        "#16019: a non-TCP victim incarnation must match its shed"
    );
    let mut udp_other = udp_shed.clone();
    udp_other.session_id = udp_shared.session_id.wrapping_add(1);
    assert!(
        !super::poll_descriptor::is_pressure_shed_shared_unreplied(&udp_shared, &udp_other),
        "#16019: a non-TCP replacement incarnation must survive the shed"
    );
    // #16019 fold (1): a peer-synced shared row is never shed — its
    // reply evidence lives outside the shedding worker's counters.
    let mut udp_synced = udp_shared.clone();
    udp_synced.origin = crate::session::SessionOrigin::WorkerLocalImport;
    assert!(
        !super::poll_descriptor::is_pressure_shed_shared_unreplied(&udp_synced, &udp_shed),
        "#16019 fold: peer-synced shared rows must survive pressure shedding"
    );
    udp_synced.origin = crate::session::SessionOrigin::SyncImport;
    assert!(
        !super::poll_descriptor::is_pressure_shed_shared_unreplied(&udp_synced, &udp_shed),
        "#16019 fold: HA-imported shared rows must survive pressure shedding"
    );
    if opening_a_removed {
        assert!(sessions.probe_with_origin(&opening_a_reverse).is_none());
    } else {
        assert!(sessions.probe_with_origin(&opening_a_reverse).is_some());
    }
    if opening_b_removed {
        assert!(sessions.probe_with_origin(&opening_b_reverse).is_none());
    } else {
        assert!(sessions.probe_with_origin(&opening_b_reverse).is_some());
    }
    for established in [
        &established_a,
        &established_a_reverse,
        &established_b,
        &established_b_reverse,
        &established_single,
    ] {
        assert!(
            sessions.probe_with_origin(established).is_some(),
            "pressure shedding must preserve established sessions"
        );
    }
    let (admitted_session, _) = sessions
        .probe_with_origin(&admitted)
        .expect("new forward session");
    let admitted_reverse =
        crate::session::reverse_session_key(&admitted, admitted_session.decision.nat);
    assert!(sessions.probe_with_origin(&admitted_reverse).is_some());
}

/// #10890: shedding a pool-SNAT opening must release its worker-local port
/// reservation just like the ordinary session reaper does.
#[test]
fn txn_pressure_shed_releases_source_nat_pool_port_10890() {
    txn_pressure_shed_nat_pool_hold_behavior(false);
}

#[test]
fn txn_pressure_shed_gate_failure_keeps_shared_row_and_nat_hold_12862() {
    txn_pressure_shed_nat_pool_hold_behavior(true);
}
/// #13764: the MissingNeighbor guarded-admission arm must defer a
/// gate-contended pressure shed exactly like normal SYN admission. A
/// deferred NAT64 victim keeps its translated-port hold and shared row
/// until retry; both must then be removed.
#[test]
fn txn_missing_neighbor_pressure_shed_gate_failure_retries_nat64_cleanup_13764() {
    let mut snapshot = nat_snapshot();
    snapshot.policies.push(PolicyRuleSnapshot {
        name: "permit-lan-to-lan".to_string(),
        from_zone: "lan".to_string(),
        to_zone: "lan".to_string(),
        source_addresses: vec!["any".to_string()],
        destination_addresses: vec!["any".to_string()],
        applications: vec!["any".to_string()],
        action: "permit".to_string(),
        ..Default::default()
    });
    snapshot.nat64_rules = vec![crate::protocol::NAT64RuleSnapshot {
        name: "nat64".to_string(),
        prefix: "64:ff9b::/96".to_string(),
        pool_addresses: vec!["172.16.80.50".to_string()],
        no_v6_frag_header: false,
        ..Default::default()
    }];
    let forwarding = build_forwarding_state(&snapshot);
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();
    sessions.set_max_sessions_for_test(10);

    let victim_src: Ipv6Addr = "2001:559:8585:ef00::102".parse().expect("victim src");
    let victim_dst: Ipv6Addr = "64:ff9b::808:808".parse().expect("victim nat64 dst");
    let victim_frame = build_txn_tcp_syn_frame_v6(
        victim_src,
        victim_dst,
        31_001,
        443,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let victim_meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex: 24,
        l3_offset: 14,
        l4_offset: 54,
        payload_offset: 74,
        pkt_len: victim_frame.len() as u16,
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_TCP,
        tcp_flags: TCP_FLAG_SYN,
        config_generation: 7,
        fib_generation: 9,
        ..UserspaceDpMeta::default()
    };
    let (victim_batch, victim_dbg) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &victim_frame,
        victim_meta,
        true,
    );
    assert_eq!(victim_dbg.tx, 1, "victim NAT64 SYN must be admitted");
    assert_eq!(victim_batch.session_creates, 2);
    let victim_key = SessionKey {
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V6(victim_src),
        dst_ip: IpAddr::V6(victim_dst),
        src_port: 31_001,
        dst_port: 443,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let (victim_entry, _) = sessions
        .probe_with_origin(&victim_key)
        .expect("victim NAT64 session");
    assert!(victim_entry.decision.nat.nat64);
    let nat64_before = forwarding.nat64.prefixes[0].port_allocator.snapshot();
    assert_eq!(nat64_before.live_flows, 1);
    assert_eq!(nat64_before.used_ports, 1);

    fn metadata() -> SessionMetadata {
        let mut metadata = icmp_err_metadata();
        metadata.is_reverse = false;
        metadata
    }
    let established = tunnel_marked_decision(ForwardingDisposition::ForwardCandidate);
    for port in 31_002..31_009 {
        assert!(sessions.install_with_protocol(
            SessionKey {
                addr_family: libc::AF_INET as u8,
                protocol: PROTO_TCP,
                src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)),
                dst_ip: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
                src_port: port,
                dst_port: 443,
                discriminator: Default::default(),
                routing_domain: 0,
            },
            established,
            metadata(),
            1_001_000_000,
            PROTO_TCP,
            crate::tcp_flags::TCP_ACK,
        ));
    }
    assert_eq!(sessions.len(), 9);
    // Fill to nine entries with one spare slot, then tighten the cap so
    // the missing-neighbor seed must shed an opening to fit.
    sessions.set_max_sessions_for_test(8);

    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    shared_sessions.lock().expect("shared sessions").insert(
        victim_key.clone(),
        SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
            sibling_last_seen_ns: 0, last_served_ns: 0,
            key: victim_key.clone(),
        decision: victim_entry.decision,
        metadata: victim_entry.metadata,
        persistent_lease_hold: None,
        source_nat_static: None,
        leak_incarnation: 0,
        origin: crate::session::SessionOrigin::ForwardFlow,
        protocol: PROTO_TCP,
        tcp_flags: TCP_FLAG_SYN,
        generation: 0,
        session_id: sessions.session_id_for(&victim_key),
            tcp_close_class: 0,
            tcp_handshake_state: 1,
            rev_packets: 0u64,
            fwd_packets: 0,
            pptp_call_ids: 0,
        },
    );
    let held_lease = crate::afxdp::bpf_map::global_tuple_gate()
        .acquire_lease([victim_key.clone()])
        .expect("victim gate lease");

    // The second flow is deliberately routed to a connected LAN host with
    // no neighbor. It is the only packet that reaches the guarded
    // MissingNeighbor admission arm; normal SYN admission would resolve
    // through the already-present WAN gateway instead.
    let missing_frame = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 103),
        Ipv4Addr::new(10, 0, 61, 102),
        31_010,
        443,
        TCP_FLAG_SYN,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let missing_meta = txn_meta_v4(24, TCP_FLAG_SYN, missing_frame.len() as u16);
    let (_missing_batch, missing_dbg) = txn_run_descriptor_with_shared_sessions(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &missing_frame,
        missing_meta,
        &shared_sessions,
    );
    assert_eq!(
        missing_dbg.missing_neigh, 1,
        "the second flow must take the MissingNeighbor admission arm"
    );
    assert!(sessions.probe_with_origin(&victim_key).is_none());
    assert!(
        shared_sessions
            .lock()
            .expect("shared sessions")
            .contains_key(&victim_key),
        "gate contention must preserve the victim shared row for retry"
    );
    assert_eq!(
        forwarding.nat64.prefixes[0]
            .port_allocator
            .snapshot()
            .used_ports,
        1,
        "gate contention must preserve the victim NAT64 hold for retry"
    );

    drop(held_lease);
    let session_map = crate::afxdp::bpf_map::SteeringMap::unshared_for_test(-1);
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    crate::afxdp::worker::retry_deferred_pressure_sheds(
        &mut sessions,
        std::slice::from_mut(&mut binding),
        &forwarding,
        session_map,
        -1,
        -1,
        0,
        &[],
        crate::afxdp::empty_worker_commands_by_id(),
        &shared_sessions,
        &shared_nat_sessions,
        &shared_forward_wire_sessions,
        &shared_owner_rg_indexes,
        123_004_000_000,
    );
    assert!(
        !shared_sessions
            .lock()
            .expect("shared sessions")
            .contains_key(&victim_key),
        "retry must remove the deferred victim shared row"
    );
    let nat64_after_retry = forwarding.nat64.prefixes[0].port_allocator.snapshot();
    assert_eq!(
        nat64_after_retry.live_flows, 0,
        "retry must release the deferred victim's active NAT64 flow reference"
    );
    assert_eq!(
        nat64_after_retry.used_ports, 1,
        "the released flow's idle BIB lease must remain reserved"
    );
}

fn txn_pressure_shed_nat_pool_hold_behavior(gate_blocks_cleanup: bool) {
    fn key(port: u16) -> SessionKey {
        SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_TCP,
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            src_port: port,
            dst_port: 443,
            discriminator: Default::default(),
            routing_domain: 0,
        }
    }

    fn metadata() -> SessionMetadata {
        let mut metadata = icmp_err_metadata();
        metadata.is_reverse = false;
        metadata
    }

    let mut snapshot = nat_snapshot();
    snapshot.source_nat_rules = vec![SourceNATRuleSnapshot {
        name: "pressure-snat-pool".to_string(),
        from_zone: "lan".to_string(),
        to_zone: "wan".to_string(),
        source_addresses: vec!["0.0.0.0/0".to_string()],
        pool_name: "pressure-pool".to_string(),
        pool_addresses: vec!["172.16.80.100".to_string()],
        port_low: 20_000,
        port_high: 20_001,
        ..Default::default()
    }];
    let forwarding = build_forwarding_state(&snapshot);
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();
    sessions.set_max_sessions_for_test(10);

    let victim_key = key(31_001);
    let victim_frame = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(8, 8, 8, 8),
        victim_key.src_port,
        victim_key.dst_port,
        TCP_FLAG_SYN,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let victim_meta = txn_meta_v4(24, TCP_FLAG_SYN, victim_frame.len() as u16);
    let (victim_batch, victim_dbg) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &victim_frame,
        victim_meta,
        true,
    );
    assert_eq!(victim_dbg.tx, 1);
    assert_eq!(victim_batch.session_creates, 2);
    let pool_before = crate::nat::source_nat_pool_statuses(&forwarding.source_nat_rules);
    assert_eq!(pool_before[0].live_flows, 1);
    assert_eq!(pool_before[0].used_ports, 1);

    let established = tunnel_marked_decision(ForwardingDisposition::ForwardCandidate);
    for port in 31_002..31_009 {
        assert!(sessions.install_with_protocol(
            key(port),
            established,
            metadata(),
            1_001_000_000,
            PROTO_TCP,
            crate::tcp_flags::TCP_ACK,
        ));
    }
    assert_eq!(sessions.len(), 9);

    let admitted_key = key(31_010);
    let admitted_frame = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(8, 8, 8, 8),
        admitted_key.src_port,
        admitted_key.dst_port,
        TCP_FLAG_SYN,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let admitted_meta = txn_meta_v4(24, TCP_FLAG_SYN, admitted_frame.len() as u16);
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let (victim_entry, _) = sessions
        .probe_with_origin(&victim_key)
        .expect("victim local session");
    shared_sessions.lock().expect("shared sessions").insert(
            victim_key.clone(),
        SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
            sibling_last_seen_ns: 0, last_served_ns: 0,
            key: victim_key.clone(),
            decision: victim_entry.decision,
            metadata: victim_entry.metadata,
            persistent_lease_hold: None,
            source_nat_static: None,
            leak_incarnation: 0,
            origin: crate::session::SessionOrigin::ForwardFlow,
            protocol: PROTO_TCP,
            tcp_flags: TCP_FLAG_SYN,
            generation: 0,
            session_id: sessions.session_id_for(&victim_key),
            tcp_close_class: 0,
            tcp_handshake_state: 1,
            rev_packets: 0u64,
            fwd_packets: 0,
            pptp_call_ids: 0,
        },
        );
    let _held_lease = if gate_blocks_cleanup {
        Some(
            crate::afxdp::bpf_map::global_tuple_gate()
                .acquire_lease([victim_key.clone()])
                .expect("victim gate lease"),
        )
    } else {
        None
    };
    let (admitted_batch, admitted_dbg) = txn_run_descriptor_with_shared_sessions(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &admitted_frame,
        admitted_meta,
        &shared_sessions,
    );

    assert_eq!(
        admitted_dbg.tx,
        if gate_blocks_cleanup { 0 } else { 1 },
        "a contended all-victim lease must refuse the new SYN"
    );
    assert_eq!(
        admitted_batch.session_creates,
        if gate_blocks_cleanup { 0 } else { 2 }
    );
    assert_eq!(
        sessions.len(),
        if gate_blocks_cleanup { 7 } else { 9 },
        "a contended lease removes local victims but does not install the new pair"
    );
    assert_eq!(
        sessions.admission_refused(),
        if gate_blocks_cleanup { 1 } else { 0 }
    );
    assert!(sessions.probe_with_origin(&victim_key).is_none());
    assert_eq!(
        shared_sessions
            .lock()
            .expect("shared sessions")
            .contains_key(&victim_key),
        gate_blocks_cleanup,
        "the shed shared row is removed only when the tuple gate is acquired"
    );
    if gate_blocks_cleanup {
        assert!(sessions.probe_with_origin(&admitted_key).is_none());
        let pool_held = crate::nat::source_nat_pool_statuses(&forwarding.source_nat_rules);
        assert_eq!(
            pool_held[0].used_ports, 1,
            "lease refusal must roll back the incoming flow's NAT reservation"
        );
        drop(_held_lease);
        let session_map = crate::afxdp::bpf_map::SteeringMap::unshared_for_test(-1);
        let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
        let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
        let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
        crate::afxdp::worker::retry_deferred_pressure_sheds(
            &mut sessions,
            std::slice::from_mut(&mut binding),
            &forwarding,
            session_map,
            -1,
            -1,
            0,
            &[],
            crate::afxdp::empty_worker_commands_by_id(),
            &shared_sessions,
            &shared_nat_sessions,
            &shared_forward_wire_sessions,
            &shared_owner_rg_indexes,
            123_004_000_000,
        );
        assert!(
            !shared_sessions
                .lock()
                .expect("shared sessions")
                .contains_key(&victim_key),
            "retry must remove the stale shared session row"
        );
        let pool_after_retry = crate::nat::source_nat_pool_statuses(&forwarding.source_nat_rules);
        assert_eq!(
            pool_after_retry[0].used_ports, 0,
            "retry releases the victim's non-persistent SNAT allocation; the refused flow has no hold"
        );
        return;
    }
    let (admitted_session, _) = sessions
        .probe_with_origin(&admitted_key)
        .expect("new pool-SNAT forward session");
    let admitted_reverse =
        crate::session::reverse_session_key(&admitted_key, admitted_session.decision.nat);
    assert!(sessions.probe_with_origin(&admitted_reverse).is_some());
    let pool_after = crate::nat::source_nat_pool_statuses(&forwarding.source_nat_rules);
    assert_eq!(
        pool_after[0].live_flows, 1,
        "only the admitted NAT flow should retain an allocator hold"
    );
    assert_eq!(
        pool_after[0].used_ports, 1,
        "pressure shedding must release the victim port reservation"
    );
}

/// #4800 RED-on-revert: the per-binding `new_flow_installs` counter must be
/// bumped by the REAL transit-install path, not merely carried by the
/// worker-level plumbing above it.
///
/// The counter is the only input to both cross-worker gates the ceiling
/// analyzer runs (`active_workers < 3` and `max_worker_share > 0.60`), so an
/// increment that never fires reads as "one worker does all the work" — the
/// exact verdict those gates exist to raise — with no way to tell that from a
/// real skew.
///
/// Drives a genuine LAN->WAN TCP SYN through `poll_binding_process_descriptor`
/// (not a synthetic leaf call), so the assertion sits downstream of every
/// rollback door: ICMP-TE bounce, admission refusal, and install-partial all
/// `continue` before reaching the increment.
///
/// RED on revert: deleting the `binding.live.new_flow_installs.fetch_add(1, ..)`
/// in `poll_descriptor/mod.rs` leaves the counter at 0 and this fails on its
/// message while `batch.session_creates` still reports 2 — an assertion
/// failure, not a build or behaviour break.
#[test]
fn txn_new_flow_install_counts_on_the_binding_4800() {
    let forwarding = build_forwarding_state(&nat_snapshot());
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();

    assert_eq!(
        binding.live.new_flow_installs.load(Ordering::Relaxed),
        0,
        "fixture must start from zero for the delta below to mean anything"
    );

    let frame = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(8, 8, 8, 8),
        12345,
        443,
        TCP_FLAG_SYN,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let meta = txn_meta_v4(24, TCP_FLAG_SYN, frame.len() as u16);
    let (batch, dbg) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame,
        meta,
        true,
    );

    // Control: the flow really did install and forward. Without this, a
    // fixture that silently stopped installing would make the counter
    // assertion below vacuous rather than red. Two session CREATES for one
    // flow is the dual forward+reverse entry the session table always
    // installs as a pair.
    assert_eq!(dbg.tx, 1, "the SYN must forward");
    assert_eq!(
        batch.session_creates, 2,
        "the SYN must install the forward session and its reverse companion"
    );
    // ...and exactly ONE new-flow install. The counter is a FLOW rate, not a
    // session-entry rate: it sits on the forward-install site alone, so the
    // reverse companion must not double it. A per-entry count would report
    // twice the connection rate the ceiling analysis is trying to bound.
    assert_eq!(
        binding.live.new_flow_installs.load(Ordering::Relaxed),
        1,
        "a committed transit forward install must count exactly once on the \
         OWNING binding — this is the per-worker skew signal, and a zero here \
         is indistinguishable from a worker that never took any work"
    );
}

/// #9582 WIRING: a transit forward install publishes its STABLE session id into the
/// shared map. Every worker replica is cloned from that entry, so this is where each
/// replica gets the installer's id. With 0 each replica minted its own, and a close it
/// alone saw could not be announced under the id the peer and the #9412 memo know.
#[test]
fn txn_transit_install_publishes_the_installer_session_id_9582() {
    let forwarding = build_forwarding_state(&nat_snapshot());
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();
    sessions.set_session_id_namespace(0, 3);
    let frame = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(8, 8, 8, 8),
        12345,
        443,
        TCP_FLAG_SYN,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let meta = txn_meta_v4(24, TCP_FLAG_SYN, frame.len() as u16);
    let (batch, dbg, published) = txn_run_descriptor_capturing_shared(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame,
        meta,
    );
    assert_eq!(dbg.tx, 1, "FIXTURE: the SYN must forward");
    assert_eq!(
        batch.session_creates, 2,
        "FIXTURE: the SYN must install the forward/reverse pair"
    );
    let forward: Vec<_> = published
        .iter()
        .filter(|e| e.origin == SessionOrigin::ForwardFlow)
        .collect();
    assert_eq!(
        forward.len(),
        1,
        "FIXTURE: the install must publish exactly one ForwardFlow shared entry"
    );
    let installed_id = sessions.session_id_for(&forward[0].key);
    assert!(
        installed_id != 0 && installed_id >> 48 == 3,
        "FIXTURE: the installer must mint in its own namespace, got {installed_id:#x}"
    );
    assert_eq!(
        forward[0].session_id, installed_id,
        "#9582: the transit install published session id {:#x}, not the installer's {installed_id:#x}, \
         so every replica would mint its own",
        forward[0].session_id
    );
}

/// #3777 RED-on-revert: an interface INPUT filter `then count` must count EVERY
/// packet of a cacheable flow, not just the seed. Packet 1 (SYN) counts on the
/// cold path and installs the session but does NOT seed (#2363); packet 2
/// (first ACK, same 5-tuple) seeds the flow cache; packet 3 MUST hit the flow
/// cache and MUST replay the input `then count` — mirroring the output-counter
/// replay (#2573). Reverting the input replay leaves the counter at 2 for a
/// 3-packet flow (the under-count this fixes). SYN-first per the #10270
/// fail-closed gate (ACK-first on a miss drops; #10605).
#[test]
fn txn_flow_cache_hit_replays_input_filter_then_count_3777() {
    use std::sync::atomic::Ordering;

    let mut snapshot = nat_snapshot();
    // A count-only accept term on the LAN ingress interface (ifindex 24). No
    // forwarding-class / dscp, so it is NOT tx-selection-affecting and is NOT
    // folded into tx_selection.filter_counters — exactly the #3777 gap.
    snapshot.interfaces[0].filter_input_v4 = "count-in".to_string();
    snapshot.filters = vec![FirewallFilterSnapshot {
        name: "count-in".to_string(),
        family: "inet".to_string(),
        terms: vec![FirewallTermSnapshot {
            name: "count-all".to_string(),
            action: "accept".to_string(),
            count: "c-all".to_string(),
            ..Default::default()
        }],
        ..Default::default()
    }];

    let forwarding = build_forwarding_state(&snapshot);
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();

    let input_counter = forwarding
        .filter_state
        .iface_filter_v4_fast
        .get(&24)
        .expect("input filter compiled for ifindex 24")
        .terms
        .first()
        .expect("one term")
        .counter
        .clone();
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(input_counter.packets(), 0);

    // Packet 1 (SYN): the #10270 fail-closed gate admits only SYN on a session
    // miss. Cold path counts the input filter and installs the session; the SYN
    // is not cache-eligible (#2363) so it must NOT seed.
    let frame0 = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(8, 8, 8, 8),
        12345,
        443,
        TCP_FLAG_SYN,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let meta0 = txn_meta_v4(24, TCP_FLAG_SYN, frame0.len() as u16);
    txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame0,
        meta0,
        true,
    );
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(
        input_counter.packets(),
        1,
        "the SYN session-miss must count on the cold path"
    );
    assert_eq!(
        txn_flow_cache_entries(&binding),
        0,
        "the SYN must install the session but NOT seed the flow cache"
    );

    // Packet 2 (first ACK, same 5-tuple): session hit, counts the input filter
    // and seeds the flow cache.
    let frame1 = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(8, 8, 8, 8),
        12345,
        443,
        0x10_u8,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let meta1 = txn_meta_v4(24, 0x10_u8, frame1.len() as u16);
    txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame1,
        meta1,
        true,
    );
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(
        input_counter.packets(),
        2,
        "the ACK seed must count on the session-hit path"
    );
    assert_eq!(
        txn_flow_cache_entries(&binding),
        1,
        "the first ACK must seed the flow cache"
    );

    // Packet 3 (same 5-tuple, ACK): MUST hit the flow cache and replay the
    // input count.
    let frame2 = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(8, 8, 8, 8),
        12345,
        443,
        0x10_u8,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let meta2 = txn_meta_v4(24, 0x10_u8, frame2.len() as u16);
    let (_, dbg2) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame2,
        meta2,
        true,
    );
    assert!(
        dbg2.tx >= 1,
        "packet 3 must be forwarded from the flow-cache fast path"
    );
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(
        input_counter.packets(),
        3,
        "the flow-cache hit MUST replay the interface input `then count` (#3777)"
    );
    // #14656: counters are coalesced per-thread in every build; flush before asserting.
}

/// #10566: a SYN-admitted TCP flow seeds on its first ACK. The SYN is counted
/// on the session-miss path but is not cache-eligible; the ACK is a
/// session-hit/static-ACCEPT seed and must charge its captured INPUT handles
/// before the next ACK replays them from the cache.
#[test]
fn txn_flow_cache_seed_charges_static_input_then_count_10566() {
    use std::sync::atomic::Ordering;

    let mut snapshot = nat_snapshot();
    snapshot.interfaces[0].filter_input_v4 = "count-in".to_string();
    snapshot.filters = vec![FirewallFilterSnapshot {
        name: "count-in".to_string(),
        family: "inet".to_string(),
        terms: vec![FirewallTermSnapshot {
            name: "count-all".to_string(),
            action: "accept".to_string(),
            count: "c-all".to_string(),
            ..Default::default()
        }],
        ..Default::default()
    }];

    let forwarding = build_forwarding_state(&snapshot);
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();
    let input_counter = forwarding
        .filter_state
        .iface_filter_v4_fast
        .get(&24)
        .expect("input filter compiled for ifindex 24")
        .terms
        .first()
        .expect("one term")
        .counter
        .clone();

    let syn = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(8, 8, 8, 8),
        12345,
        443,
        TCP_FLAG_SYN,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let syn_meta = txn_meta_v4(24, TCP_FLAG_SYN, syn.len() as u16);
    txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &syn,
        syn_meta,
        true,
    );
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(
        input_counter.packets(),
        1,
        "SYN session-miss count must establish the one-packet base"
    );
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(
        input_counter.bytes(),
        syn_meta.pkt_len as u64,
        "SYN seed must charge its metadata packet length"
    );
    assert_eq!(
        txn_flow_cache_entries(&binding),
        0,
        "SYN is not cache-eligible; the first ACK must be the seed"
    );

    let ack = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(8, 8, 8, 8),
        12345,
        443,
        0x10,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let ack_meta = txn_meta_v4(24, 0x10, ack.len() as u16);
    txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &ack,
        ack_meta,
        true,
    );
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(
        input_counter.packets(),
        2,
        "ACK seed must charge the captured static INPUT then-count exactly once"
    );
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(
        input_counter.bytes(),
        (syn_meta.pkt_len as u64) + (ack_meta.pkt_len as u64),
        "ACK seed must extend the byte total by its metadata packet length"
    );
    assert_eq!(
        txn_flow_cache_entries(&binding),
        1,
        "the first ACK must install the cache entry after its seed charge"
    );

    let (_, ack_hit_dbg) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &ack,
        ack_meta,
        true,
    );
    assert!(
        ack_hit_dbg.tx >= 1,
        "second ACK must forward through the flow-cache fast path"
    );
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(
        input_counter.packets(),
        3,
        "cache hit must replay the INPUT then-count from the corrected seed base"
    );
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(
        input_counter.bytes(),
        (syn_meta.pkt_len as u64) + (2 * ack_meta.pkt_len as u64),
        "cache hit must replay the ACK metadata packet length"
    );
    // #14656: counters are coalesced per-thread in every build; flush before asserting.
    // #14656: counters are coalesced per-thread in every build; flush before asserting.
}

/// #10566 decline canary: a DSCP-sensitive INPUT filter is evaluated and
/// counted on every session hit, while the 5-tuple cache correctly declines the
/// flow because DSCP is not part of its key. This pins both cache decline and
/// per-packet counting; it does not exercise seed-charge suppression because
/// no cache entry is admitted.
#[test]
fn txn_flow_cache_per_packet_input_declines_cache_10566() {
    use std::sync::atomic::Ordering;

    let mut snapshot = nat_snapshot();
    snapshot.interfaces[0].filter_input_v4 = "count-dscp".to_string();
    snapshot.filters = vec![FirewallFilterSnapshot {
        name: "count-dscp".to_string(),
        family: "inet".to_string(),
        terms: vec![FirewallTermSnapshot {
            name: "count-all-dscp-zero".to_string(),
            dscp_values: vec![0],
            action: "accept".to_string(),
            count: "c-all".to_string(),
            ..Default::default()
        }],
        ..Default::default()
    }];
    let forwarding = build_forwarding_state(&snapshot);
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();
    let input_counter = forwarding
        .filter_state
        .iface_filter_v4_fast
        .get(&24)
        .expect("DSCP-sensitive input filter compiled")
        .terms
        .first()
        .expect("one term")
        .counter
        .clone();

    let syn = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(8, 8, 8, 8),
        12345,
        443,
        TCP_FLAG_SYN,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let syn_meta = txn_meta_v4(24, TCP_FLAG_SYN, syn.len() as u16);
    txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &syn,
        syn_meta,
        true,
    );
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(
        input_counter.packets(),
        1,
        "DSCP-sensitive SYN count establishes the base"
    );
    assert_eq!(
        txn_flow_cache_entries(&binding),
        0,
        "the DSCP-sensitive SYN must not create a cache entry"
    );

    let ack = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(8, 8, 8, 8),
        12345,
        443,
        0x10,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let ack_meta = txn_meta_v4(24, 0x10, ack.len() as u16);
    txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &ack,
        ack_meta,
        true,
    );
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(
        input_counter.packets(),
        2,
        "per-packet ACK evaluation must count once"
    );
    assert_eq!(
        txn_flow_cache_entries(&binding),
        0,
        "the DSCP-sensitive filter must keep this flow out of the cache"
    );
    let (_, dbg) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &ack,
        ack_meta,
        true,
    );
    assert!(dbg.tx >= 1, "the third per-packet session hit must forward");
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(
        input_counter.packets(),
        3,
        "the third per-packet session hit must add exactly one count"
    );
    assert_eq!(
        txn_flow_cache_entries(&binding),
        0,
        "the third per-packet session hit must not seed a cache entry"
    );
    // #14656: counters are coalesced per-thread in every build; flush before asserting.
    // #14656: counters are coalesced per-thread in every build; flush before asserting.
}

/// #10566 miss-path suppression pin: UDP is cache-eligible on its first
/// packet, so a session-miss evaluator counts P1 before the seed stage and
/// `stage_flow_cache_seed` must not charge the captured handles again. P2 then
/// replays the cached handle once (1 -> 2). This is the GREEN oracle for an
/// unconditional seed-charge mutant; the legacy #3777 ACK-first cell is
/// baseline-red under #10605.
#[test]
fn txn_flow_cache_udp_miss_seed_suppresses_duplicate_input_count_10566() {
    use std::sync::atomic::Ordering;

    let mut snapshot = nat_snapshot();
    snapshot.interfaces[0].filter_input_v4 = "count-in".to_string();
    snapshot.filters = vec![FirewallFilterSnapshot {
        name: "count-in".to_string(),
        family: "inet".to_string(),
        terms: vec![FirewallTermSnapshot {
            name: "count-all".to_string(),
            action: "accept".to_string(),
            count: "c-all".to_string(),
            ..Default::default()
        }],
        ..Default::default()
    }];
    let forwarding = build_forwarding_state(&snapshot);
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();
    let input_counter = forwarding
        .filter_state
        .iface_filter_v4_fast
        .get(&24)
        .expect("input filter compiled for ifindex 24")
        .terms
        .first()
        .expect("one term")
        .counter
        .clone();

    let udp = build_udp_frame_v4_full(
        crate::afxdp::tests_support::TEST_LAN_MAC,
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(8, 8, 8, 8),
        64,
    );
    let mut udp_meta = txn_meta_v4(24, 0, udp.len() as u16);
    udp_meta.protocol = crate::ip_proto::PROTO_UDP;
    udp_meta.tcp_flags = 0;

    let (_, miss_dbg) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &udp,
        udp_meta,
        true,
    );
    assert!(miss_dbg.tx >= 1, "UDP miss seed must forward");
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(
        input_counter.packets(),
        1,
        "UDP miss evaluator must count P1 exactly once before seeding"
    );
    assert_eq!(
        txn_flow_cache_entries(&binding),
        1,
        "UDP's cache-eligible miss must seed the flow cache"
    );

    let (_, hit_dbg) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &udp,
        udp_meta,
        true,
    );
    assert!(hit_dbg.tx >= 1, "UDP hit must forward");
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(
        input_counter.packets(),
        2,
        "UDP cache hit must replay the INPUT count once (1 -> 2)"
    );
    // #14656: counters are coalesced per-thread in every build; flush before asserting.
    // #14656: counters are coalesced per-thread in every build; flush before asserting.
}

/// #10566 folded-counter pin: a static INPUT `then count` plus
/// `then forwarding-class` term is re-walked into cached TX selection. The
/// constructor removes that handle from the dedicated replay set, so seed
/// charging must use the original capture while each hit replays the folded
/// handle exactly once.
#[test]
fn txn_flow_cache_seed_charges_folded_input_count_once_10566() {
    use std::sync::atomic::Ordering;

    let mut snapshot = nat_snapshot();
    snapshot.interfaces[0].filter_input_v4 = "count-fc-in".to_string();
    snapshot.interfaces[1].cos_shaping_rate_bytes_per_sec = 10_000_000;
    snapshot.interfaces[1].cos_shaping_burst_bytes = 256_000;
    snapshot.interfaces[1].cos_scheduler_map = "wan-map".to_string();
    snapshot.class_of_service = Some(ClassOfServiceSnapshot {
        forwarding_classes: vec![
            CoSForwardingClassSnapshot {
                name: "best-effort".into(),
                queue: 0,
            },
            CoSForwardingClassSnapshot {
                name: "expedited-forwarding".into(),
                queue: 1,
            },
        ],
        schedulers: vec![
            CoSSchedulerSnapshot {
                name: "be-sched".into(),
                ..Default::default()
            },
            CoSSchedulerSnapshot {
                name: "ef-sched".into(),
                ..Default::default()
            },
        ],
        scheduler_maps: vec![CoSSchedulerMapSnapshot {
            name: "wan-map".into(),
            entries: vec![
                CoSSchedulerMapEntrySnapshot {
                    forwarding_class: "best-effort".into(),
                    scheduler: "be-sched".into(),
                },
                CoSSchedulerMapEntrySnapshot {
                    forwarding_class: "expedited-forwarding".into(),
                    scheduler: "ef-sched".into(),
                },
            ],
        }],
        ..Default::default()
    });
    snapshot.filters = vec![FirewallFilterSnapshot {
        name: "count-fc-in".to_string(),
        family: "inet".to_string(),
        terms: vec![FirewallTermSnapshot {
            name: "count-and-fc".to_string(),
            action: "accept".to_string(),
            count: "c-all".to_string(),
            forwarding_class: "expedited-forwarding".to_string(),
            ..Default::default()
        }],
        ..Default::default()
    }];
    let forwarding = build_forwarding_state(&snapshot);
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();
    let input_counter = forwarding
        .filter_state
        .iface_filter_v4_fast
        .get(&24)
        .expect("folded input filter compiled for ifindex 24")
        .terms
        .first()
        .expect("one term")
        .counter
        .clone();

    let syn = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(8, 8, 8, 8),
        12345,
        443,
        TCP_FLAG_SYN,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let syn_meta = txn_meta_v4(24, TCP_FLAG_SYN, syn.len() as u16);
    txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &syn,
        syn_meta,
        true,
    );
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(
        input_counter.packets(),
        1,
        "SYN miss must count the folded INPUT term once"
    );
    assert_eq!(txn_flow_cache_entries(&binding), 0);

    let ack = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(8, 8, 8, 8),
        12345,
        443,
        0x10,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let ack_meta = txn_meta_v4(24, 0x10, ack.len() as u16);
    let _ = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &ack,
        ack_meta,
        true,
    );
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(
        input_counter.packets(),
        2,
        "folded INPUT count must charge the original capture on the ACK seed"
    );
    assert_eq!(
        txn_flow_cache_entries(&binding),
        1,
        "the ACK must seed a folded forwarding-class cache entry"
    );
    assert_eq!(
        binding
            .scratch
            .scratch_forwards
            .last()
            .and_then(|record| record.cos_queue_id),
        Some(1),
        "the seed must retain the folded expedited-forwarding class"
    );

    let _ = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &ack,
        ack_meta,
        true,
    );
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(
        input_counter.packets(),
        3,
        "the folded counter must replay exactly once on the cache hit"
    );
    // #14656: counters are coalesced per-thread in every build; flush before asserting.
    // #14656: counters are coalesced per-thread in every build; flush before asserting.
}
/// #3778 RED-on-revert: a CoS behavior-aggregate (DSCP) classifier is
/// per-packet in vSRX, but the cached TX-selection froze the SEED packet's
/// queue (the flow-cache key excludes DSCP). Packet 1 (SYN, DSCP 0) installs
/// the session without seeding (#2363); packet 2 (first ACK, same 5-tuple,
/// DSCP 0) seeds the cache on the default queue; packet 3 (DSCP 46 = EF) hits
/// the flow cache and MUST re-classify to the EF queue. Reverting the
/// per-packet re-classify replays the frozen default queue (queue 0), which
/// this asserts against (expects queue 1). SYN-first per the #10270
/// fail-closed gate (#10605).
#[test]
fn txn_flow_cache_hit_reclassifies_ba_dscp_per_packet_3778() {
    let mut snapshot = nat_snapshot();
    // CoS queues materialize on the WAN egress (reth0.80, ifindex 12); the
    // DSCP BA classifier binds on the LAN ingress (reth1.0, ifindex 24).
    // DSCP 46 (EF) maps to queue 1; DSCP 0 is unmapped and defaults to queue 0.
    snapshot.interfaces[1].cos_shaping_rate_bytes_per_sec = 10_000_000;
    snapshot.interfaces[1].cos_shaping_burst_bytes = 256_000;
    snapshot.interfaces[1].cos_scheduler_map = "wan-map".to_string();
    snapshot.interfaces[0].cos_dscp_classifier = "cls".to_string();
    snapshot.class_of_service = Some(ClassOfServiceSnapshot {
        forwarding_classes: vec![
            CoSForwardingClassSnapshot {
                name: "best-effort".into(),
                queue: 0,
            },
            CoSForwardingClassSnapshot {
                name: "expedited-forwarding".into(),
                queue: 1,
            },
        ],
        dscp_classifiers: vec![CoSDSCPClassifierSnapshot {
            name: "cls".into(),
            entries: vec![CoSDSCPClassifierEntrySnapshot {
                forwarding_class: "expedited-forwarding".into(),
                loss_priority: "low".into(),
                dscp_values: vec![46],
            }],
        }],
        ieee8021_classifiers: vec![],
        dscp_rewrite_rules: vec![],
        schedulers: vec![
            CoSSchedulerSnapshot {
                name: "be-sched".into(),
                transmit_rate_bytes: 4_000_000,
                transmit_rate_percent: 0.0,
                transmit_rate_exact: false,
                priority: "low".into(),
                buffer_size_bytes: 128_000,
                buffer_size_percent: 0.0,
                surplus_sharing: false,
                equal_flow_enforcement: false,
                equal_flow_target_policy: String::new(),
                codel_target_ns: 0,
                ..Default::default()
            },
            CoSSchedulerSnapshot {
                name: "ef-sched".into(),
                transmit_rate_bytes: 6_000_000,
                transmit_rate_percent: 0.0,
                transmit_rate_exact: false,
                priority: "strict-high".into(),
                buffer_size_bytes: 64_000,
                buffer_size_percent: 0.0,
                surplus_sharing: false,
                equal_flow_enforcement: false,
                equal_flow_target_policy: String::new(),
                codel_target_ns: 0,
                ..Default::default()
            },
        ],
        scheduler_maps: vec![CoSSchedulerMapSnapshot {
            name: "wan-map".into(),
            entries: vec![
                CoSSchedulerMapEntrySnapshot {
                    forwarding_class: "best-effort".into(),
                    scheduler: "be-sched".into(),
                },
                CoSSchedulerMapEntrySnapshot {
                    forwarding_class: "expedited-forwarding".into(),
                    scheduler: "ef-sched".into(),
                },
            ],
        }],
        inet_precedence_classifiers: vec![],
    });

    let forwarding = build_forwarding_state(&snapshot);
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();

    // Packet 1 (SYN, DSCP 0): admitted on the session miss, installs the
    // session. It must NOT seed (#2363); DSCP 0 so it cannot pollute CoS state.
    let frame0 = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(8, 8, 8, 8),
        12345,
        443,
        TCP_FLAG_SYN,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let mut meta0 = txn_meta_v4(24, TCP_FLAG_SYN, frame0.len() as u16);
    meta0.dscp = 0;
    txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame0,
        meta0,
        true,
    );
    assert_eq!(
        txn_flow_cache_entries(&binding),
        0,
        "the SYN must install the session but NOT seed the flow cache"
    );

    // Packet 2 (first ACK = established, cache-eligible; DSCP 0): seeds the
    // cache on the default queue.
    let frame1 = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(8, 8, 8, 8),
        12345,
        443,
        0x10_u8,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let mut meta1 = txn_meta_v4(24, 0x10_u8, frame1.len() as u16);
    meta1.dscp = 0;
    txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame1,
        meta1,
        true,
    );
    assert_eq!(
        txn_flow_cache_entries(&binding),
        1,
        "the first ACK must seed the flow cache"
    );
    let seed_q = binding
        .scratch
        .scratch_forwards
        .last()
        .and_then(|r| r.cos_queue_id);
    assert_eq!(
        seed_q,
        Some(0),
        "DSCP-0 seed packet must land on the default (best-effort) queue"
    );

    // Packet 3 (same 5-tuple, DSCP 46 = EF): flow-cache HIT. The BA classifier
    // MUST re-classify per packet to the EF queue instead of replaying the
    // frozen default.
    let frame2 = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(8, 8, 8, 8),
        12345,
        443,
        0x10_u8,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let mut meta2 = txn_meta_v4(24, 0x10_u8, frame2.len() as u16);
    meta2.dscp = 46;
    txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame2,
        meta2,
        true,
    );
    let hit_q = binding
        .scratch
        .scratch_forwards
        .last()
        .and_then(|r| r.cos_queue_id);
    assert_eq!(
        hit_q,
        Some(1),
        "the flow-cache hit MUST re-classify DSCP 46 to the EF queue (#3778), \
         not replay the seed's frozen default queue"
    );
}

/// #11430 RED-on-revert: a BA queue reclassification hit must recompute both
/// its queue and the loss-priority rewrite for this packet. The same 5-tuple
/// carries each marking in turn, including both seed orders, and the output
/// filter rewrite remains higher precedence than CoS.
#[test]
fn txn_flow_cache_hit_reclassifies_ba_queue_and_lp_rewrite_per_packet_11430() {
    fn set_ipv4_dscp(frame: &mut [u8], dscp: u8) {
        debug_assert!(dscp < 64);
        frame[15] = (dscp << 2) | (frame[15] & 0x03);
        frame[24] = 0;
        frame[25] = 0;
        let checksum = checksum16(&frame[14..34]);
        frame[24] = (checksum >> 8) as u8;
        frame[25] = checksum as u8;
    }
    let make_snapshot = || {
        let mut snapshot = nat_snapshot();
        snapshot.interfaces[1].cos_shaping_rate_bytes_per_sec = 10_000_000;
        snapshot.interfaces[1].cos_shaping_burst_bytes = 256_000;
        snapshot.interfaces[1].cos_scheduler_map = "wan-map".into();
        // #11679: classify at the ingress unit; materialize queues and the LP
        // rewrite on egress.
        snapshot.interfaces[0].cos_dscp_classifier = "dscp-cls".into();
        snapshot.interfaces[1].cos_dscp_rewrite_rule = "lp-rewrite".into();
        snapshot.class_of_service = Some(ClassOfServiceSnapshot {
            forwarding_classes: vec![
                CoSForwardingClassSnapshot {
                    name: "best-effort".into(),
                    queue: 0,
                },
                CoSForwardingClassSnapshot {
                    name: "expedited-forwarding".into(),
                    queue: 1,
                },
            ],
            dscp_classifiers: vec![CoSDSCPClassifierSnapshot {
                name: "dscp-cls".into(),
                entries: vec![
                    CoSDSCPClassifierEntrySnapshot {
                        forwarding_class: "best-effort".into(),
                        loss_priority: "low".into(),
                        dscp_values: vec![10],
                    },
                    CoSDSCPClassifierEntrySnapshot {
                        forwarding_class: "best-effort".into(),
                        loss_priority: "high".into(),
                        dscp_values: vec![18],
                    },
                    CoSDSCPClassifierEntrySnapshot {
                        forwarding_class: "expedited-forwarding".into(),
                        loss_priority: "low".into(),
                        dscp_values: vec![26],
                    },
                    CoSDSCPClassifierEntrySnapshot {
                        forwarding_class: "expedited-forwarding".into(),
                        loss_priority: "high".into(),
                        dscp_values: vec![46],
                    },
                ],
            }],
            ieee8021_classifiers: vec![],
            dscp_rewrite_rules: vec![CoSDSCPRewriteRuleSnapshot {
                name: "lp-rewrite".into(),
                entries: vec![
                    CoSDSCPRewriteRuleEntrySnapshot {
                        forwarding_class: "best-effort".into(),
                        loss_priority: "low".into(),
                        dscp_value: 8,
                    },
                    CoSDSCPRewriteRuleEntrySnapshot {
                        forwarding_class: "best-effort".into(),
                        loss_priority: "high".into(),
                        dscp_value: 9,
                    },
                    CoSDSCPRewriteRuleEntrySnapshot {
                        forwarding_class: "expedited-forwarding".into(),
                        loss_priority: "low".into(),
                        dscp_value: 30,
                    },
                    CoSDSCPRewriteRuleEntrySnapshot {
                        forwarding_class: "expedited-forwarding".into(),
                        loss_priority: "high".into(),
                        dscp_value: 31,
                    },
                ],
            }],
            schedulers: vec![
                CoSSchedulerSnapshot {
                    name: "be-sched".into(),
                    transmit_rate_bytes: 4_000_000,
                    priority: "low".into(),
                    buffer_size_bytes: 128_000,
                    ..Default::default()
                },
                CoSSchedulerSnapshot {
                    name: "ef-sched".into(),
                    transmit_rate_bytes: 6_000_000,
                    priority: "strict-high".into(),
                    buffer_size_bytes: 64_000,
                    ..Default::default()
                },
            ],
            scheduler_maps: vec![CoSSchedulerMapSnapshot {
                name: "wan-map".into(),
                entries: vec![
                    CoSSchedulerMapEntrySnapshot {
                        forwarding_class: "best-effort".into(),
                        scheduler: "be-sched".into(),
                    },
                    CoSSchedulerMapEntrySnapshot {
                        forwarding_class: "expedited-forwarding".into(),
                        scheduler: "ef-sched".into(),
                    },
                ],
            }],
            inet_precedence_classifiers: vec![],
        });
        snapshot
    };

    let run_flow = |forwarding: &ForwardingState,
                    source_port: u16,
                    seed_dscp: u8,
                    seed_queue: u8,
                    seed_rewrite: u8,
                    hits: &[(u8, u8, u8)]| {
        let ha_state = txn_ha_state();
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
        binding.interface = Arc::<str>::from("reth1.0");
        let mut sessions = SessionTable::new();

        let mut syn = build_txn_tcp_syn_frame_v4(
            Ipv4Addr::new(10, 0, 61, 102),
            Ipv4Addr::new(8, 8, 8, 8),
            source_port,
            443,
            TCP_FLAG_SYN,
            crate::afxdp::tests_support::TEST_LAN_MAC,
        );
        set_ipv4_dscp(&mut syn, seed_dscp);
        let mut syn_meta = txn_meta_v4(24, TCP_FLAG_SYN, syn.len() as u16);
        syn_meta.dscp = seed_dscp;
        txn_run_descriptor_checked(
            &mut binding,
            &mut sessions,
            forwarding,
            &ha_state,
            &syn,
            syn_meta,
            true,
        );

        let mut seed = build_txn_tcp_syn_frame_v4(
            Ipv4Addr::new(10, 0, 61, 102),
            Ipv4Addr::new(8, 8, 8, 8),
            source_port,
            443,
            0x10_u8,
            crate::afxdp::tests_support::TEST_LAN_MAC,
        );
        set_ipv4_dscp(&mut seed, seed_dscp);
        let mut seed_meta = txn_meta_v4(24, 0x10_u8, seed.len() as u16);
        seed_meta.dscp = seed_dscp;
        txn_run_descriptor_checked(
            &mut binding,
            &mut sessions,
            forwarding,
            &ha_state,
            &seed,
            seed_meta,
            true,
        );
        assert_eq!(
            txn_flow_cache_entries(&binding),
            1,
            "the ACK seeds the cache"
        );
        let seed_request = binding
            .scratch
            .scratch_forwards
            .last()
            .expect("the seed packet must forward");
        assert_eq!(seed_request.cos_queue_id, Some(seed_queue));
        assert_eq!(seed_request.dscp_rewrite, Some(seed_rewrite));

        for &(dscp, expected_queue, expected_rewrite) in hits {
            let mut frame = build_txn_tcp_syn_frame_v4(
                Ipv4Addr::new(10, 0, 61, 102),
                Ipv4Addr::new(8, 8, 8, 8),
                source_port,
                443,
                0x10_u8,
                crate::afxdp::tests_support::TEST_LAN_MAC,
            );
            set_ipv4_dscp(&mut frame, dscp);
            let mut meta = txn_meta_v4(24, 0x10_u8, frame.len() as u16);
            meta.dscp = dscp;
            txn_run_descriptor_checked(
                &mut binding,
                &mut sessions,
                forwarding,
                &ha_state,
                &frame,
                meta,
                true,
            );
            let request = binding
                .scratch
                .scratch_forwards
                .last()
                .expect("the cache-hit packet must forward");
            assert_eq!(
                request.cos_queue_id,
                Some(expected_queue),
                "DSCP {dscp} must select its current BA queue"
            );
            assert_eq!(
                request.dscp_rewrite,
                Some(expected_rewrite),
                "DSCP {dscp} must select its current queue/loss-priority rewrite"
            );
        }
    };

    let forwarding = build_forwarding_state(&make_snapshot());
    run_flow(
        &forwarding,
        12345,
        10,
        0,
        8,
        &[(46, 1, 31), (18, 0, 9), (26, 1, 30)],
    );
    run_flow(&forwarding, 12346, 46, 1, 31, &[(10, 0, 8)]);

    let mut filtered_snapshot = make_snapshot();
    filtered_snapshot.interfaces[1].filter_output_v4 = "rewrite-out".into();
    filtered_snapshot.filters = vec![FirewallFilterSnapshot {
        name: "rewrite-out".into(),
        family: "inet".into(),
        terms: vec![FirewallTermSnapshot {
            name: "rewrite-all".into(),
            action: "accept".into(),
            dscp_rewrite: Some(42),
            ..Default::default()
        }],
        ..Default::default()
    }];
    let filtered_forwarding = build_forwarding_state(&filtered_snapshot);
    run_flow(&filtered_forwarding, 12347, 10, 0, 42, &[(46, 1, 42)]);
}

/// #3779 RED-on-revert: on the flow-cache hit path the TTL/hop-limit check (and
/// its ICMP Time Exceeded) MUST run BEFORE the egress side effects (output
/// `then count` replay, policy hit counter, policers, filter logs, terminal
/// drop). Packet 1 (SYN, TTL 64) installs the session without seeding (#2363)
/// and charges the output filter count once; packet 2 (first ACK, TTL 64)
/// seeds the cache and charges the output count again; packet 3 (same 5-tuple,
/// TTL 1) hits the cache and must be handled as a TTL-exceeded packet —
/// enqueuing ICMP Time Exceeded — WITHOUT charging the output filter count a
/// third time. Reverting the hoist replays the output count for the expired
/// packet (it reaches 3) and, on a dropping flow, would drop it before the TE
/// is built. SYN-first per the #10270 fail-closed gate (#10605).
#[test]
fn txn_flow_cache_hit_ttl_check_precedes_egress_accounting_3779() {
    use std::sync::atomic::Ordering;

    let mut snapshot = nat_snapshot();
    // Output `then count accept` on the WAN egress (reth0.80, ifindex 12): its
    // counter is captured into the cached tx_selection and replayed on hits.
    snapshot.interfaces[1].filter_output_v4 = "count-out".to_string();
    snapshot.filters = vec![FirewallFilterSnapshot {
        name: "count-out".to_string(),
        family: "inet".to_string(),
        terms: vec![FirewallTermSnapshot {
            name: "count-all".to_string(),
            action: "accept".to_string(),
            count: "c-out".to_string(),
            ..Default::default()
        }],
        ..Default::default()
    }];

    let forwarding = build_forwarding_state(&snapshot);
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();

    let out_counter = forwarding
        .filter_state
        .iface_filter_out_v4_fast
        .get(&12)
        .expect("output filter compiled for ifindex 12")
        .terms
        .first()
        .expect("one term")
        .counter
        .clone();

    // Packet 1 (SYN, TTL 64): admitted on the session miss, installs the
    // session without seeding (#2363). It forwards, so it charges the output
    // count once — establishing the one-packet base.
    let frame0 = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(8, 8, 8, 8),
        12345,
        443,
        TCP_FLAG_SYN,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let meta0 = txn_meta_v4(24, TCP_FLAG_SYN, frame0.len() as u16);
    txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame0,
        meta0,
        true,
    );
    assert_eq!(
        txn_flow_cache_entries(&binding),
        0,
        "the SYN must install the session but NOT seed the flow cache"
    );
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(
        out_counter.packets(),
        1,
        "the forwarded SYN charges the output `then count` once"
    );

    // Packet 2 (first ACK, TTL 64): seeds the cache and charges the output
    // count a second time.
    let frame1 = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(8, 8, 8, 8),
        12345,
        443,
        0x10_u8,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let meta1 = txn_meta_v4(24, 0x10_u8, frame1.len() as u16);
    txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame1,
        meta1,
        true,
    );
    assert_eq!(
        txn_flow_cache_entries(&binding),
        1,
        "the first ACK must seed the flow cache"
    );
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(
        out_counter.packets(),
        2,
        "the ACK seed charges the output `then count` a second time"
    );
    let forwards_after_seed = binding.scratch.scratch_forwards.len();

    // Packet 3 (same 5-tuple, TTL 1): TTL check must precede egress accounting.
    let mut frame2 = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(8, 8, 8, 8),
        12345,
        443,
        0x10_u8,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    // IPv4 TTL byte: eth(14) + IP header offset 8 = frame index 22. Rewrite to
    // 1 and repair the IPv4 header checksum (frame[24..26]).
    frame2[22] = 1;
    frame2[24] = 0;
    frame2[25] = 0;
    let ip_sum = checksum16(&frame2[14..34]);
    frame2[24] = (ip_sum >> 8) as u8;
    frame2[25] = ip_sum as u8;
    let meta2 = txn_meta_v4(24, 0x10_u8, frame2.len() as u16);
    txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame2,
        meta2,
        true,
    );
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(
        out_counter.packets(),
        2,
        "a TTL=1 cache-hit packet MUST NOT charge egress counters — the TTL \
         check runs before egress accounting (#3779)"
    );
    // The expired packet is handled on the TTL path (ICMP Time Exceeded when
    // the per-reason token bucket admits it, otherwise a silent drop) — in BOTH
    // cases BEFORE egress accounting, which the count==2 pin above proves. When
    // a reply IS enqueued it must be a prebuilt Time Exceeded frame, not the
    // transit packet; the global per-reason rate-limiter bucket is shared across
    // the test binary, so gate that stronger check on the reply being produced
    // rather than asserting it unconditionally (which would flake).
    if binding.scratch.scratch_forwards.len() > forwards_after_seed {
        let te = binding
            .scratch
            .scratch_forwards
            .last()
            .expect("a forward request for the TTL=1 packet");
        assert!(
            matches!(te.frame, PendingForwardFrame::Prebuilt(_)),
            "an enqueued forward for a TTL=1 cache-hit packet must be a prebuilt \
             ICMP Time Exceeded reply, not the transit packet"
        );
    }
    // #14656: counters are coalesced per-thread in every build; flush before asserting.
    // #14656: counters are coalesced per-thread in every build; flush before asserting.
}

/// #4422 RED-on-revert: the CoS behavior-aggregate re-classify on a flow-cache
/// HIT (#3778) must also cover the IEEE 802.1p (PCP) classifier branch, not just
/// DSCP. PCP — like DSCP — is a per-packet field excluded from the 5-tuple
/// flow-cache key (the BA helper reads `meta.ingress_pcp`), so a mixed-priority
/// flow must not be pinned to the SEED packet's queue.
///
/// A priority-tagged (802.1p, VID 0) packet 1 (SYN, PCP 0) installs the session
/// without seeding (#2363); packet 2 (first ACK, PCP 0) seeds the cache on the
/// default (best-effort) queue; packet 3 (same 5-tuple, PCP 5) hits the flow
/// cache and MUST re-classify to the EF queue via the 802.1p branch of the
/// BA hit helper. The interface carries ONLY an 802.1p classifier (no DSCP
/// classifier), so the PCP branch is the sole path to the EF queue.
/// Reverting the per-packet re-classify (or dropping the 802.1p arm) replays the
/// frozen default queue (0), which this asserts against (expects queue 1).
/// SYN-first per the #10270 fail-closed gate (#10605).
#[test]
fn txn_flow_cache_hit_reclassifies_ba_pcp_per_packet_4422() {
    // Splice an 802.1p priority tag (TPID 0x8100, VID 0, PCP in the top 3 TCI
    // bits) after the 12-byte MAC header of an otherwise-untagged frame.
    // Inserting 4 bytes at offset 12 leaves the IP/TCP content — and its
    // checksum — byte-identical; only the L3 offset shifts 14 -> 18, which the
    // paired meta below reflects (ingress_vlan_present = 1).
    fn priority_tag(frame: &[u8], pcp: u8) -> Vec<u8> {
        let mut tagged = Vec::with_capacity(frame.len() + 4);
        tagged.extend_from_slice(&frame[..12]);
        tagged.extend_from_slice(&0x8100u16.to_be_bytes());
        tagged.extend_from_slice(&(u16::from(pcp) << 13).to_be_bytes());
        tagged.extend_from_slice(&frame[12..]);
        tagged
    }
    // Meta for a priority-tagged (VID 0) frame: L3 at 18, tag present, PCP set.
    // Everything else mirrors the untagged `txn_meta_v4`.
    fn pcp_meta(pcp: u8, flags: u8, l3_len: u16) -> UserspaceDpMeta {
        UserspaceDpMeta {
            l3_offset: 18,
            l4_offset: 38,
            payload_offset: 58,
            ingress_vlan_present: 1,
            ingress_vlan_id: 0,
            ingress_pcp: pcp,
            ..txn_meta_v4(24, flags, l3_len)
        }
    }

    let mut snapshot = nat_snapshot();
    // CoS queues materialize on the WAN egress (reth0.80, ifindex 12); the
    // 802.1p BA classifier binds on the LAN ingress (reth1.0, ifindex 24).
    // PCP 5 maps to queue 1; PCP 0 is unmapped. Deliberately NO DSCP
    // classifier, so 802.1p is the only path to select the EF queue.
    snapshot.interfaces[1].cos_shaping_rate_bytes_per_sec = 10_000_000;
    snapshot.interfaces[1].cos_shaping_burst_bytes = 256_000;
    snapshot.interfaces[1].cos_scheduler_map = "wan-map".to_string();
    snapshot.interfaces[0].cos_ieee8021_classifier = "pcp-cls".to_string();
    snapshot.class_of_service = Some(ClassOfServiceSnapshot {
        forwarding_classes: vec![
            CoSForwardingClassSnapshot {
                name: "best-effort".into(),
                queue: 0,
            },
            CoSForwardingClassSnapshot {
                name: "expedited-forwarding".into(),
                queue: 1,
            },
        ],
        dscp_classifiers: vec![],
        ieee8021_classifiers: vec![CoSIEEE8021ClassifierSnapshot {
            name: "pcp-cls".into(),
            entries: vec![CoSIEEE8021ClassifierEntrySnapshot {
                forwarding_class: "expedited-forwarding".into(),
                loss_priority: "low".into(),
                code_points: vec![5],
            }],
        }],
        dscp_rewrite_rules: vec![],
        schedulers: vec![
            CoSSchedulerSnapshot {
                name: "be-sched".into(),
                transmit_rate_bytes: 4_000_000,
                transmit_rate_percent: 0.0,
                transmit_rate_exact: false,
                priority: "low".into(),
                buffer_size_bytes: 128_000,
                buffer_size_percent: 0.0,
                surplus_sharing: false,
                equal_flow_enforcement: false,
                equal_flow_target_policy: String::new(),
                codel_target_ns: 0,
                ..Default::default()
            },
            CoSSchedulerSnapshot {
                name: "ef-sched".into(),
                transmit_rate_bytes: 6_000_000,
                transmit_rate_percent: 0.0,
                transmit_rate_exact: false,
                priority: "strict-high".into(),
                buffer_size_bytes: 64_000,
                buffer_size_percent: 0.0,
                surplus_sharing: false,
                equal_flow_enforcement: false,
                equal_flow_target_policy: String::new(),
                codel_target_ns: 0,
                ..Default::default()
            },
        ],
        scheduler_maps: vec![CoSSchedulerMapSnapshot {
            name: "wan-map".into(),
            entries: vec![
                CoSSchedulerMapEntrySnapshot {
                    forwarding_class: "best-effort".into(),
                    scheduler: "be-sched".into(),
                },
                CoSSchedulerMapEntrySnapshot {
                    forwarding_class: "expedited-forwarding".into(),
                    scheduler: "ef-sched".into(),
                },
            ],
        }],
        inet_precedence_classifiers: vec![],
    });

    let forwarding = build_forwarding_state(&snapshot);
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();

    // Packet 1 (SYN, priority tag PCP 0): admitted on the session miss, installs
    // the session without seeding (#2363). Tagged like the seed so the SYN takes
    // the same L3-offset path (untagged would weaken the PCP-only pin).
    let base0 = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(8, 8, 8, 8),
        12345,
        443,
        TCP_FLAG_SYN,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let frame0 = priority_tag(&base0, 0);
    let meta0 = pcp_meta(0, TCP_FLAG_SYN, (frame0.len() - 18) as u16);
    txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame0,
        meta0,
        true,
    );
    assert_eq!(
        txn_flow_cache_entries(&binding),
        0,
        "the SYN must install the session but NOT seed the flow cache"
    );

    // Packet 2 (first ACK = established, cache-eligible; priority tag PCP 0):
    // seeds the cache on the default queue.
    let base1 = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(8, 8, 8, 8),
        12345,
        443,
        0x10_u8,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let frame1 = priority_tag(&base1, 0);
    let meta1 = pcp_meta(0, 0x10_u8, (frame1.len() - 18) as u16);
    txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame1,
        meta1,
        true,
    );
    assert_eq!(
        txn_flow_cache_entries(&binding),
        1,
        "the first ACK must seed the flow cache"
    );
    let seed_q = binding
        .scratch
        .scratch_forwards
        .last()
        .and_then(|r| r.cos_queue_id);
    assert_eq!(
        seed_q,
        Some(0),
        "PCP-0 seed packet must land on the default (best-effort) queue"
    );

    // Packet 3 (same 5-tuple, priority tag PCP 5): flow-cache HIT. The 802.1p BA
    // classifier MUST re-classify per packet to the EF queue instead of
    // replaying the frozen default.
    let base2 = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(8, 8, 8, 8),
        12345,
        443,
        0x10_u8,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let frame2 = priority_tag(&base2, 5);
    let meta2 = pcp_meta(5, 0x10_u8, (frame2.len() - 18) as u16);
    txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame2,
        meta2,
        true,
    );
    let hit_q = binding
        .scratch
        .scratch_forwards
        .last()
        .and_then(|r| r.cos_queue_id);
    assert_eq!(
        hit_q,
        Some(1),
        "the flow-cache hit MUST re-classify PCP 5 to the EF queue via the \
         802.1p branch (#4422), not replay the seed's frozen default queue"
    );
}

/// #4422 RED-on-revert: a TTL-expired packet on a cached flow whose egress
/// output filter carries a THREE-COLOR POLICER must NOT consume policer credits.
/// The #3779 hoist runs the TTL/hop-limit check BEFORE
/// `apply_cached_three_color_policers`, so an expired cache-hit packet — which
/// never egresses — must not meter the policer (which would drain a token bucket
/// meant for real traffic and skew it toward red for packets that were dropped).
///
/// #3779 pinned the ordering for an output `then count` counter; this pins the
/// POLICER interaction — the "TTL-expired-with-policer" item #4422 calls out.
/// Packet 1 (SYN, TTL 64) installs the session without seeding (#2363);
/// packet 2 (first ACK, TTL 64) seeds the cache; packet 3 (TTL 1) hits and must
/// leave the policer's green count unchanged; packet 4 (TTL 64) hits and DOES
/// meter the policer once — proving packet 3's non-metering is the TTL guard,
/// not a dead policer. Reverting the hoist meters the expired packet 3
/// (green += 1) and fails the packet-3 assertion. SYN-first per the #10270
/// fail-closed gate (#10605).
#[test]
fn txn_flow_cache_hit_ttl_expired_does_not_charge_three_color_policer_4422() {
    let mut snapshot = nat_snapshot();
    // Output filter on the WAN egress (reth0.80, ifindex 12): accept + a
    // generous single-rate policer so every forwarded packet is GREEN (the
    // assertion is about whether the packet is METERED at all, not about drops).
    snapshot.interfaces[1].filter_output_v4 = "policed-out".to_string();
    snapshot.filters = vec![FirewallFilterSnapshot {
        name: "policed-out".to_string(),
        family: "inet".to_string(),
        terms: vec![FirewallTermSnapshot {
            name: "accept-policed".to_string(),
            action: "accept".to_string(),
            policer: "p-out".to_string(),
            ..Default::default()
        }],
        ..Default::default()
    }];
    snapshot.three_color_policers = vec![ThreeColorPolicerSnapshot {
        name: "p-out".to_string(),
        mode: "single-rate".to_string(),
        color_blind: true,
        committed_rate_bytes_per_sec: 1,
        committed_burst_bytes: 10_000,
        peak_or_excess_burst_bytes: 5_000,
        then_action: "discard".to_string(),
        ..Default::default()
    }];

    let forwarding = build_forwarding_state(&snapshot);
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();

    let green_packets = || {
        forwarding
            .filter_state
            .three_color_policer_statuses()
            .into_iter()
            .find(|s| s.name == "p-out")
            .expect("policer p-out present in status")
            .green_packets
    };

    // Packet 1 (SYN, TTL 64): admitted on the session miss, installs the
    // session without seeding (#2363). It forwards and meters the policer once
    // on the cold path.
    let frame0 = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(8, 8, 8, 8),
        12345,
        443,
        TCP_FLAG_SYN,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let meta0 = txn_meta_v4(24, TCP_FLAG_SYN, frame0.len() as u16);
    txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame0,
        meta0,
        true,
    );
    assert_eq!(
        txn_flow_cache_entries(&binding),
        0,
        "the SYN must install the session but NOT seed the flow cache"
    );

    // Packet 2 (first ACK, TTL 64): seeds the cache and forwards.
    let frame1 = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(8, 8, 8, 8),
        12345,
        443,
        0x10_u8,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let meta1 = txn_meta_v4(24, 0x10_u8, frame1.len() as u16);
    txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame1,
        meta1,
        true,
    );
    assert_eq!(
        txn_flow_cache_entries(&binding),
        1,
        "the first ACK must seed the flow cache"
    );
    let green_after_seed = green_packets();

    // Packet 3 (same 5-tuple, TTL 1): flow-cache HIT, TTL expired. The TTL check
    // precedes the policer, so this packet must NOT meter it.
    let mut frame2 = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(8, 8, 8, 8),
        12345,
        443,
        0x10_u8,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    // IPv4 TTL byte: eth(14) + IP header offset 8 = frame index 22. Rewrite to 1
    // and repair the IPv4 header checksum (frame[24..26]).
    frame2[22] = 1;
    frame2[24] = 0;
    frame2[25] = 0;
    let ip_sum = checksum16(&frame2[14..34]);
    frame2[24] = (ip_sum >> 8) as u8;
    frame2[25] = ip_sum as u8;
    let meta2 = txn_meta_v4(24, 0x10_u8, frame2.len() as u16);
    txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame2,
        meta2,
        true,
    );
    assert_eq!(
        green_packets(),
        green_after_seed,
        "a TTL=1 cache-hit packet MUST NOT meter the three-color policer — the \
         TTL check runs before apply_cached_three_color_policers (#4422 / #3779)"
    );

    // Packet 4 (same 5-tuple, TTL 64): a LIVE flow-cache hit. This DOES meter the
    // policer once on the cached replay path — proving the policer is live and
    // that packet 3's non-metering is specifically the TTL guard.
    let frame3 = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(8, 8, 8, 8),
        12345,
        443,
        0x10_u8,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let meta3 = txn_meta_v4(24, 0x10_u8, frame3.len() as u16);
    txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame3,
        meta3,
        true,
    );
    assert_eq!(
        green_packets(),
        green_after_seed + 1,
        "a live cache-hit packet meters the three-color policer exactly once — \
         confirms the policer is live, so packet 3's unchanged count is the TTL \
         guard, not a dead policer"
    );
}

// I4 boundary: a forward+reverse pair is admitted while 2 slots remain
// and refused at cap-1 (1 slot remaining). The admitted phase also pins
// that a passing preflight makes both installs succeed.
#[test]
fn txn_pair_admitted_at_cap_minus_two_refused_at_cap_minus_one() {
    let forwarding = build_forwarding_state(&nat_snapshot());
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();
    sessions.set_max_sessions_for_test(2);

    // Phase 1: len 0, cap 2 — exactly the pair fits.
    let frame = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(8, 8, 8, 8),
        12345,
        443,
        TCP_FLAG_SYN,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let meta = txn_meta_v4(24, TCP_FLAG_SYN, frame.len() as u16);
    let (_b1, d1) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame,
        meta,
        true,
    );
    assert_eq!(
        sessions.len(),
        2,
        "forward + reverse must both install when the pair fits"
    );
    assert_eq!(d1.tx, 1, "admitted flow forwards its trigger packet");
    assert_eq!(sessions.admission_refused(), 0);

    // Phase 2: len 2, cap 3 — one free slot, a pair needs two: refuse.
    sessions.set_max_sessions_for_test(3);
    let frame2 = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(8, 8, 8, 8),
        12346,
        443,
        TCP_FLAG_SYN,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let meta2 = txn_meta_v4(24, TCP_FLAG_SYN, frame2.len() as u16);
    let (_b2, d2) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame2,
        meta2,
        true,
    );
    assert_eq!(
        sessions.len(),
        2,
        "cap-1 must refuse the pair — no one-sided forward install"
    );
    assert_eq!(sessions.admission_refused(), 1);
    assert_eq!(
        d2.tx, 0,
        "refused flow at cap-1 must not forward its trigger packet"
    );
    assert_eq!(sessions.install_partial(), 0);
}

// I2 (pool-mode): the refusal arm releases the pool-SNAT allocation AND
// the flow cache stays empty — the pre-fix behavior cached the
// rolled-back tuple, persisting an unreserved translated (ip,port) on
// the wire (cross-flow aliasing, plan §2).
#[test]
fn txn_pool_snat_refusal_rolls_back_allocation_and_caches_nothing() {
    let mut snapshot = nat_snapshot();
    snapshot.source_nat_rules = vec![SourceNATRuleSnapshot {
        name: "snat-pool".to_string(),
        from_zone: "lan".to_string(),
        to_zone: "wan".to_string(),
        source_addresses: vec!["0.0.0.0/0".to_string()],
        pool_name: "pool-a".to_string(),
        pool_addresses: vec!["172.16.80.100".to_string()],
        port_low: 20000,
        port_high: 20999,
        ..Default::default()
    }];
    let forwarding = build_forwarding_state(&snapshot);
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();
    sessions.set_max_sessions_for_test(0);

    let frame = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(8, 8, 8, 8),
        12345,
        443,
        TCP_FLAG_SYN,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let meta = txn_meta_v4(24, TCP_FLAG_SYN, frame.len() as u16);
    let (_b, dbg) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame,
        meta,
        true,
    );

    assert_eq!(dbg.tx, 0, "refused pool-SNAT flow must not forward");
    assert_eq!(sessions.len(), 0);
    assert_eq!(sessions.admission_refused(), 1);
    let pools = crate::nat::source_nat_pool_statuses(&forwarding.source_nat_rules);
    assert_eq!(pools.len(), 1);
    assert_eq!(
        pools[0].live_flows, 0,
        "refused flow's pool-SNAT allocation must be rolled back"
    );
    assert_eq!(
        txn_flow_cache_entries(&binding),
        0,
        "the rolled-back pool tuple must NOT persist in the flow cache"
    );
}

// I5: a reply whose reverse-session repair install fails at cap is still
// forwarded but NOT flow-cached, so the repair re-fires per packet and
// installs the reverse session on the first reply after capacity frees
// (plan §5.4, Codex r1 C1). Also pins created==install outcome (AGY r1
// F1): a failed repair must not count a session create.
#[test]
fn txn_failed_reply_repair_forwards_uncached_then_self_heals_below_cap() {
    let mut snapshot = nat_snapshot();
    // The repair resolves the reply toward the LAN host; give it a
    // neighbor so the rebuilt reverse decision is a ForwardCandidate.
    snapshot.neighbors.push(NeighborSnapshot {
        interface: "ge-0-0-1".to_string(),
        ifindex: 24,
        family: "inet".to_string(),
        ip: "10.0.61.102".to_string(),
        mac: "0a:0b:0c:0d:0e:0f".to_string(),
        state: "reachable".to_string(),
        router: false,
        link_local: false,
    });
    let forwarding = build_forwarding_state(&snapshot);
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 12, 0);
    binding.interface = Arc::<str>::from("reth0.80");
    let mut sessions = SessionTable::new();
    // Match the production admission path: an installed forward SNAT row is
    // stamped with the live config/FIB generation and its NAT provenance.
    sessions.set_forwarding_revalidation_gen(7, 9);

    // Forward session: 10.0.61.102:12345 -> 8.8.8.8:443, interface SNAT
    // to 172.16.80.8 (no port rewrite). Installed below cap, then the
    // table is pinned at cap so the repair's reverse install must fail.
    let forward_key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        src_port: 12345,
        dst_port: 443,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let forward_decision = SessionDecision {
        resolution: lookup_forwarding_resolution(
            &forwarding,
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        )
        .resolution,
        nat: NatDecision {
            rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(172, 16, 80, 8))),
            ..NatDecision::default()
        },
        install_table_domain: 0,
        install_table_check: 0,
    };
    assert!(sessions.install_with_protocol_with_origin(
        forward_key.clone(),
        forward_decision,
        SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false,
            ingress_zone: TEST_LAN_ZONE_ID,
            egress_zone: TEST_WAN_ZONE_ID,
            ingress_zone_check: 0,
            egress_zone_check: 0,
            // #10628: stamp the OBSERVED LAN ingress (reth1.0, ifindex 24) like
            // the miss path does. A ForwardFlow forward with (0,0) is
            // fixture-only: the healed reply-2 hit resolves its from-zone LIVE
            // from this identity, and (0,0) Declines fail-closed into a pair
            // revocation on the Stale arm (len 0 instead of 2).
            ingress_ifindex: 24,
            ingress_vlan_id: 0,
            forward_ingress_vlan_id: None,
            owner_rg_id: 1,
            fabric_ingress: false,
            is_reverse: false,
            nat64_reverse: None,
            log_session_init: false,
            log_session_close: false,
            policy_id: 0,
            inactivity_timeout_ns: None,
            policy_counter_idx: 0,
            policy_counter: None,
            nat_scope_ifindex: None,
        },
        SessionOrigin::ForwardFlow,
        122_000_000_000,
        PROTO_TCP,
        TCP_FLAG_SYN,
    ));
    sessions.mark_source_nat_revalidated(&forward_key, Some(false));
    sessions.set_max_sessions_for_test(1);

    // Reply: 8.8.8.8:443 -> 172.16.80.8:12345 (pure ACK) from the WAN.
    let reply = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(8, 8, 8, 8),
        Ipv4Addr::new(172, 16, 80, 8),
        443,
        12345,
        0x10,
        crate::afxdp::tests_support::TEST_WAN_MAC,
    );
    let mut meta = txn_meta_v4(12, 0x10, reply.len() as u16);
    meta.ingress_vlan_id = 80;
    let (batch, dbg) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &reply,
        meta,
        true,
    );
    assert_eq!(
        dbg.tx, 1,
        "reply must still forward when the repair install fails at cap"
    );
    assert_eq!(sessions.len(), 1, "repair install refused at cap");
    assert_eq!(
        batch.session_creates, 0,
        "a failed repair install must not count a session create (created flag)"
    );
    assert_eq!(
        txn_flow_cache_entries(&binding),
        0,
        "a failed repair's sessionless decision must NOT be flow-cached"
    );

    // Below cap, the next reply re-fires the repair and installs the
    // reverse session — the self-heal property the cache gate restores.
    sessions.set_max_sessions_for_test(16);
    let mut meta2 = txn_meta_v4(12, 0x10, reply.len() as u16);
    meta2.ingress_vlan_id = 80;
    let (batch2, dbg2) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &reply,
        meta2,
        true,
    );
    assert_eq!(
        sessions.len(),
        2,
        "below cap the repair must install the reverse session"
    );
    assert_eq!(batch2.session_creates, 1);
    assert_eq!(dbg2.tx, 1, "self-healed reply forwards as well");
    assert_eq!(
        dbg2.policy_revoked_sessions, 0,
        "the healed hit must PERMIT via the live from-zone, not Decline \
         fail-closed into a pair revocation (pre-fix: 1, len 0; #10628)"
    );
    assert_eq!(sessions.admission_refused(), 0);
    assert_eq!(sessions.install_partial(), 0);
}

// ── #6075 (#5147 / #6074 follow-up): the poll_descriptor PRE-RESOLVE
// `neighbor_mac_epoch` SNAPSHOT site must key on the OUTER transport neighbor
// ifindex, not the logical tunnel `egress_ifindex` ──
//
// The #6074 fold routed BOTH neighbor-MAC-epoch key sites through
// `outer_neighbor_ifindex(state, None, &resolution)`:
//   (1) `flow_cache.rs` — the `neighbor_shard` STAMP on the cached entry.
//   (2) `poll_descriptor/mod.rs` — the pre-resolve `neighbor_mac_epoch`
//       SNAPSHOT (`epoch_for(&(outer_neighbor_ifindex(..), nh))`).
// The existing `tunnel_flow_cache_keys_mac_change_shard_on_outer_neighbor_not_
// logical_ifindex` (flow_cache_tests.rs) pins ONLY site (1): it calls
// `from_forward_decision` directly with an INJECTED `neighbor_mac_epoch = 0`,
// bypassing poll_descriptor entirely. Reverting ONLY site (2) to the logical
// `egress_ifindex` would NOT fail that test — the pre-resolve snapshot site is
// unbound. That desync (stamp keyed on outer, snapshot keyed on logical) causes
// spurious eviction (a perf regression, not a blackhole), and #6075 asks for an
// independent fail-on-revert test that isolates site (2).
//
// This test drives the REAL poll_descriptor path (`poll_binding_process_
// descriptor` via `txn_run_descriptor_with_neighbors`) for a native-GRE transit
// forward, with the OUTER transport neighbor's shard MAC-change epoch pre-bumped
// in the caller-owned dynamic-neighbor map BEFORE the poll takes its pre-resolve
// snapshot. It then reads the flow-cache entry the poll seeded and asserts the
// stamped `neighbor_mac_epoch` equals the OUTER neighbor shard's snapshot epoch
// (non-zero) and NOT the logical tunnel shard's epoch (zero).
//
// RED-ON-REVERT / ISOLATION: reverting site (2)'s
// `epoch_for(&(outer_neighbor_ifindex(..), nh))` to
// `epoch_for(&(decision.resolution.egress_ifindex, nh))` makes the poll snapshot
// the LOGICAL (362) shard's epoch (0) instead of the OUTER (12) shard's epoch
// (bumped), so `entry.neighbor_mac_epoch` becomes 0 and the primary assert
// fails. The assertion is on `neighbor_mac_epoch` (site 2's output), NOT
// `neighbor_shard` (site 1's output), so it fails on a site-(2)-only revert
// while the site-(1) test stays green — genuinely isolating the snapshot site.
//
// WireGuard is intentionally NOT covered here: the build ZEROES a WG endpoint's
// outer transport destination (the peer carries the hop, see
// frame/wg_tests.rs::wg_resolver_stores_zero_tx_ifindex_so_no_tx_fallback_is_
// possible), so a WG transit resolution NoRoutes at admit time and never seeds a
// ForwardCandidate flow-cache entry — the site-(2) stamp path is only reached by
// tunnels that resolve a static/dynamic outer neighbor at admit time (native
// GRE). WG shares the identical `outer_neighbor_ifindex` helper, which is
// covered at the resolution layer in frame/wg_tests.rs.
#[test]
fn poll_descriptor_stamps_neighbor_mac_epoch_from_outer_neighbor_shard_not_logical_6075() {
    use crate::afxdp::sharded_neighbor::ShardedNeighborMap;
    use crate::afxdp::types::NeighborEntry;

    // native_gre_snapshot(true): GRE tunnel endpoint 1 -> logical ifindex 362
    // (gr-0-0-0); the OUTER transport neighbor (2001:559:8585:80::1) lives on
    // reth0.80, ifindex 12. The PBR variant adds a LAN ingress (reth1.0, ifindex
    // 5) whose input filter steers 10.255.192.40/30 into sfmix.inet.0. Add an
    // explicit lan->sfmix permit so the transit forward is admitted (the fixture
    // is otherwise default-deny with no policies).
    let mut snapshot = native_gre_pbr_snapshot(true);
    snapshot.default_policy = "deny".to_string();
    snapshot.policies = vec![PolicyRuleSnapshot {
        name: "lan-sfmix".to_string(),
        from_zone: "lan".to_string(),
        to_zone: "sfmix".to_string(),
        source_addresses: vec!["any".to_string()],
        destination_addresses: vec!["any".to_string()],
        applications: vec!["any".to_string()],
        application_terms: Vec::new(),
        action: "permit".to_string(),
        ..Default::default()
    }];
    let forwarding = build_forwarding_state(&snapshot);
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 5, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();

    // The OUTER transport next-hop the GRE outer packet resolves to (reth0.80,
    // ifindex 12). Seed the caller-owned dynamic-neighbor map and REPLACE the MAC
    // once so ONLY this outer shard's MAC-change epoch advances (a first insert
    // does not bump; a genuine MAC change does). The poll takes its pre-resolve
    // shard-epoch snapshot from THIS map, so the snapshot's outer shard is
    // non-zero while the logical (362) shard stays at the baseline 0.
    let outer_nh = IpAddr::V6("2001:559:8585:80::1".parse().unwrap());
    let outer_if = 12_i32;
    let logical_if = 362_i32;
    let neighbors = Arc::new(ShardedNeighborMap::new());
    neighbors.insert_if_changed((outer_if, outer_nh), NeighborEntry { mac: [0xaa; 6] });
    neighbors.insert_if_changed((outer_if, outer_nh), NeighborEntry { mac: [0xbb; 6] });

    // Packet 1 (SYN): the #10270 fail-closed gate admits only SYN on a session
    // miss. PBR steers it into sfmix.inet.0 -> tunnel endpoint 1
    // (ForwardCandidate — same 5-tuple route/policy as the ACK seed below, so
    // the disposition is identical), which the poll installs WITHOUT seeding
    // (#2363). Epochs are read AFTER this SYN (below), so the pins cannot hide
    // a SYN-side neighbor-map disturbance behind a stale pre-read.
    let syn = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 100),
        Ipv4Addr::new(10, 255, 192, 41),
        12345,
        443,
        TCP_FLAG_SYN,
        crate::afxdp::tests_support::TEST_RETH1_PARENT_MAC,
    );
    let syn_meta = txn_meta_v4(5, TCP_FLAG_SYN, syn.len() as u16);
    let (_syn_batch, syn_dbg) = txn_run_descriptor_with_neighbors(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &syn,
        syn_meta,
        &neighbors,
    );
    assert_eq!(
        syn_dbg.tx, 1,
        "the SYN must forward through the GRE-transit path (ForwardCandidate), \
         proving it takes the same disposition as the ACK seed"
    );
    assert_eq!(
        txn_flow_cache_entries(&binding),
        0,
        "the SYN must install the session but NOT seed the flow cache"
    );

    let outer_epoch = neighbors.mac_change_epoch_for(&(outer_if, outer_nh));
    let logical_epoch = neighbors.mac_change_epoch_for(&(logical_if, outer_nh));
    // Preconditions: the outer bump advanced the outer shard's epoch, and the
    // outer and logical ifindexes hash to DIFFERENT shards for this next-hop
    // (else the test cannot distinguish the outer key from the logical key).
    assert_ne!(
        outer_epoch, logical_epoch,
        "test precondition: the outer-neighbor bump must advance the OUTER shard's \
         epoch above the untouched logical (362) shard's epoch"
    );
    assert_ne!(
        ShardedNeighborMap::shard_index(&(outer_if, outer_nh)),
        ShardedNeighborMap::shard_index(&(logical_if, outer_nh)),
        "test precondition: the outer (12) and logical (362) ifindexes must hash to \
         DIFFERENT shards for this next-hop"
    );

    // Packet 2 (first ACK = ESTABLISHED, cache-eligible), same 5-tuple,
    // ingressing the LAN (ifindex 5), destined into the GRE tunnel's connected
    // /30 (10.255.192.41). PBR steers it into sfmix.inet.0 -> tunnel endpoint 1
    // (ForwardCandidate; the outer neighbor resolves from the static
    // NeighborSnapshot), which the poll seeds into the flow cache (the SYN
    // already installed the session).
    let frame = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 100),
        Ipv4Addr::new(10, 255, 192, 41),
        12345,
        443,
        0x10_u8,
        crate::afxdp::tests_support::TEST_RETH1_PARENT_MAC,
    );
    let meta = txn_meta_v4(5, 0x10_u8, frame.len() as u16);
    assert!(
        crate::afxdp::forwarding::ingress_destination_mac_accepted(
            &forwarding,
            meta.ingress_ifindex as i32,
            meta.ingress_vlan_id,
            &frame,
        ),
        "fixture MAC must match native-GRE PBR LAN ingress interface"
    );
    let (_batch, dbg) = txn_run_descriptor_with_neighbors(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame,
        meta,
        &neighbors,
    );
    assert_eq!(
        dbg.tx, 1,
        "the GRE transit forward must forward its trigger packet"
    );
    assert_eq!(
        txn_flow_cache_entries(&binding),
        1,
        "the first ACK must seed exactly one flow-cache entry"
    );

    let entry = binding
        .flow
        .flow_cache
        .entries
        .iter()
        .flatten()
        .next()
        .expect("the tunnel forward seeded a flow-cache entry");
    // The seeded entry is the tunnel forward (logical egress 362, endpoint 1),
    // resolving the outer transport next-hop.
    assert_eq!(entry.decision.resolution.tunnel_endpoint_id, 1);
    assert_eq!(entry.decision.resolution.egress_ifindex, logical_if);
    assert_eq!(entry.decision.resolution.next_hop, Some(outer_nh));

    // PRIMARY (site-2 isolation): the poll_descriptor pre-resolve snapshot stamped
    // the OUTER neighbor shard's epoch, NOT the logical tunnel shard's epoch.
    // Reverting site (2) to `decision.resolution.egress_ifindex` snapshots the
    // logical (362) shard (epoch 0) and this assert fails — independently of the
    // `neighbor_shard` STAMP (site 1), which this does not touch.
    assert_eq!(
        entry.neighbor_mac_epoch, outer_epoch,
        "the poll_descriptor pre-resolve snapshot MUST stamp the OUTER transport \
         neighbor's shard epoch (ifindex {outer_if}); keying the snapshot on the \
         logical tunnel egress ifindex (362) stamps the wrong shard's epoch and \
         spuriously evicts the tunnel flow on every hit (#6075 / #5147 site 2)"
    );
    assert_ne!(
        entry.neighbor_mac_epoch, logical_epoch,
        "the stamped epoch must NOT be the logical tunnel shard's (362) epoch"
    );

    // BEHAVIORAL: because the stamped epoch matches the live OUTER shard epoch,
    // the freshly-seeded entry is NOT spuriously MAC-stale. Reverting site (2)
    // stamps the logical epoch (0) while `neighbor_shard` (site 1) still reads the
    // live OUTER shard epoch (non-zero) -> a spurious eviction on the next hit.
    assert!(
        !entry.neighbor_mac_epoch_stale(&neighbors),
        "a tunnel flow seeded from the correct OUTER-neighbor snapshot must not be \
         spuriously stale against the same map"
    );
}

/// A real RTM_DELNEIGH for the cached ECMP member must invalidate the
/// forwarding descriptor so the next packet selects the live alternate (#11375).
#[test]
fn txn_flow_cache_delneigh_resolves_live_ecmp_alternate_11375() {
    use crate::afxdp::sharded_neighbor::ShardedNeighborMap;
    use crate::afxdp::types::NeighborEntry;

    let hop_a = IpAddr::V4(Ipv4Addr::new(172, 16, 80, 1));
    let hop_b = IpAddr::V4(Ipv4Addr::new(172, 16, 80, 2));
    let mut snapshot = nat_snapshot();
    snapshot.routes[0].next_hops = vec![
        "172.16.80.1@reth0.80".to_string(),
        "172.16.80.2@reth0.80".to_string(),
    ];
    snapshot.neighbors.clear();
    let forwarding = build_forwarding_state(&snapshot);
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();

    let neighbors = Arc::new(ShardedNeighborMap::new());
    let mac_a = [0xaa; 6];
    let mac_b = [0xbb; 6];
    neighbors.insert_if_changed((12, hop_a), NeighborEntry { mac: mac_a });
    neighbors.insert_if_changed((12, hop_b), NeighborEntry { mac: mac_b });

    let syn = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(8, 8, 8, 8),
        12345,
        443,
        TCP_FLAG_SYN,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let syn_meta = txn_meta_v4(24, TCP_FLAG_SYN, syn.len() as u16);
    let (_, syn_dbg) = txn_run_descriptor_with_neighbors(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &syn,
        syn_meta,
        &neighbors,
    );
    assert_eq!(syn_dbg.tx, 1, "the SYN must install and forward the flow");
    assert_eq!(
        txn_flow_cache_entries(&binding),
        0,
        "the SYN is not cache-eligible"
    );

    let ack = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(8, 8, 8, 8),
        12345,
        443,
        0x10,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let ack_meta = txn_meta_v4(24, 0x10, ack.len() as u16);
    let (_, ack_dbg) = txn_run_descriptor_with_neighbors(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &ack,
        ack_meta,
        &neighbors,
    );
    assert_eq!(ack_dbg.tx, 1, "the first ACK must forward");
    assert_eq!(
        txn_flow_cache_entries(&binding),
        1,
        "the ACK seeds the cache"
    );

    let cached_member = binding
        .flow
        .flow_cache
        .entries
        .iter()
        .flatten()
        .next()
        .expect("the ACK must cache its ECMP decision")
        .decision
        .resolution
        .next_hop
        .expect("the cached decision must have a next hop");
    let live_alternate = if cached_member == hop_a {
        hop_b
    } else {
        assert_eq!(cached_member, hop_b, "ECMP must select one fixture member");
        hop_a
    };
    let live_alternate_mac = if live_alternate == hop_a {
        mac_a
    } else {
        mac_b
    };
    let removed_ip = match cached_member {
        IpAddr::V4(ip) => ip,
        IpAddr::V6(_) => panic!("the fixture route is IPv4"),
    };

    let mut delneigh_body = vec![0u8; 20];
    delneigh_body[0] = libc::AF_INET as u8;
    delneigh_body[4..8].copy_from_slice(&12_i32.to_ne_bytes());
    delneigh_body[12..14].copy_from_slice(&8_u16.to_ne_bytes());
    delneigh_body[14..16].copy_from_slice(&1_u16.to_ne_bytes());
    delneigh_body[16..20].copy_from_slice(&removed_ip.octets());
    let monitored = FastSet::from_iter([12]);
    assert_eq!(
        crate::afxdp::neighbor::parse_neighbor_msg(29, &delneigh_body, &monitored, &neighbors,),
        crate::afxdp::neighbor::NeighborMsgEffect::Removed,
        "RTM_DELNEIGH must remove the cached ECMP member"
    );
    assert!(
        neighbors.get(&(12, cached_member)).is_none(),
        "the removed member must no longer be live"
    );

    let (_, next_dbg) = txn_run_descriptor_with_neighbors(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &ack,
        ack_meta,
        &neighbors,
    );
    assert_eq!(
        next_dbg.tx, 1,
        "the next packet must forward through the alternate"
    );
    let refreshed = binding
        .flow
        .flow_cache
        .entries
        .iter()
        .flatten()
        .next()
        .expect("the re-resolved packet must seed the flow cache");
    assert_eq!(
        refreshed.decision.resolution.next_hop,
        Some(live_alternate),
        "the next packet must not retain the deleted ECMP member"
    );
    assert_eq!(
        refreshed.decision.resolution.neighbor_mac,
        Some(live_alternate_mac),
        "the new cached descriptor must carry the live alternate's MAC"
    );
}

// I6: a MissingNeighborSeed install refused at cap must NOT buffer the
// frame for neighbor-resolution replay (the replay would forward on the
// rolled-back SNAT tuple with no session). Below cap the seed installs
// and the frame buffers as before.
#[test]
fn txn_refused_seed_recycles_instead_of_buffering() {
    let mut snapshot = nat_snapshot();
    // Remove the gateway neighbor: 8.8.8.8 routes via 172.16.80.1 whose
    // MAC is now unknown -> MissingNeighbor seed path.
    snapshot.neighbors.clear();
    let forwarding = build_forwarding_state(&snapshot);
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();
    sessions.set_max_sessions_for_test(0);

    let frame = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(8, 8, 8, 8),
        12345,
        443,
        TCP_FLAG_SYN,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let meta = txn_meta_v4(24, TCP_FLAG_SYN, frame.len() as u16);
    txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame,
        meta,
        true,
    );
    assert_eq!(sessions.len(), 0, "seed install refused at cap");
    assert!(
        binding.pending_neigh.is_empty(),
        "a refused seed's frame must be recycled, not buffered for replay"
    );

    // Below cap: the seed installs and the representative frame buffers.
    sessions.set_max_sessions_for_test(16);
    let meta2 = txn_meta_v4(24, TCP_FLAG_SYN, frame.len() as u16);
    txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame,
        meta2,
        true,
    );
    assert_eq!(sessions.len(), 1, "seed installs below cap");
    assert_eq!(
        binding.pending_neigh.len(),
        1,
        "below cap the representative frame buffers as before"
    );
}

/// #6432 recycle-exactly-once pin for the MissingNeighbor arm — the pilot
/// conversion of the arm's five hand-maintained
/// `scratch_recycle.push + continue` pairs onto the
/// `poll_stages::StageOutcome` ownership enum (one outcome per terminal
/// path, one push + continue at the consumer). Every terminal path of the
/// arm must account for the trigger frame EXACTLY ONCE: a leak (never
/// recycled, never buffered) strands the UMEM frame forever, and a
/// double-push hands the same addr back to the fill ring twice (UMEM
/// aliasing — the #2208/#4041 class). Invariant pin: it also passes on
/// the pre-refactor code — the refactor must leave it green.
#[test]
fn missing_neighbor_recycle_exactly_once_pin() {
    // txn_run_descriptor* parks the frame at this UMEM offset, so the
    // descriptor addr is known.
    let frame_offset = 128u64;

    // ── Phase 1: permitted + unresolved → the arm BUFFERS the frame
    // (Continue outcome, recycle_now = false). scratch_recycle stays
    // empty; pending_neigh takes ownership of the addr exactly once.
    let mut snapshot = nat_snapshot();
    snapshot.neighbors.clear();
    let forwarding = build_forwarding_state(&snapshot);
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();

    let frame = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(8, 8, 8, 8),
        12345,
        443,
        TCP_FLAG_SYN,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let meta = txn_meta_v4(24, TCP_FLAG_SYN, frame.len() as u16);
    let (_batch, dbg) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame,
        meta,
        true,
    );
    assert!(
        dbg.missing_neigh >= 1,
        "phase 1 must take the MissingNeighbor arm"
    );
    assert_eq!(sessions.len(), 1, "permitted flow seeds a session");
    assert!(
        binding.scratch.scratch_recycle.is_empty(),
        "a buffered frame must NOT also be recycled (double-push once the \
         fill ring hands the addr out again)"
    );
    assert_eq!(binding.pending_neigh.len(), 1);
    assert_eq!(
        binding.pending_neigh.values().next().unwrap().addr,
        frame_offset,
        "pending_neigh owns the trigger frame's addr exactly once"
    );

    // ── Phase 2: a NEW flow (different 5-tuple) to the SAME unresolved
    // next-hop is a duplicate-hop drop (Continue outcome, recycle_now
    // stays true): the seed installs, but the frame is NOT buffered and
    // the finalizer recycles it EXACTLY ONCE.
    let frame2 = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(8, 8, 8, 8),
        12346,
        444,
        TCP_FLAG_SYN,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let meta2 = txn_meta_v4(24, TCP_FLAG_SYN, frame2.len() as u16);
    let (_batch2, dbg2) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame2,
        meta2,
        true,
    );
    assert!(
        dbg2.missing_neigh >= 1,
        "phase 2 must re-enter the MissingNeighbor arm"
    );
    assert_eq!(
        binding.pending_neigh.len(),
        1,
        "buffer holds only the first hop representative"
    );
    assert_eq!(
        binding
            .scratch
            .scratch_recycle
            .iter()
            .filter(|&&a| a == frame_offset)
            .count(),
        1,
        "duplicate-hop frame recycled exactly once (no leak, no double-push)"
    );
    assert_eq!(
        binding.live.slow_path_drops.load(Ordering::Relaxed),
        0,
        "duplicate-hop frame must not be copied to slow path with an \
         untranslated source"
    );

    // ── Phase 3: policy-DENY inside the arm → the RecycleAndContinue
    // outcome; the frame is recycled EXACTLY ONCE by the single consumer,
    // nothing seeds, nothing buffers.
    let mut deny_snapshot = nat_snapshot();
    deny_snapshot.neighbors.clear();
    deny_snapshot.policies.clear(); // default_policy = deny
    let deny_forwarding = build_forwarding_state(&deny_snapshot);
    let mut deny_binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    deny_binding.interface = Arc::<str>::from("reth1.0");
    let mut deny_sessions = SessionTable::new();
    let meta3 = txn_meta_v4(24, TCP_FLAG_SYN, frame.len() as u16);
    let (_batch3, dbg3) = txn_run_descriptor_checked(
        &mut deny_binding,
        &mut deny_sessions,
        &deny_forwarding,
        &ha_state,
        &frame,
        meta3,
        true,
    );
    assert!(
        dbg3.missing_neigh >= 1,
        "phase 3 must take the MissingNeighbor arm"
    );
    assert!(
        dbg3.policy_deny >= 1,
        "default-deny must fire in the arm's #1913 policy gate"
    );
    assert_eq!(
        deny_binding
            .scratch
            .scratch_recycle
            .iter()
            .filter(|&&a| a == frame_offset)
            .count(),
        1,
        "denied frame recycled exactly once via the arm's single outcome consumer"
    );
    assert!(
        deny_binding.pending_neigh.is_empty(),
        "a denied flow never buffers"
    );
    assert_eq!(deny_sessions.len(), 0, "a denied flow seeds no session");
}

// ---------------------------------------------------------------------
// #6837: a portless protocol takes the FLOWLESS arm and installs no degenerate
// session. This pins reachability only on a NO-NAT snapshot: #10679 deliberately
// drops flowless packets when their L3 identity requires ordinary same-family
// NAT, because they have no translation decision to carry to TX.
//
// PAIRED: the TCP leg proves this fixture reaches session install at all — a
// GRE/ESP leg reporting 0 sessions proves nothing by itself. The new #10679
// cells pair the NAT'd drop with this plain-forward case.
// ---------------------------------------------------------------------
fn run_6837_descriptor(
    snapshot: &ConfigSnapshot,
    protocol: u8,
    sport: u16,
    dport: u16,
    flags: u8,
) -> (
    BatchCounters,
    DebugPollCounters,
    usize,
    bool,
    usize,
    usize,
    usize,
) {
    let forwarding = build_forwarding_state(snapshot);
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();
    sessions.set_max_sessions_for_test(64);

    let src = Ipv4Addr::new(10, 0, 61, 102);
    let dst = Ipv4Addr::new(8, 8, 8, 8);
    let frame = if protocol == PROTO_TCP {
        build_txn_tcp_syn_frame_v4(
            src,
            dst,
            sport,
            dport,
            flags,
            crate::afxdp::tests_support::TEST_LAN_MAC,
        )
    } else if protocol == PROTO_UDP {
        build_udp_frame_v4_full(crate::afxdp::tests_support::TEST_LAN_MAC, src, dst, 64)
    } else {
        let mut frame = Vec::new();
        write_eth_header(
            &mut frame,
            [0x02, 0xbf, 0x72, 0x01, 0x00, 0x01],
            [0xba, 0x86, 0xe9, 0xf6, 0x4b, 0xd5],
            0,
            0x0800,
        );
        let s = src.octets();
        let d = dst.octets();
        frame.extend_from_slice(&[
            0x45, 0x00, 0x00, 0x28, 0x00, 0x01, 0x00, 0x00, 64, protocol, 0x00, 0x00, s[0], s[1],
            s[2], s[3], d[0], d[1], d[2], d[3],
        ]);
        let ip_sum = checksum16(&frame[14..34]);
        frame[24] = (ip_sum >> 8) as u8;
        frame[25] = (ip_sum & 0xff) as u8;
        frame.extend_from_slice(&[0u8; 20]);
        frame
    };

    let mut meta = txn_meta_v4(24, flags, frame.len() as u16);
    meta.protocol = protocol;
    meta.tcp_flags = flags;
    // The addresses matter: `metadata_tuple_complete` returns false for an
    // unspecified address BEFORE it reaches the protocol match, so a fixture
    // that leaves them zero exercises the early return and never reaches the
    // rule under test. (An abandoned probe for this issue did exactly that and
    // reported "GRE seeds no session" against UNFIXED code.)
    let mut sa = [0u8; 16];
    sa[..4].copy_from_slice(&src.octets());
    let mut da = [0u8; 16];
    da[..4].copy_from_slice(&dst.octets());
    meta.flow_src_addr = sa;
    meta.flow_dst_addr = da;
    meta.flow_src_port = sport;
    meta.flow_dst_port = dport;

    assert!(
        crate::afxdp::forwarding::ingress_destination_mac_accepted(
            &forwarding,
            meta.ingress_ifindex as i32,
            meta.ingress_vlan_id,
            &frame,
        ),
        "fixture destination MAC must be accepted on ingress {}",
        meta.ingress_ifindex,
    );
    let flow_backed = crate::afxdp::frame::parse_session_flow_from_bytes(&frame, meta).is_some();
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let reinjector = Arc::new(crate::slowpath::SlowPathReinjector::new_without_worker(
        1500,
    ));
    let (batch, dbg) = txn_run_descriptor_inner_with_slow_path(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame,
        meta,
        &local_tunnel_deliveries,
        &shared_sessions,
        None,
        Some(&reinjector),
    );
    (
        batch,
        dbg,
        sessions.len(),
        flow_backed,
        binding.pending_neigh.len(),
        txn_flow_cache_entries(&binding),
        reinjector.test_enqueued_delegated().len(),
    )
}

fn flowless_gre_ipv4_frame(dst: Ipv4Addr) -> (Vec<u8>, UserspaceDpMeta) {
    let src = Ipv4Addr::new(10, 0, 61, 102);
    let mut frame = Vec::with_capacity(54);
    write_eth_header(
        &mut frame,
        [0x02, 0xbf, 0x72, 0x01, 0x00, 0x01],
        [0xba, 0x86, 0xe9, 0xf6, 0x4b, 0xd5],
        0,
        0x0800,
    );
    frame.extend_from_slice(&[
        0x45,
        0x00,
        0x00,
        0x28,
        0x00,
        0x01,
        0x00,
        0x00,
        64,
        crate::ip_proto::PROTO_GRE,
        0x00,
        0x00,
    ]);
    frame.extend_from_slice(&src.octets());
    frame.extend_from_slice(&dst.octets());
    let ip_sum = checksum16(&frame[14..34]);
    frame[24] = (ip_sum >> 8) as u8;
    frame[25] = (ip_sum & 0xff) as u8;
    frame.extend_from_slice(&[0u8; 20]);

    let mut meta = txn_meta_v4(24, 0, frame.len() as u16);
    meta.protocol = crate::ip_proto::PROTO_GRE;
    meta.flow_src_addr[..4].copy_from_slice(&src.octets());
    meta.flow_dst_addr[..4].copy_from_slice(&dst.octets());
    (frame, meta)
}

fn flowless_non_first_fragment_ipv4_frame(dst: Ipv4Addr) -> (Vec<u8>, UserspaceDpMeta) {
    let (mut frame, mut meta) = flowless_gre_ipv4_frame(dst);
    frame[20] = 0x20;
    frame[21] = 0x01;
    frame[24] = 0;
    frame[25] = 0;
    let ip_sum = checksum16(&frame[14..34]);
    frame[24] = (ip_sum >> 8) as u8;
    frame[25] = (ip_sum & 0xff) as u8;
    meta.protocol = crate::session::SHIM_PROTO_FRAGMENT_NO_L4;
    meta.l4_offset = 34;
    meta.payload_offset = 34;
    (frame, meta)
}
fn flowless_ipv4_protocol_frame(
    dst: Ipv4Addr,
    protocol: u8,
    first_payload_byte: u8,
) -> (Vec<u8>, UserspaceDpMeta) {
    let (mut frame, mut meta) = flowless_gre_ipv4_frame(dst);
    frame[23] = protocol;
    frame[24] = 0;
    frame[25] = 0;
    let ip_sum = checksum16(&frame[14..34]);
    frame[24] = (ip_sum >> 8) as u8;
    frame[25] = (ip_sum & 0xff) as u8;
    frame[34] = first_payload_byte;
    meta.protocol = protocol;
    (frame, meta)
}

fn flowless_ipv6_protocol_frame(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    protocol: u8,
) -> (Vec<u8>, UserspaceDpMeta) {
    let (mut frame, mut meta) = flowless_gre_ipv6_frame(src, dst);
    frame[20] = protocol;
    meta.protocol = protocol;
    (frame, meta)
}

fn flowless_non_first_fragment_ipv6_frame(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    fragment_next_header: u8,
) -> (Vec<u8>, UserspaceDpMeta) {
    let (mut frame, _) = flowless_gre_ipv6_frame(src, dst);
    frame[18] = 0;
    frame[19] = 28;
    frame[20] = 44; // IPv6 Fragment header
    frame[54..62].copy_from_slice(&[fragment_next_header, 0, 0, 8, 0, 0, 0, 1]);
    frame.extend_from_slice(&[0; 8]);

    let mut meta = txn_meta_v6(24, frame.len());
    meta.protocol = crate::session::SHIM_PROTO_FRAGMENT_NO_L4;
    meta.l4_offset = 62;
    meta.payload_offset = 62;
    meta.flow_src_addr = src.octets();
    meta.flow_dst_addr = dst.octets();
    (frame, meta)
}

fn flowless_gre_ipv6_frame(src: Ipv6Addr, dst: Ipv6Addr) -> (Vec<u8>, UserspaceDpMeta) {
    let mut frame = Vec::with_capacity(74);
    write_eth_header(
        &mut frame,
        [0x02, 0xbf, 0x72, 0x01, 0x00, 0x01],
        [0xba, 0x86, 0xe9, 0xf6, 0x4b, 0xd5],
        0,
        0x86dd,
    );
    frame.extend_from_slice(&[
        0x60,
        0x00,
        0x00,
        0x00,
        0x00,
        0x14,
        crate::ip_proto::PROTO_GRE,
        64,
    ]);
    frame.extend_from_slice(&src.octets());
    frame.extend_from_slice(&dst.octets());
    frame.extend_from_slice(&[0u8; 20]);

    let mut meta = txn_meta_v6(24, frame.len());
    meta.protocol = crate::ip_proto::PROTO_GRE;
    meta.l4_offset = 54;
    meta.payload_offset = 54;
    meta.flow_src_addr = src.octets();
    meta.flow_dst_addr = dst.octets();
    (frame, meta)
}

fn run_flowless_nat_frame(
    snapshot: &ConfigSnapshot,
    frame: &[u8],
    meta: UserspaceDpMeta,
) -> (
    BatchCounters,
    DebugPollCounters,
    usize,
    bool,
    Option<(crate::nat::NatDecision, Vec<u8>)>,
    usize,
    usize,
) {
    let forwarding = build_forwarding_state(snapshot);
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, meta.ingress_ifindex as i32, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();
    sessions.set_max_sessions_for_test(64);
    assert!(
        crate::afxdp::forwarding::ingress_destination_mac_accepted(
            &forwarding,
            meta.ingress_ifindex as i32,
            meta.ingress_vlan_id,
            frame,
        ),
        "fixture destination MAC must be accepted on ingress {}",
        meta.ingress_ifindex,
    );
    let flow_backed = crate::afxdp::frame::parse_session_flow_from_bytes(frame, meta).is_some();
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let reinjector = Arc::new(crate::slowpath::SlowPathReinjector::new_without_worker(
        1500,
    ));
    let (batch, dbg) = txn_run_descriptor_inner_with_slow_path(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        frame,
        meta,
        &local_tunnel_deliveries,
        &shared_sessions,
        None,
        Some(&reinjector),
    );
    let decision = binding
        .scratch
        .scratch_forwards
        .first()
        .map(|request| request.decision);
    let non_first = crate::afxdp::frame::frame_is_non_first_fragment(frame, meta);
    let forwarded = decision.map(|decision| {
        let area = binding.umem.area();
        let rewritten = crate::afxdp::frame::rewrite_forwarded_frame_in_place(
            area,
            crate::afxdp::XdpDesc {
                addr: 128,
                len: frame.len() as u32,
                options: 0,
            },
            meta,
            &decision,
            non_first,
            None,
            0,
        )
        .expect("production flowless TX rewrite must succeed");
        let out = area
            .slice(rewritten.offset as usize, rewritten.len as usize)
            .expect("rewritten flowless frame");
        (decision.nat, out.to_vec())
    });
    (
        batch,
        dbg,
        sessions.len(),
        flow_backed,
        forwarded,
        reinjector.test_enqueued_delegated().len(),
        binding.pending_neigh.len(),
    )
}

/// #12905 cold-path harness: like `run_flowless_nat_frame`, but observes the
/// MISSING-NEIGHBOR park (the buffered decision's NAT, which the retry TX
/// applies) and the captured slow-path reinject bytes (which
/// `extract_l3_packet_with_nat` already rewrote), instead of the immediate
/// forward the warm fixture produces.
#[expect(clippy::type_complexity, reason = "#17200: wide test fixture type; census in docs/log/17200.md")]
fn run_flowless_nat_frame_cold(
    snapshot: &ConfigSnapshot,
    frame: &[u8],
    meta: UserspaceDpMeta,
) -> (
    BatchCounters,
    DebugPollCounters,
    usize,
    Option<crate::nat::NatDecision>,
    Vec<(bool, Vec<u8>)>,
) {
    let forwarding = build_forwarding_state(snapshot);
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, meta.ingress_ifindex as i32, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();
    sessions.set_max_sessions_for_test(64);
    assert!(
        crate::afxdp::forwarding::ingress_destination_mac_accepted(
            &forwarding,
            meta.ingress_ifindex as i32,
            meta.ingress_vlan_id,
            frame,
        ),
        "fixture destination MAC must be accepted on ingress {}",
        meta.ingress_ifindex,
    );
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let reinjector = Arc::new(crate::slowpath::SlowPathReinjector::new_without_worker(
        1500,
    ));
    reinjector.enable_test_packet_capture();
    let (batch, dbg) = txn_run_descriptor_inner_with_slow_path(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        frame,
        meta,
        &local_tunnel_deliveries,
        &shared_sessions,
        None,
        Some(&reinjector),
    );
    let parked_nat = binding
        .pending_neigh
        .values()
        .next()
        .map(|parked| parked.decision.nat);
    (
        batch,
        dbg,
        sessions.len(),
        parked_nat,
        reinjector.test_enqueued_packets(),
    )
}

fn flowless_nat_descriptor(
    snapshot: &ConfigSnapshot,
    dst: Ipv4Addr,
) -> (
    BatchCounters,
    DebugPollCounters,
    usize,
    bool,
    Option<(crate::nat::NatDecision, Vec<u8>)>,
    usize,
    usize,
) {
    let (frame, meta) = flowless_gre_ipv4_frame(dst);
    run_flowless_nat_frame(snapshot, &frame, meta)
}

fn flowless_dnat_snapshot(policy_destination: &str) -> ConfigSnapshot {
    let mut snapshot = nat_snapshot();
    snapshot.routes.retain(|route| {
        !(route.family == "inet" && route.destination == "0.0.0.0/0")
            && !(route.family == "inet6" && route.destination == "::/0")
    });
    snapshot.routes.extend([
        RouteSnapshot {
            reject: false,
            cluster_terminal: false,
            table: "inet.0".to_string(),
        family: "inet".to_string(),
        destination: "172.16.80.100/32".to_string(),
        next_hop_weights: vec![],
        next_hops: vec!["172.16.80.1@reth0.80".to_string()],
        discard: false,
        next_table: String::new(),
        preference: 0,
        rule_priority: 0,
            mtu: 0,
            next_table_route: false,
        },
        RouteSnapshot {
            reject: false,
            cluster_terminal: false,
            table: "inet6.0".to_string(),
        family: "inet6".to_string(),
        destination: "fd00:100::/48".to_string(),
        next_hop_weights: vec![],
        next_hops: vec!["2001:559:8585:80::1@reth0.80".to_string()],
        discard: false,
        next_table: String::new(),
        preference: 0,
        rule_priority: 0,
            mtu: 0,
            next_table_route: false,
        },
    ]);
    snapshot.source_nat_rules.clear();
    snapshot.destination_nat_rules = vec![DestinationNATRuleSnapshot {
        name: "flowless-gre-vip".to_string(),
        from_zone: "lan".to_string(),
        destination_address: "198.51.100.10".to_string(),
        pool_address: "172.16.80.100".to_string(),
        ..Default::default()
    }];
    snapshot.default_policy = "deny".to_string();
    snapshot.policies = vec![PolicyRuleSnapshot {
        name: "permit-flowless-gre".to_string(),
        from_zone: "lan".to_string(),
        to_zone: "wan".to_string(),
        source_addresses: vec!["any".to_string()],
        destination_addresses: vec![policy_destination.to_string()],
        applications: vec!["flowless-gre-only".to_string()],
        application_terms: vec![crate::PolicyApplicationSnapshot {
            name: "flowless-gre-only".to_string(),
            protocol: "gre".to_string(),
            ..Default::default()
        }],
        action: "permit".to_string(),
        ..Default::default()
    }];
    snapshot
}

#[test]
fn flowless_gre_dnat_vip_forwards_translated_with_protocol_permit_11435() {
    let vip = Ipv4Addr::new(198, 51, 100, 10);
    let internal = Ipv4Addr::new(172, 16, 80, 100);
    let snapshot = flowless_dnat_snapshot("any");

    let (batch, dbg, sessions, flow_backed, forwarded, _, _) =
        flowless_nat_descriptor(&snapshot, vip);
    assert!(!flow_backed, "GRE must exercise the flowless path");
    assert_eq!(
        dbg.tx, 1,
        "protocol-only GRE permit must forward the VIP packet"
    );
    assert_eq!(batch.nat_flowless_untranslated_dropped, 0);
    assert_eq!(sessions, 0, "flowless GRE must not install a session");
    let (nat, wire) = forwarded.expect("permitted flowless GRE must queue a forward");
    assert_eq!(nat.rewrite_dst, Some(IpAddr::V4(internal)));
    assert_eq!(
        &wire[34..38],
        &internal.octets(),
        "TX must rewrite the VIP destination after adding the egress VLAN tag"
    );
}

#[test]
fn flowless_gre_static_dnat_vip_forwards_translated_11435() {
    let vip = Ipv4Addr::new(198, 51, 100, 10);
    let internal = Ipv4Addr::new(172, 16, 80, 100);
    let mut snapshot = flowless_dnat_snapshot("any");
    snapshot.destination_nat_rules.clear();
    snapshot.static_nat_rules = vec![StaticNATRuleSnapshot {
        source_addresses: Vec::new(),
        counter_id: 0,
        name: "flowless-static-dnat".to_string(),
        from_zone: "lan".to_string(),
        from_interface: String::new(),
        from_routing_instance: String::new(),
        external_ip: vip.to_string(),
        internal_ip: internal.to_string(),
        match_destination_port: 0,
        mapped_port: 0,
        ..Default::default()
    }];

    let (batch, dbg, sessions, flow_backed, forwarded, _, _) =
        flowless_nat_descriptor(&snapshot, vip);
    assert!(!flow_backed, "GRE must exercise the flowless path");
    assert_eq!(
        dbg.tx, 1,
        "address-only static DNAT must route the translated VIP"
    );
    assert_eq!(batch.nat_flowless_untranslated_dropped, 0);
    assert_eq!(sessions, 0);
    let (nat, wire) = forwarded.expect("translated static-DNAT GRE must queue a forward");
    assert_eq!(nat.rewrite_dst, Some(IpAddr::V4(internal)));
    assert_eq!(&wire[34..38], &internal.octets());
}

#[test]
fn flowless_gre_dnat_policy_matches_post_translation_destination_11435() {
    let vip = Ipv4Addr::new(198, 51, 100, 10);
    let internal = Ipv4Addr::new(172, 16, 80, 100);
    let snapshot = flowless_dnat_snapshot("172.16.80.100/32");

    let (batch, dbg, sessions, flow_backed, forwarded, _, _) =
        flowless_nat_descriptor(&snapshot, vip);
    assert!(!flow_backed, "GRE must exercise the flowless path");
    assert_eq!(
        dbg.tx, 1,
        "protocol-only GRE permit for the translated host must be evaluated post-DNAT"
    );
    assert_eq!(dbg.policy_deny, 0);
    assert_eq!(batch.nat_flowless_untranslated_dropped, 0);
    assert_eq!(sessions, 0);
    let (nat, wire) = forwarded.expect("post-DNAT policy permit must queue a forward");
    assert_eq!(nat.rewrite_dst, Some(IpAddr::V4(internal)));
    assert_eq!(&wire[34..38], &internal.octets());
}

#[test]
fn flowless_non_first_fragment_dnat_vip_forwards_translated_11435() {
    let vip = Ipv4Addr::new(198, 51, 100, 10);
    let internal = Ipv4Addr::new(172, 16, 80, 100);
    let mut snapshot = flowless_dnat_snapshot("any");
    let base = nat_snapshot();
    snapshot.default_policy = base.default_policy;
    snapshot.policies = base.policies;
    let (frame, meta) = flowless_non_first_fragment_ipv4_frame(vip);

    assert!(
        crate::afxdp::frame::frame_is_non_first_fragment(&frame, meta),
        "fixture must exercise a real non-first fragment"
    );
    let (batch, dbg, sessions, flow_backed, forwarded, _, _) =
        run_flowless_nat_frame(&snapshot, &frame, meta);
    assert!(!flow_backed, "non-first fragment must remain flowless");
    assert_eq!(dbg.tx, 1, "address-only DNAT must translate the fragment");
    assert_eq!(batch.nat_frag_untranslated_dropped, 0);
    assert_eq!(batch.nat_flowless_untranslated_dropped, 0);
    assert_eq!(sessions, 0);
    let (nat, wire) = forwarded.expect("translated fragment must queue a forward");
    assert_eq!(nat.rewrite_dst, Some(IpAddr::V4(internal)));
    assert_eq!(&wire[34..38], &internal.octets());
}

#[test]
fn flowless_non_first_fragment_dnat_off_precedence_stays_fail_closed_11435() {
    let vip = Ipv4Addr::new(198, 51, 100, 10);
    let mut snapshot = flowless_dnat_snapshot("any");
    snapshot.default_policy = "permit".to_string();
    snapshot.policies.clear();
    snapshot
        .destination_nat_rules
        .push(DestinationNATRuleSnapshot {
            name: "flowless-tcp-443-dnat-off".to_string(),
            from_zone: "lan".to_string(),
            destination_address: vip.to_string(),
            destination_port: 443,
            protocol: "tcp".to_string(),
            off: true,
            ..Default::default()
        });

    let (frame, meta) = flowless_non_first_fragment_ipv4_frame(vip);
    assert!(
        crate::afxdp::frame::frame_is_non_first_fragment(&frame, meta),
        "fixture must exercise a real non-first fragment"
    );

    let (batch, dbg, sessions, flow_backed, forwarded, reinjected, pending) =
        run_flowless_nat_frame(&snapshot, &frame, meta);
    assert!(!flow_backed, "non-first fragment must remain flowless");
    assert_eq!(
        dbg.tx, 0,
        "unknown L4 precedence must not select broad DNAT"
    );
    assert_eq!(
        batch.nat_frag_untranslated_dropped, 1,
        "ambiguous DNAT must fail closed with fragment attribution (rx={}, no_route={}, missing_neighbor={}, policy_deny={}, forward={}, reinjected={})",
        dbg.rx, dbg.no_route, dbg.missing_neigh, dbg.policy_deny, dbg.forward, reinjected
    );
    assert_eq!(
        reinjected, 0,
        "ambiguous flowless fragments must not reach the kernel slow path"
    );
    assert_eq!(sessions, 0);
    assert_eq!(
        pending, 0,
        "a fenced fragment must not enter neighbor retry"
    );

    assert!(
        forwarded.is_none(),
        "ambiguous fragment must not be translated"
    );
}
#[test]
fn flowless_ambiguous_port_dnat_preserves_local_delivery_gates_11435() {
    let local = Ipv4Addr::new(10, 0, 61, 1);
    let mut snapshot = flowless_dnat_snapshot("any");
    snapshot.source_nat_rules.clear();
    snapshot.destination_nat_rules = vec![DestinationNATRuleSnapshot {
        name: "local-port-dnat".to_string(),
        from_zone: "lan".to_string(),
        destination_address: local.to_string(),
        destination_port: 443,
        protocol: "tcp".to_string(),
        pool_address: "172.16.80.100".to_string(),
        ..Default::default()
    }];
    snapshot
        .zones
        .iter_mut()
        .find(|zone| zone.name == "lan")
        .expect("lan zone")
        .host_inbound_system_services = vec!["ssh".to_string()];

    let (mut frame, meta) = flowless_non_first_fragment_ipv4_frame(local);
    frame[23] = crate::ip_proto::PROTO_TCP;
    frame[24] = 0;
    frame[25] = 0;
    let ip_sum = checksum16(&frame[14..34]);
    frame[24] = (ip_sum >> 8) as u8;
    frame[25] = (ip_sum & 0xff) as u8;

    let (batch, dbg, sessions, flow_backed, forwarded, reinjected, pending) =
        run_flowless_nat_frame(&snapshot, &frame, meta);
    assert!(!flow_backed, "a non-first fragment must remain flowless");
    assert_eq!(
        dbg.local, 1,
        "the original local address must reach LocalDelivery"
    );
    assert_eq!(
        dbg.host_inbound_deny, 1,
        "host-inbound admission must still run"
    );
    assert_eq!(dbg.tx, 0, "a denied local fragment must not be transmitted");
    assert_eq!(batch.nat_frag_untranslated_dropped, 0);
    assert_eq!(batch.nat_flowless_untranslated_dropped, 0);
    assert_eq!(sessions, 0);
    assert!(forwarded.is_none());
    assert_eq!(reinjected, 0, "a denied fragment must not reach the host");
    assert_eq!(pending, 0);
}

/// #12905 (D10-03): cold-start LIVENESS for a translated flowless packet.
/// Before #12905, `flowless_base_resolution` returned `None` whenever a
/// destination rewrite was selected and the post-translation lookup landed on
/// NoRoute / MissingNeighbor, so the caller dropped the packet as
/// `nat_flowless_untranslated_dropped` BEFORE zone policy evaluation and
/// neighbor resolution — every flowless static-NAT / DNAT / inbound-NPTv6
/// flow was blackholed at cold start while the untranslated population kept
/// its probe/defer/retry liveness. The rewrite is now carried by the cold
/// dispositions: MissingNeighbor parks the frame in pending_neigh with the
/// translated decision (the retry TX applies it via
/// rewrite_forwarded_frame_in_place) and NoRoute reinjects through
/// extract_l3_packet_with_nat (translation applied before the kernel FIB).
/// Both cells are RED on pre-#12905 master: the park/reinject never happen
/// and the fence counter is 1.
#[test]
fn flowless_static_dnat_cold_missing_neighbor_parks_translated_12905() {
    let vip = Ipv4Addr::new(198, 51, 100, 10);
    let internal = Ipv4Addr::new(172, 16, 80, 100);
    let mut snapshot = flowless_dnat_snapshot("any");
    snapshot.default_policy = "permit".to_string();
    snapshot.policies.clear();
    snapshot.destination_nat_rules.clear();
    snapshot.static_nat_rules = vec![StaticNATRuleSnapshot {
        source_addresses: Vec::new(),
        counter_id: 0,
        name: "flowless-static-dnat-cold".to_string(),
        from_zone: "lan".to_string(),
        from_interface: String::new(),
        from_routing_instance: String::new(),
        external_ip: vip.to_string(),
        internal_ip: internal.to_string(),
        match_destination_port: 0,
        mapped_port: 0,
        ..Default::default()
    }];
    // Cold-start injection: the /32 route to the translated host is valid but
    // its next-hop neighbor is UNRESOLVED.
    snapshot.neighbors.clear();

    let (frame, meta) = flowless_gre_ipv4_frame(vip);
    let (batch, dbg, sessions, parked, reinjected) =
        run_flowless_nat_frame_cold(&snapshot, &frame, meta);
    assert_eq!(
        dbg.missing_neigh, 1,
        "premise: valid route + unresolved next-hop resolves MissingNeighbor"
    );
    assert_eq!(dbg.policy_deny, 0);
    assert_eq!(
        batch.nat_flowless_untranslated_dropped, 0,
        "RED on revert: the translated packet must not be fenced"
    );
    assert_eq!(batch.nat_frag_untranslated_dropped, 0);
    assert_eq!(dbg.tx, 0, "nothing transmits before the neighbor resolves");
    assert_eq!(sessions, 0, "flowless parks without seeding a session");
    assert_eq!(
        reinjected.len(),
        0,
        "the parked representative owns the frame; no untranslated kernel copy"
    );
    let parked = parked.expect("the translated GRE must park for neighbor retry");
    assert_eq!(parked.rewrite_dst, Some(IpAddr::V4(internal)));
    assert!(!parked.nat64);
}

/// #12905: the fragment population of the same defect — a translated
/// non-first fragment parks (attribution stays off the fragment counter) with
/// the rewrite recorded for the retry TX. The retry-time reconstruction in
/// neighbor_dispatch only fires for a DEFAULT decision, so the parked
/// translation is applied exactly once.
#[test]
fn flowless_dnat_fragment_cold_missing_neighbor_parks_translated_12905() {
    let vip = Ipv4Addr::new(198, 51, 100, 10);
    let internal = Ipv4Addr::new(172, 16, 80, 100);
    let mut snapshot = flowless_dnat_snapshot("any");
    snapshot.default_policy = "permit".to_string();
    snapshot.policies.clear();
    snapshot.neighbors.clear();

    let (frame, meta) = flowless_non_first_fragment_ipv4_frame(vip);
    assert!(
        crate::afxdp::frame::frame_is_non_first_fragment(&frame, meta),
        "fixture must exercise a real non-first fragment"
    );
    let (batch, dbg, sessions, parked, reinjected) =
        run_flowless_nat_frame_cold(&snapshot, &frame, meta);
    assert_eq!(dbg.missing_neigh, 1);
    assert_eq!(dbg.policy_deny, 0);
    assert_eq!(batch.nat_frag_untranslated_dropped, 0);
    assert_eq!(batch.nat_flowless_untranslated_dropped, 0);
    assert_eq!(dbg.tx, 0);
    assert_eq!(sessions, 0);
    assert_eq!(reinjected.len(), 0);
    let parked = parked.expect("the translated fragment must park for retry");
    assert_eq!(parked.rewrite_dst, Some(IpAddr::V4(internal)));
}

/// #12905: the inbound-NPTv6 population — a checksum-neutral translated v6
/// GRE parks with the recorded rewrite when the outer next-hop is unresolved.
#[test]
fn flowless_nptv6_cold_missing_neighbor_parks_translated_12905() {
    let src = "2001:db8:200::102".parse::<Ipv6Addr>().unwrap();
    let external = "2001:db8:100:1::99".parse::<Ipv6Addr>().unwrap();
    let mut snapshot = flowless_dnat_snapshot("any");
    snapshot.default_policy = "permit".to_string();
    snapshot.policies.clear();
    snapshot.destination_nat_rules.clear();
    snapshot.nptv6_rules = vec![crate::protocol::Nptv6RuleSnapshot {
        name: "flowless-nptv6-cold".to_string(),
        from_zone: "lan".to_string(),
        internal_prefix: "fd00:100::/48".to_string(),
        external_prefix: "2001:db8:100::/48".to_string(),
        ..Default::default()
    }];
    snapshot.neighbors.clear();

    let (frame, meta) = flowless_gre_ipv6_frame(src, external);
    let (batch, dbg, sessions, parked, reinjected) =
        run_flowless_nat_frame_cold(&snapshot, &frame, meta);
    assert_eq!(dbg.missing_neigh, 1);
    assert_eq!(dbg.policy_deny, 0);
    assert_eq!(batch.nat_flowless_untranslated_dropped, 0);
    assert_eq!(dbg.tx, 0);
    assert_eq!(sessions, 0);
    assert_eq!(reinjected.len(), 0);
    let parked = parked.expect("the translated NPTv6 GRE must park for retry");
    assert!(parked.nptv6);
    let translated = match parked.rewrite_dst {
        Some(IpAddr::V6(dst_v6)) => dst_v6,
        other => panic!("NPTv6 park must record a v6 rewrite, got {other:?}"),
    };
    assert_eq!(
        &translated.octets()[..6],
        &"fd00:100::".parse::<Ipv6Addr>().unwrap().octets()[..6],
        "the parked rewrite must leave the external prefix"
    );
    assert_ne!(translated, external);
}

/// #12905: the NoRoute population — a permitted translated flowless packet
/// whose translated destination has no route ADJUDICATES (zone policy on the
/// computable pair) and then delegates to the kernel FIB with the translation
/// already applied (#7480 doctrine), instead of being fenced.
#[test]
fn flowless_static_dnat_cold_no_route_reinjects_translated_12905() {
    let vip = Ipv4Addr::new(198, 51, 100, 10);
    let unrouted = Ipv4Addr::new(203, 0, 113, 77);
    let mut snapshot = flowless_dnat_snapshot("any");
    snapshot.default_policy = "permit".to_string();
    snapshot.policies.clear();
    snapshot.destination_nat_rules.clear();
    snapshot.static_nat_rules = vec![StaticNATRuleSnapshot {
        source_addresses: Vec::new(),
        counter_id: 0,
        name: "flowless-static-dnat-unrouted".to_string(),
        from_zone: "lan".to_string(),
        from_interface: String::new(),
        from_routing_instance: String::new(),
        external_ip: vip.to_string(),
        internal_ip: unrouted.to_string(),
        match_destination_port: 0,
        mapped_port: 0,
        ..Default::default()
    }];

    let (frame, meta) = flowless_gre_ipv4_frame(vip);
    let (batch, dbg, sessions, parked, reinjected) =
        run_flowless_nat_frame_cold(&snapshot, &frame, meta);
    assert_eq!(
        dbg.no_route, 1,
        "premise: the translated destination has no route"
    );
    assert_eq!(dbg.policy_deny, 0);
    assert_eq!(batch.nat_flowless_untranslated_dropped, 0);
    assert_eq!(dbg.tx, 0);
    assert_eq!(sessions, 0);
    assert!(parked.is_none(), "a route miss has no next-hop to park on");
    assert_eq!(
        reinjected.len(),
        1,
        "RED on revert: the adjudicated permit must keep the kernel delegation"
    );
    let (_, packet) = &reinjected[0];
    assert_eq!(
        &packet[16..20],
        &unrouted.octets(),
        "the reinjected L3 packet must carry the TRANSLATED destination"
    );
    assert_ne!(&packet[16..20], &vip.octets());
}

/// #12905: a DENIED translated NoRoute packet downgrades to PolicyDenied and
/// never reaches the kernel FIB — the #7480 delegation survives only for a
/// policy permit, and the drop is attributed to policy, not the NAT fence.
#[test]
fn flowless_static_dnat_cold_no_route_policy_deny_never_reinjects_12905() {
    let vip = Ipv4Addr::new(198, 51, 100, 10);
    let unrouted = Ipv4Addr::new(203, 0, 113, 77);
    let mut snapshot = flowless_dnat_snapshot("any");
    snapshot.policies.clear();
    snapshot.destination_nat_rules.clear();
    snapshot.static_nat_rules = vec![StaticNATRuleSnapshot {
        source_addresses: Vec::new(),
        counter_id: 0,
        name: "flowless-static-dnat-unrouted-deny".to_string(),
        from_zone: "lan".to_string(),
        from_interface: String::new(),
        from_routing_instance: String::new(),
        external_ip: vip.to_string(),
        internal_ip: unrouted.to_string(),
        match_destination_port: 0,
        mapped_port: 0,
        ..Default::default()
    }];

    let (frame, meta) = flowless_gre_ipv4_frame(vip);
    let (batch, dbg, sessions, parked, reinjected) =
        run_flowless_nat_frame_cold(&snapshot, &frame, meta);
    assert_eq!(dbg.no_route, 1);
    assert_eq!(dbg.policy_deny, 1, "default-deny must adjudicate the miss");
    assert_eq!(batch.nat_flowless_untranslated_dropped, 0);
    assert_eq!(sessions, 0);
    assert!(parked.is_none());
    assert!(
        reinjected.is_empty(),
        "a denied translated NoRoute packet must not reach the kernel"
    );
}

/// #12905: the fail-closed halves stay fail-closed. Zone policy still runs
/// FIRST on the cold arms, on the POST-translation tuple the warm arm matches
/// (#2345 doctrine): a default-deny, or a policy naming only the PRE-NAT VIP,
/// denies the translated flow BEFORE any probe, seed, park, or reinject —
/// counted as a policy deny, never as a NAT fence drop.
#[test]
fn flowless_cold_translated_policy_runs_first_and_stays_fail_closed_12905() {
    let vip = Ipv4Addr::new(198, 51, 100, 10);
    let internal = Ipv4Addr::new(172, 16, 80, 100);
    for (policy_destination, expect_parked) in [
        ("172.16.80.100/32", true),
        ("198.51.100.10/32", false),
        ("", false),
    ] {
        let mut snapshot = if policy_destination.is_empty() {
            let mut snapshot = flowless_dnat_snapshot("any");
            snapshot.policies.clear();
            snapshot
        } else {
            flowless_dnat_snapshot(policy_destination)
        };
        snapshot.destination_nat_rules.clear();
        snapshot.static_nat_rules = vec![StaticNATRuleSnapshot {
            source_addresses: Vec::new(),
            counter_id: 0,
            name: "flowless-static-dnat-cold-deny".to_string(),
            from_zone: "lan".to_string(),
            from_interface: String::new(),
            from_routing_instance: String::new(),
            external_ip: vip.to_string(),
            internal_ip: internal.to_string(),
            match_destination_port: 0,
            mapped_port: 0,
            ..Default::default()
        }];
        snapshot.neighbors.clear();

        let (frame, meta) = flowless_gre_ipv4_frame(vip);
        let (batch, dbg, sessions, parked, reinjected) =
            run_flowless_nat_frame_cold(&snapshot, &frame, meta);
        assert_eq!(dbg.missing_neigh, 1, "destination={policy_destination:?}");
        assert_eq!(
            dbg.policy_deny,
            u64::from(!expect_parked),
            "destination={policy_destination:?}: the cold arm must adjudicate \
             the post-translation tuple"
        );
        assert_eq!(batch.nat_flowless_untranslated_dropped, 0);
        assert_eq!(batch.nat_frag_untranslated_dropped, 0);
        assert_eq!(sessions, 0);
        assert_eq!(reinjected.len(), 0);
        assert_eq!(
            parked.is_some(),
            expect_parked,
            "destination={policy_destination:?}: only a post-NAT permit parks"
        );
    }
}

#[test]
fn flowless_static_snat_candidate_does_not_preempt_address_dnat_11435() {
    let vip = Ipv4Addr::new(198, 51, 100, 10);
    let local = Ipv4Addr::new(10, 0, 61, 1);
    let mut snapshot = flowless_dnat_snapshot("any");
    snapshot.destination_nat_rules[0].pool_address = local.to_string();
    snapshot.static_nat_rules = vec![StaticNATRuleSnapshot {
        name: "unrelated-port-static-snat".to_string(),
        from_zone: "lan".to_string(),
        external_ip: "198.51.100.20".to_string(),
        internal_ip: "10.0.61.102".to_string(),
        match_destination_port: 443,
        mapped_port: 8443,
        ..Default::default()
    }];
    let (frame, meta) = flowless_non_first_fragment_ipv4_frame(vip);

    let (batch, dbg, sessions, flow_backed, forwarded, reinjected, pending) =
        run_flowless_nat_frame(&snapshot, &frame, meta);
    assert!(!flow_backed);
    assert_eq!(dbg.tx, 0, "host-local DNAT is delivered, not transmitted");
    assert_eq!(batch.nat_flowless_untranslated_dropped, 0);
    assert_eq!(batch.nat_frag_untranslated_dropped, 0);
    assert_eq!(sessions, 0);
    assert!(forwarded.is_none());
    assert_eq!(
        reinjected, 1,
        "address-only DNAT must reach the translated local host"
    );
    assert_eq!(pending, 0);
}

#[test]
fn flowless_non_tcp_udp_port_mappings_fail_closed_11435() {
    let vip = Ipv4Addr::new(198, 51, 100, 10);
    for static_mapping in [false, true] {
        let mut snapshot = flowless_dnat_snapshot("any");
        snapshot.default_policy = "permit".to_string();
        snapshot.policies.clear();
        if static_mapping {
            snapshot.destination_nat_rules.clear();
            snapshot.static_nat_rules = vec![StaticNATRuleSnapshot {
                name: "gre-static-port-map".to_string(),
                from_zone: "lan".to_string(),
                external_ip: vip.to_string(),
                internal_ip: "172.16.80.100".to_string(),
                match_destination_port: 443,
                mapped_port: 8443,
                ..Default::default()
            }];
        } else {
            snapshot.destination_nat_rules = vec![DestinationNATRuleSnapshot {
                name: "gre-dynamic-port-map".to_string(),
                from_zone: "lan".to_string(),
                destination_address: vip.to_string(),
                protocol: "gre".to_string(),
                pool_address: "172.16.80.100".to_string(),
                pool_port: 8443,
                ..Default::default()
            }];
        }
        let (frame, meta) = flowless_gre_ipv4_frame(vip);
        let (batch, dbg, sessions, flow_backed, forwarded, reinjected, pending) =
            run_flowless_nat_frame(&snapshot, &frame, meta);
        assert!(!flow_backed);
        assert_eq!(
            dbg.tx, 0,
            "a GRE port-map candidate must not address-only translate"
        );
        assert_eq!(batch.nat_flowless_untranslated_dropped, 1);
        assert_eq!(sessions, 0);
        assert!(forwarded.is_none());
        assert_eq!(reinjected, 0);
        assert_eq!(pending, 0);
    }
}

#[test]
fn flowless_address_dnat_rejects_unsupported_checksum_protocols_11435() {
    let vip = Ipv4Addr::new(198, 51, 100, 10);
    let mut snapshot = flowless_dnat_snapshot("any");
    snapshot.source_nat_rules.clear();
    snapshot.default_policy = "permit".to_string();
    snapshot.policies.clear();

    for (protocol, first_byte, name) in [
        (33, 0, "DCCP"),
        (136, 0, "UDP-Lite"),
        (crate::ip_proto::PROTO_AH, 0, "AH"),
        (crate::ip_proto::PROTO_ESP, 0, "ESP"),
        (crate::ip_proto::PROTO_SCTP, 0, "SCTP"),
        (crate::ip_proto::PROTO_VRRP, 0x30, "VRRPv3"),
    ] {
        let (frame, meta) = flowless_ipv4_protocol_frame(vip, protocol, first_byte);
        let (batch, dbg, sessions, flow_backed, forwarded, reinjected, pending) =
            run_flowless_nat_frame(&snapshot, &frame, meta);
        assert!(!flow_backed, "{name} must remain flowless");
        assert_eq!(dbg.tx, 0, "{name} address DNAT must be fenced");
        assert_eq!(batch.nat_flowless_untranslated_dropped, 1, "{name}");
        assert_eq!(sessions, 0);
        assert!(forwarded.is_none());
        assert_eq!(reinjected, 0);
        assert_eq!(pending, 0);
    }

    let (vrrp2_frame, vrrp2_meta) =
        flowless_ipv4_protocol_frame(vip, crate::ip_proto::PROTO_VRRP, 0x20);
    let (vrrp2_batch, vrrp2_dbg, _, vrrp2_flow_backed, vrrp2_forwarded, _, _) =
        run_flowless_nat_frame(&snapshot, &vrrp2_frame, vrrp2_meta);
    assert!(!vrrp2_flow_backed);
    assert_eq!(vrrp2_dbg.tx, 1, "IPv4 VRRPv2 has no pseudo-header checksum");
    assert_eq!(vrrp2_batch.nat_flowless_untranslated_dropped, 0);
    assert_eq!(
        vrrp2_forwarded.expect("VRRPv2 address DNAT").0.rewrite_dst,
        Some(IpAddr::V4(Ipv4Addr::new(172, 16, 80, 100)))
    );

    let src = "2001:db8:200::102".parse::<Ipv6Addr>().unwrap();
    let external = "2001:db8:100:1::99".parse::<Ipv6Addr>().unwrap();
    let mut v6_snapshot = flowless_dnat_snapshot("any");
    v6_snapshot.source_nat_rules.clear();
    v6_snapshot.default_policy = "permit".to_string();
    v6_snapshot.policies.clear();
    v6_snapshot.destination_nat_rules = vec![DestinationNATRuleSnapshot {
        name: "flowless-v6-address-dnat".to_string(),
        from_zone: "lan".to_string(),
        destination_address: external.to_string(),
        pool_address: "fd00:100::99".to_string(),
        ..Default::default()
    }];
    for (protocol, name) in [
        (33, "DCCP"),
        (136, "UDP-Lite"),
        (crate::ip_proto::PROTO_AH, "AH"),
        (crate::ip_proto::PROTO_ESP, "ESP"),
        (crate::ip_proto::PROTO_SCTP, "SCTP"),
        (crate::ip_proto::PROTO_OSPF, "OSPFv3"),
        (crate::ip_proto::PROTO_PIM, "PIM"),
        (crate::ip_proto::PROTO_VRRP, "VRRPv3"),
    ] {
        let (frame, meta) = flowless_ipv6_protocol_frame(src, external, protocol);
        let (batch, dbg, sessions, flow_backed, forwarded, reinjected, pending) =
            run_flowless_nat_frame(&v6_snapshot, &frame, meta);
        assert!(!flow_backed, "{name} must remain flowless");
        assert_eq!(dbg.tx, 0, "{name} address DNAT must be fenced");
        assert_eq!(batch.nat_flowless_untranslated_dropped, 1, "{name}");
        assert_eq!(sessions, 0);
        assert!(forwarded.is_none());
        assert_eq!(reinjected, 0);
        assert_eq!(pending, 0);
    }

    for (fragment_next, name) in [
        (crate::ip_proto::PROTO_AH, "AH"),
        (60, "unproven post-fragment extension"),
    ] {
        let (frame, meta) = flowless_non_first_fragment_ipv6_frame(src, external, fragment_next);
        let (batch, dbg, sessions, flow_backed, forwarded, reinjected, pending) =
            run_flowless_nat_frame(&v6_snapshot, &frame, meta);
        assert!(!flow_backed);
        assert_eq!(dbg.tx, 0, "{name} fragment must be fenced");
        assert_eq!(batch.nat_frag_untranslated_dropped, 1, "{name}");
        assert_eq!(sessions, 0);
        assert!(forwarded.is_none());
        assert_eq!(reinjected, 0);
        assert_eq!(pending, 0);
    }

    let mut npt_snapshot = flowless_dnat_snapshot("any");
    npt_snapshot.source_nat_rules.clear();
    npt_snapshot.destination_nat_rules.clear();
    npt_snapshot.default_policy = "permit".to_string();
    npt_snapshot.policies.clear();
    npt_snapshot.nptv6_rules = vec![crate::protocol::Nptv6RuleSnapshot {
        name: "flowless-nptv6".to_string(),
        from_zone: "lan".to_string(),
        internal_prefix: "fd00:100::/48".to_string(),
        external_prefix: "2001:db8:100::/48".to_string(),
        ..Default::default()
    }];
    let (frame, meta) = flowless_ipv6_protocol_frame(src, external, crate::ip_proto::PROTO_AH);
    let (batch, dbg, sessions, flow_backed, forwarded, reinjected, pending) =
        run_flowless_nat_frame(&npt_snapshot, &frame, meta);
    assert!(!flow_backed);
    assert_eq!(
        dbg.tx, 0,
        "checksum-neutral NPTv6 must still reject AH integrity"
    );
    assert_eq!(batch.nat_flowless_untranslated_dropped, 1);
    assert_eq!(sessions, 0);
    assert!(forwarded.is_none());
    assert_eq!(reinjected, 0);
    assert_eq!(pending, 0);
}

#[test]
fn flowless_gre_inbound_nptv6_translates_before_routing_11435() {
    let src = "2001:db8:200::102".parse().expect("IPv6 source");
    let external = "2001:db8:100:1::99"
        .parse()
        .expect("external NPTv6 destination");
    let mut snapshot = flowless_dnat_snapshot("any");
    snapshot.destination_nat_rules.clear();
    snapshot.nptv6_rules = vec![crate::protocol::Nptv6RuleSnapshot {
        name: "flowless-nptv6".to_string(),
        from_zone: "lan".to_string(),
        internal_prefix: "fd00:100::/48".to_string(),
        external_prefix: "2001:db8:100::/48".to_string(),
        ..Default::default()
    }];
    let (frame, meta) = flowless_gre_ipv6_frame(src, external);

    let (batch, dbg, sessions, flow_backed, forwarded, _, _) =
        run_flowless_nat_frame(&snapshot, &frame, meta);
    assert!(!flow_backed, "GRE must exercise the flowless path");
    assert_eq!(dbg.tx, 1, "inbound NPTv6 GRE must forward");
    assert_eq!(batch.nat_flowless_untranslated_dropped, 0);
    assert_eq!(sessions, 0);
    let (nat, wire) = forwarded.expect("translated NPTv6 GRE must queue a forward");
    let wire_dst =
        std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&wire[42..58]).expect("IPv6 destination"));
    let internal_prefix = "fd00:100::".parse::<std::net::Ipv6Addr>().unwrap();
    assert!(nat.nptv6);
    assert_eq!(nat.rewrite_dst, Some(IpAddr::V6(wire_dst)));
    assert_eq!(&wire_dst.octets()[..6], &internal_prefix.octets()[..6]);
    assert_ne!(
        wire_dst, external,
        "wire destination must leave the external prefix"
    );
}

#[test]
fn flowless_gre_dnat_does_not_suppress_snat_fence_11435() {
    let vip = Ipv4Addr::new(198, 51, 100, 10);
    let mut snapshot = flowless_dnat_snapshot("any");
    let base = nat_snapshot();
    snapshot.source_nat_rules = base.source_nat_rules;
    snapshot.default_policy = base.default_policy;
    snapshot.policies = base.policies;

    let (batch, dbg, sessions, flow_backed, forwarded, _, _) =
        flowless_nat_descriptor(&snapshot, vip);
    assert!(!flow_backed, "GRE must exercise the flowless path");
    assert_eq!(
        dbg.tx, 0,
        "SNAT candidate must not leave without its rewrite"
    );
    assert_eq!(batch.nat_flowless_untranslated_dropped, 1);
    assert_eq!(sessions, 0);
    assert!(
        forwarded.is_none(),
        "the untranslated packet must not be queued"
    );
}

#[test]
fn flowless_gre_snat_fence_matches_post_dnat_destination_11435() {
    let vip = Ipv4Addr::new(198, 51, 100, 10);
    let mut snapshot = flowless_dnat_snapshot("any");
    let base = nat_snapshot();
    snapshot.source_nat_rules = vec![SourceNATRuleSnapshot {
        name: "translated-destination-snat".to_string(),
        from_zone: "lan".to_string(),
        to_zone: "wan".to_string(),
        source_addresses: vec!["0.0.0.0/0".to_string()],
        destination_addresses: vec!["172.16.80.100/32".to_string()],
        interface_mode: true,
        ..Default::default()
    }];
    snapshot.default_policy = base.default_policy;
    snapshot.policies = base.policies;

    let (batch, dbg, sessions, flow_backed, forwarded, reinjected, _) =
        flowless_nat_descriptor(&snapshot, vip);
    assert!(!flow_backed, "GRE must exercise the flowless path");
    assert_eq!(
        dbg.tx, 0,
        "SNAT candidate must not leave without its rewrite"
    );
    assert_eq!(batch.nat_flowless_untranslated_dropped, 1);
    assert_eq!(sessions, 0);
    assert!(
        forwarded.is_none(),
        "the untranslated packet must not be queued"
    );
    assert_eq!(reinjected, 0, "the untranslated packet must not be retried");
}

fn run_10679_fragment_descriptor(
    snapshot: &ConfigSnapshot,
    frame: &[u8],
    meta: UserspaceDpMeta,
) -> (
    BatchCounters,
    DebugPollCounters,
    usize,
    bool,
    usize,
    usize,
    usize,
) {
    let forwarding = build_forwarding_state(snapshot);
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, meta.ingress_ifindex as i32, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();
    sessions.set_max_sessions_for_test(64);
    assert!(
        crate::afxdp::forwarding::ingress_destination_mac_accepted(
            &forwarding,
            meta.ingress_ifindex as i32,
            meta.ingress_vlan_id,
            frame,
        ),
        "fragment fixture destination MAC must be accepted on ingress {}",
        meta.ingress_ifindex,
    );
    let flow_backed = crate::afxdp::frame::parse_session_flow_from_bytes(frame, meta).is_some();
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let reinjector = Arc::new(crate::slowpath::SlowPathReinjector::new_without_worker(
        1500,
    ));
    let (batch, dbg) = txn_run_descriptor_inner_with_slow_path(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        frame,
        meta,
        &local_tunnel_deliveries,
        &shared_sessions,
        None,
        Some(&reinjector),
    );
    (
        batch,
        dbg,
        sessions.len(),
        flow_backed,
        binding.pending_neigh.len(),
        txn_flow_cache_entries(&binding),
        reinjector.test_enqueued_delegated().len(),
    )
}

#[test]
fn portless_transit_is_flowless_and_still_forwards_6837() {
    let mut no_nat_snapshot = nat_snapshot();
    no_nat_snapshot.source_nat_rules.clear();

    // CONTROL: TCP resolves an L4 identity, stays flow-backed, and seeds the
    // forward + reverse pair. This proves the fixture reaches session install.
    let (_, tcp_dbg, tcp_sessions, tcp_flow_backed, _, _, _) =
        run_6837_descriptor(&no_nat_snapshot, PROTO_TCP, 12345, 443, TCP_FLAG_SYN);
    assert!(tcp_flow_backed, "control: TCP must stay flow-backed");
    assert_eq!(tcp_dbg.tx, 1, "control: TCP must forward");
    assert_eq!(
        tcp_sessions, 2,
        "control: a permitted TCP flow seeds the forward entry and its reverse companion"
    );

    for (protocol, name) in [(47u8, "GRE"), (50u8, "ESP"), (89u8, "OSPF")] {
        let (_, dbg, sessions, flow_backed, _, cache_entries, _) =
            run_6837_descriptor(&no_nat_snapshot, protocol, 0, 0, 0);
        assert!(
            !flow_backed,
            "#6837: {name} carries no shim-resolved L4 identity, so it must take the FLOWLESS arm"
        );
        assert_eq!(
            dbg.tx, 1,
            "#6837: no-NAT {name} must still forward when flowless"
        );
        assert_eq!(
            sessions, 0,
            "#6837: {name} must install no degenerate src_port=0/dst_port=0 session pair"
        );
        assert_eq!(
            cache_entries, 0,
            "#6837: flowless {name} must not seed the flow cache"
        );
    }
}

#[test]
fn same_family_interface_snat_fences_unfragmented_flowless_protocols_10679() {
    let snapshot = nat_snapshot();
    for (protocol, name) in [
        (crate::ip_proto::PROTO_ESP, "ESP"),
        (crate::ip_proto::PROTO_GRE, "GRE"),
        (crate::ip_proto::PROTO_AH, "AH"),
        (crate::ip_proto::PROTO_OSPF, "OSPF"),
        (crate::ip_proto::PROTO_IPIP, "IPIP"),
        (crate::ip_proto::PROTO_PIM, "PIM"),
        (crate::ip_proto::PROTO_SCTP, "SCTP"),
    ] {
        let (batch, dbg, sessions, flow_backed, pending, cache_entries, _) =
            run_6837_descriptor(&snapshot, protocol, 0, 0, 0);
        assert_eq!(dbg.rx, 1, "{name}: descriptor must reach the poll body");
        assert!(
            !flow_backed,
            "{name}: protocol must remain flowless rather than inventing an L4 tuple"
        );
        assert_eq!(
            dbg.tx, 0,
            "{name}: interface-SNAT match must be fenced before any untranslated source leaves"
        );
        assert_eq!(
            dbg.nat_applied_none, 0,
            "{name}: no packet may leave on the no-NAT TX path"
        );
        assert_eq!(
            batch.nat_flowless_untranslated_dropped, 1,
            "{name}: whole flowless datagram drop must be attributed outside fragment/PMTU counts"
        );
        assert_eq!(
            batch.nat_frag_untranslated_dropped, 0,
            "{name}: unfragmented {name} is not a NAT fragment miss"
        );
        assert_eq!(
            sessions, 0,
            "{name}: flowless fence must not install a session"
        );
        assert_eq!(
            pending, 0,
            "{name}: a resolved-neighbor packet must not be deferred"
        );
        assert_eq!(
            cache_entries, 0,
            "{name}: flowless fence must not seed the flow cache"
        );
    }
}

#[test]
fn interface_snat_still_translates_flowful_udp_10679() {
    let snapshot = nat_snapshot();
    let (batch, dbg, sessions, flow_backed, _, _, _) =
        run_6837_descriptor(&snapshot, PROTO_UDP, 0xc000, 53, 0);
    assert!(
        flow_backed,
        "UDP with a complete header must remain flow-backed"
    );
    assert_eq!(dbg.rx, 1);
    assert_eq!(dbg.tx, 1, "flowful UDP must still transmit");
    assert_eq!(
        dbg.nat_applied_snat, 1,
        "the existing interface-SNAT decision must reach packet rewrite/TX"
    );
    assert_eq!(batch.nat_flowless_untranslated_dropped, 0);
    assert_eq!(
        sessions, 2,
        "UDP SNAT must retain its forward/reverse session pair"
    );
}

#[test]
fn missing_neighbor_flowless_snat_is_dropped_before_buffering_10679() {
    let mut snapshot = nat_snapshot();
    snapshot.neighbors.clear();
    let (batch, dbg, sessions, flow_backed, pending, cache_entries, _) =
        run_6837_descriptor(&snapshot, crate::ip_proto::PROTO_ESP, 0, 0, 0);
    assert_eq!(
        dbg.rx, 1,
        "ESP descriptor must reach the missing-neighbor path"
    );
    assert!(!flow_backed, "raw ESP must remain flowless");
    assert_eq!(
        batch.nat_flowless_untranslated_dropped, 1,
        "MissingNeighbor must apply the same fail-closed interface-SNAT fence"
    );
    assert_eq!(
        pending, 0,
        "a buffered default-NAT retry would leak the private source after resolution"
    );
    assert_eq!(
        sessions, 0,
        "the fenced packet must not seed a MissingNeighbor session"
    );
    assert_eq!(
        cache_entries, 0,
        "the fenced packet must not seed the flow cache"
    );
    assert_eq!(
        dbg.tx, 0,
        "the fenced packet must not reach the no-NAT TX path"
    );
}
#[test]
fn permitted_flowless_no_route_with_interface_snat_is_not_reinjected_10679() {
    let mut snapshot = nat_snapshot();
    snapshot.routes.clear();
    snapshot.default_policy = "permit".to_string();

    let (batch, dbg, sessions, flow_backed, pending, cache_entries, reinjected) =
        run_6837_descriptor(&snapshot, crate::ip_proto::PROTO_ESP, 0, 0, 0);
    assert_eq!(dbg.rx, 1, "the descriptor must reach the poll body");
    assert_eq!(
        dbg.no_route, 1,
        "the fixture must take the NoRoute disposition"
    );
    assert!(!flow_backed, "raw ESP must stay flowless");
    assert_eq!(dbg.tx, 0, "a NoRoute packet must not transmit in userspace");
    assert_eq!(
        batch.nat_flowless_untranslated_dropped, 1,
        "a permitted flowless NoRoute packet with an interface-SNAT candidate must be fenced"
    );
    assert_eq!(
        reinjected, 0,
        "the untranslated packet must not reach the kernel FIB"
    );
    assert_eq!(sessions, 0, "the fenced packet must not seed a session");
    assert_eq!(
        pending, 0,
        "the fenced packet must not enter neighbor retry"
    );
    assert_eq!(
        cache_entries, 0,
        "the fenced packet must not seed the flow cache"
    );

    // CONTROL: the same permitted NoRoute flowless packet with no SNAT rule
    // still delegates, proving the reinjection observation is live.
    snapshot.source_nat_rules.clear();
    let (_, control_dbg, _, control_flow_backed, _, _, control_reinjected) =
        run_6837_descriptor(&snapshot, crate::ip_proto::PROTO_ESP, 0, 0, 0);
    assert_eq!(control_dbg.no_route, 1);
    assert!(!control_flow_backed);
    assert_eq!(
        control_reinjected, 1,
        "the no-NAT control must reach the kernel FIB"
    );
}
#[test]
fn missing_neighbor_flowless_without_nat_still_buffers_10679() {
    let mut snapshot = nat_snapshot();
    snapshot.source_nat_rules.clear();
    snapshot.neighbors.clear();

    let (batch, dbg, sessions, flow_backed, pending, cache_entries, reinjected) =
        run_6837_descriptor(&snapshot, crate::ip_proto::PROTO_ESP, 0, 0, 0);
    assert_eq!(dbg.rx, 1);
    assert!(!flow_backed, "raw ESP remains flowless");
    assert_eq!(batch.nat_flowless_untranslated_dropped, 0);
    assert_eq!(batch.nat_frag_untranslated_dropped, 0);
    assert_eq!(dbg.tx, 0, "missing-neighbor control must not transmit");
    assert_eq!(
        pending, 1,
        "ordinary no-NAT traffic must retain neighbor buffering"
    );
    assert_eq!(sessions, 0);
    assert_eq!(cache_entries, 0);
    assert_eq!(reinjected, 0);
}

#[test]
fn scoped_l4_snat_candidate_fences_unknown_protocol_fragment_10679() {
    let mut snapshot = nat_snapshot();
    snapshot.neighbors.clear();
    snapshot.source_nat_rules[0].match_destination_ports =
        vec![crate::protocol::NatPortRangeWire {
            low: 443,
            high: 443,
        }];
    let mut frame = eth_ipv4_frag_frame(
        0x0001,
        &[0x11, 0x22, 0x33, 0x44, 0, 0, 0, 1],
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    frame[23] = crate::ip_proto::PROTO_ESP;
    let mut meta = txn_meta_v4(24, 0, frame.len() as u16);
    meta.protocol = u8::MAX;
    meta.l4_offset = 34;
    meta.payload_offset = 34;
    meta.flow_src_addr[..4].copy_from_slice(&[10, 0, 61, 100]);
    meta.flow_dst_addr[..4].copy_from_slice(&[172, 16, 80, 200]);

    assert!(
        crate::afxdp::frame::frame_is_non_first_fragment(&frame, meta),
        "fixture must be a non-first fragment"
    );
    assert_eq!(
        meta.protocol,
        u8::MAX,
        "unknown protocol sentinel is authoritative"
    );
    assert!(
        crate::afxdp::frame::parse_session_flow_from_bytes(&frame, meta).is_none(),
        "the fragment must remain flowless"
    );
    let (batch, dbg, sessions, flow_backed, pending, cache_entries, reinjected) =
        run_10679_fragment_descriptor(&snapshot, &frame, meta);
    assert_eq!(dbg.rx, 1);
    assert!(!flow_backed);
    assert_eq!(batch.nat_frag_untranslated_dropped, 1);
    assert_eq!(batch.nat_flowless_untranslated_dropped, 0);
    assert_eq!(dbg.tx, 0);
    assert_eq!(
        pending, 0,
        "an untranslated fragment must not enter neighbor retry"
    );
    assert_eq!(sessions, 0);
    assert_eq!(cache_entries, 0);
    assert_eq!(reinjected, 0);
}

#[test]
fn no_route_snat_candidate_on_macless_xfrmi_is_considered_10679() {
    let mut snapshot = nat_snapshot();
    snapshot.routes.clear();
    snapshot.default_policy = "permit".to_string();
    if let Some(wan) = snapshot
        .interfaces
        .iter_mut()
        .find(|iface| iface.ifindex == 12)
    {
        wan.egress_zone = "wan".to_string();
    }
    snapshot
        .interfaces
        .push(crate::protocol::InterfaceSnapshot {
            name: "st0.1".to_string(),
            zone: "wan".to_string(),
            egress_zone: "wan".to_string(),
            linux_name: "st0-1".to_string(),
            ifindex: 42,
            hardware_addr: String::new(),
            ..Default::default()
        });
    snapshot.source_nat_rules = vec![crate::protocol::SourceNATRuleSnapshot {
        name: "xfrmi-snat".to_string(),
        from_zone: "lan".to_string(),
        to_zone: "wan".to_string(),
        to_interface: "st0.1".to_string(),
        source_addresses: vec!["0.0.0.0/0".to_string()],
        interface_mode: true,
        ..Default::default()
    }];
    let forwarding = build_forwarding_state(&snapshot);
    assert!(forwarding.ifindex_to_config_name.contains_key(&42));
    assert!(
        !forwarding.egress.contains_key(&42),
        "the MAC-less xfrmi must have no egress row"
    );
    assert!(
        !forwarding.egress.is_empty(),
        "the ordinary WAN row prevents the no-egress fallback from masking this case"
    );

    let (batch, dbg, sessions, flow_backed, pending, cache_entries, reinjected) =
        run_6837_descriptor(&snapshot, crate::ip_proto::PROTO_ESP, 0, 0, 0);
    assert_eq!(dbg.no_route, 1);
    assert!(!flow_backed);
    assert_eq!(batch.nat_flowless_untranslated_dropped, 1);
    assert_eq!(
        reinjected, 0,
        "the kernel FIB must not receive a candidate xfrmi-SNAT packet"
    );
    assert_eq!(dbg.tx, 0);
    assert_eq!(sessions, 0);
    assert_eq!(pending, 0);
    assert_eq!(cache_entries, 0);
}

#[test]
fn permitted_flowless_no_route_fragment_uses_fragment_nat_counter_10679() {
    let mut snapshot = nat_snapshot();
    snapshot.routes.clear();
    snapshot.default_policy = "permit".to_string();

    let mut frame = eth_ipv4_frag_frame(
        0x0001,
        &[0x11, 0x22, 0x33, 0x44, 0, 0, 0, 1],
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    frame[23] = crate::ip_proto::PROTO_ESP;
    frame[30..34].copy_from_slice(&[8, 8, 8, 8]);
    let mut meta = txn_meta_v4(24, 0, frame.len() as u16);
    meta.protocol = u8::MAX;
    meta.l4_offset = 34;
    meta.payload_offset = 34;
    meta.flow_src_addr[..4].copy_from_slice(&[10, 0, 61, 100]);
    meta.flow_dst_addr[..4].copy_from_slice(&[8, 8, 8, 8]);

    assert!(
        crate::afxdp::frame::frame_is_non_first_fragment(&frame, meta),
        "fixture must be a real non-first fragment"
    );
    assert_eq!(
        meta.protocol,
        u8::MAX,
        "unknown protocol sentinel is authoritative"
    );
    let (batch, dbg, sessions, flow_backed, pending, cache_entries, reinjected) =
        run_10679_fragment_descriptor(&snapshot, &frame, meta);

    assert_eq!(dbg.rx, 1);
    assert_eq!(dbg.no_route, 1);
    assert!(!flow_backed);
    assert_eq!(batch.nat_frag_untranslated_dropped, 1);
    assert_eq!(batch.nat_flowless_untranslated_dropped, 0);
    assert_eq!(dbg.tx, 0);
    assert_eq!(
        reinjected, 0,
        "a NAT candidate fragment must not reach the kernel FIB"
    );
    assert_eq!(sessions, 0);
    assert_eq!(pending, 0);
    assert_eq!(cache_entries, 0);
}

#[test]
fn permitted_flowbacked_no_route_with_snat_is_not_reinjected_11066() {
    let mut snapshot = nat_snapshot();
    snapshot.routes.clear();
    snapshot.default_policy = "permit".to_string();

    let (batch, dbg, sessions, flow_backed, pending, cache_entries, reinjected) =
        run_6837_descriptor(&snapshot, crate::ip_proto::PROTO_UDP, 0xc000, 53, 0);
    assert_eq!(dbg.rx, 1, "the descriptor must reach the poll body");
    assert_eq!(
        dbg.no_route, 1,
        "the fixture must take the NoRoute disposition"
    );
    assert!(
        flow_backed,
        "UDP with a complete header must remain flow-backed"
    );
    assert_eq!(dbg.tx, 0, "a NoRoute packet must not transmit in userspace");
    assert_eq!(
        reinjected, 0,
        "a flow-backed NoRoute SNAT candidate must not reach the kernel FIB untranslated"
    );
    assert_eq!(batch.nat_flowless_untranslated_dropped, 0);
    assert_eq!(
        batch.nat_flowbacked_no_route_untranslated_dropped, 1,
        "flow-backed NoRoute NAT drops need their own telemetry"
    );
    assert_eq!(sessions, 0, "the NoRoute packet must not seed a session");
    assert_eq!(
        pending, 0,
        "the NoRoute packet must not enter neighbor retry"
    );
    assert_eq!(
        cache_entries, 0,
        "the NoRoute packet must not seed the flow cache"
    );

    // Control: with no applicable NAT, the same flow-backed NoRoute packet
    // must still reach the kernel FIB.
    snapshot.source_nat_rules.clear();
    let (control_batch, control_dbg, _, control_flow_backed, _, _, control_reinjected) =
        run_6837_descriptor(&snapshot, crate::ip_proto::PROTO_UDP, 0xc000, 53, 0);
    assert_eq!(control_dbg.no_route, 1);
    assert!(control_flow_backed);
    assert_eq!(
        control_reinjected, 1,
        "a no-NAT flow-backed NoRoute packet must still reach the kernel FIB"
    );
    assert_eq!(
        control_batch.nat_flowbacked_no_route_untranslated_dropped, 0,
        "an admitted no-NAT flow-backed NoRoute packet is not a NAT-withheld drop"
    );

    // A port-scoped NAT rule for another UDP tuple is not a reason to suppress
    // this flow's otherwise valid no-NAT NoRoute reinjection.
    let mut scoped_snapshot = nat_snapshot();
    scoped_snapshot.routes.clear();
    scoped_snapshot.default_policy = "permit".to_string();
    scoped_snapshot.source_nat_rules = vec![SourceNATRuleSnapshot {
        name: "snat-other-port".to_string(),
        from_zone: "lan".to_string(),
        to_zone: "wan".to_string(),
        source_addresses: vec!["0.0.0.0/0".to_string()],
        interface_mode: true,
        match_destination_ports: vec![crate::protocol::NatPortRangeWire {
            low: 1234,
            high: 1234,
        }],
        ..Default::default()
    }];
    let (scoped_batch, scoped_dbg, _, scoped_flow_backed, _, _, scoped_reinjected) =
        run_6837_descriptor(&scoped_snapshot, crate::ip_proto::PROTO_UDP, 0xc000, 53, 0);
    assert_eq!(scoped_dbg.no_route, 1);
    assert!(scoped_flow_backed);
    assert_eq!(
        scoped_reinjected, 1,
        "the probe must honor the packet's exact destination port"
    );
    assert_eq!(
        scoped_batch.nat_flowbacked_no_route_untranslated_dropped, 0,
        "an unmatched scoped NAT rule is not a NAT-withheld drop"
    );
}

/// #11599: exercise an established packet through the real poll loop across a
/// route-overlay FIB-only generation bump. The changed default moves from
/// gateway .1 to .2 while a more-specific control route remains on .1. The
/// first ACK after the bump must resolve and reseed; the next ACK must hit the
/// flow cache with the new egress.
#[test]
fn route_overlay_fib_bump_reseeds_packet_egress_11599() {
    let mut snapshot = nat_snapshot();
    snapshot.neighbors.push(NeighborSnapshot {
        interface: "ge-0-0-0.80".to_string(),
        ifindex: 12,
        family: "inet".to_string(),
        ip: "172.16.80.2".to_string(),
        mac: "00:11:22:33:44:66".to_string(),
        state: "reachable".to_string(),
        router: true,
        link_local: false,
        ..Default::default()
    });
    snapshot.routes.push(RouteSnapshot {
        reject: false,
        cluster_terminal: false,
        table: "inet.0".to_string(),
    family: "inet".to_string(),
    destination: "9.9.9.9/32".to_string(),
    next_hop_weights: vec![],
    next_hops: vec!["172.16.80.1@reth0.80".to_string()],
    discard: false,
    next_table: String::new(),
    preference: 0,
    rule_priority: 0,
        mtu: 0,
        next_table_route: false,
    });
    let v1_forwarding = build_forwarding_state(&snapshot);
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();
    let v1 = ValidationState {
        snapshot_installed: true,
        config_generation: 7,
        fib_generation: 9,
        neighbor_generation: 0,
    };
    let v2 = ValidationState {
        snapshot_installed: true,
        config_generation: 7,
        fib_generation: 10,
        neighbor_generation: 0,
    };

    let run_packet = |binding: &mut BindingWorker,
                      sessions: &mut SessionTable,
                      forwarding: &ForwardingState,
                      frame: &[u8],
                      flags: u8,
                      validation: ValidationState| {
        let mut meta = txn_meta_v4(24, flags, frame.len() as u16);
        meta.config_generation = validation.config_generation;
        meta.fib_generation = validation.fib_generation;
        txn_run_descriptor_with_validation(
            binding, sessions, forwarding, &ha_state, frame, meta, validation,
        )
    };
    let frame = |destination, source_port, flags| {
        build_txn_tcp_syn_frame_v4(
            Ipv4Addr::new(10, 0, 61, 102),
            destination,
            source_port,
            443,
            flags,
            TEST_LAN_MAC,
        )
    };
    let assert_egress = |binding: &BindingWorker, next_hop: Ipv4Addr, mac: [u8; 6]| {
        let packet = binding
            .scratch
            .scratch_forwards
            .last()
            .expect("packet must reach the forward egress queue");
        assert_eq!(
            packet.decision.resolution.disposition,
            ForwardingDisposition::ForwardCandidate
        );
        assert_eq!(
            packet.decision.resolution.egress_ifindex, 12,
            "packet must leave through the WAN interface"
        );
        assert_eq!(
            packet.decision.resolution.next_hop,
            Some(IpAddr::V4(next_hop)),
            "packet must use the expected route-overlay gateway"
        );
        assert_eq!(packet.decision.resolution.neighbor_mac, Some(mac));
    };

    // Establish and cache two real packet flows under v1: the default route
    // uses .1, as does the unchanged, more-specific control route.
    for (destination, source_port) in [
        (Ipv4Addr::new(8, 8, 8, 8), 40_000),
        (Ipv4Addr::new(9, 9, 9, 9), 40_001),
    ] {
        let syn = frame(destination, source_port, TCP_FLAG_SYN);
        let (batch, dbg) = run_packet(
            &mut binding,
            &mut sessions,
            &v1_forwarding,
            &syn,
            TCP_FLAG_SYN,
            v1,
        );
        assert_eq!(batch.validated_packets, 1);
        assert_eq!(dbg.tx, 1, "v1 SYN must establish and forward");
        assert_egress(
            &binding,
            Ipv4Addr::new(172, 16, 80, 1),
            [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
        );

        let ack = frame(destination, source_port, TCP_FLAG_ACK);
        let (batch, dbg) = run_packet(
            &mut binding,
            &mut sessions,
            &v1_forwarding,
            &ack,
            TCP_FLAG_ACK,
            v1,
        );
        assert_eq!(batch.validated_packets, 1);
        assert_eq!(dbg.tx, 1, "v1 ACK must forward and seed the cache");
        assert_egress(
            &binding,
            Ipv4Addr::new(172, 16, 80, 1),
            [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
        );
    }
    assert_eq!(
        sessions.len(),
        4,
        "the two established flows have session pairs"
    );
    assert_eq!(
        txn_flow_cache_entries(&binding),
        2,
        "both ACKs must seed one flow-cache entry"
    );
    assert_eq!(binding.flow.flow_cache.hits, 0);

    // Publish overlay v2: the default route moves to .2, but the control /32
    // still resolves through .1. Only the FIB generation advances; config stays
    // at 7, the route-only consumption case from #11599.
    snapshot.routes[0].next_hops = vec!["172.16.80.2@reth0.80".to_string()];
    let v2_forwarding = build_forwarding_state(&snapshot);
    assert!(
        v2_forwarding
            .neighbors
            .contains_key(&(12, IpAddr::V4(Ipv4Addr::new(172, 16, 80, 1)))),
        "the v1 neighbor remains live so the test isolates generation revalidation"
    );
    let v2_next_hop = Ipv4Addr::new(172, 16, 80, 2);
    let v2_mac = [0x00, 0x11, 0x22, 0x33, 0x44, 0x66];

    // First packet after the FIB-only bump must miss the old flow-cache stamp,
    // re-resolve the established session against v2, and seed the new decision.
    let flow_cache_hits_before_bump = binding.flow.flow_cache.hits;
    let ack = frame(Ipv4Addr::new(8, 8, 8, 8), 40_000, TCP_FLAG_ACK);
    let (batch, dbg) = run_packet(
        &mut binding,
        &mut sessions,
        &v2_forwarding,
        &ack,
        TCP_FLAG_ACK,
        v2,
    );
    assert_eq!(batch.validated_packets, 1);
    assert_eq!(dbg.tx, 1, "first post-bump packet must egress v2");
    assert_eq!(
        binding.flow.flow_cache.hits, flow_cache_hits_before_bump,
        "the v1 cache entry must be invalidated, not served as a hit"
    );
    assert_egress(&binding, v2_next_hop, v2_mac);

    // Second packet at the same generation must take the flow-cache hit and
    // still emit the v2 gateway/MAC. This distinguishes correct reseeding from
    // re-stamping the old v1 decision under the new FIB generation.
    let ack = frame(Ipv4Addr::new(8, 8, 8, 8), 40_000, TCP_FLAG_ACK);
    let (batch, dbg) = run_packet(
        &mut binding,
        &mut sessions,
        &v2_forwarding,
        &ack,
        TCP_FLAG_ACK,
        v2,
    );
    assert_eq!(batch.validated_packets, 1);
    assert_eq!(dbg.tx, 1);
    assert_eq!(
        binding.flow.flow_cache.hits,
        flow_cache_hits_before_bump + 1,
        "second post-bump packet must be a real flow-cache hit"
    );
    assert_egress(&binding, v2_next_hop, v2_mac);

    // The unchanged /32 control must remain on .1 after its own one-time
    // generation miss/reseed, then hit the flow cache on its next packet.
    let ack = frame(Ipv4Addr::new(9, 9, 9, 9), 40_001, TCP_FLAG_ACK);
    let (batch, dbg) = run_packet(
        &mut binding,
        &mut sessions,
        &v2_forwarding,
        &ack,
        TCP_FLAG_ACK,
        v2,
    );
    assert_eq!(batch.validated_packets, 1);
    assert_eq!(dbg.tx, 1);
    assert_egress(
        &binding,
        Ipv4Addr::new(172, 16, 80, 1),
        [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
    );
    let hits_before_control_rehit = binding.flow.flow_cache.hits;
    let ack = frame(Ipv4Addr::new(9, 9, 9, 9), 40_001, TCP_FLAG_ACK);
    let (batch, dbg) = run_packet(
        &mut binding,
        &mut sessions,
        &v2_forwarding,
        &ack,
        TCP_FLAG_ACK,
        v2,
    );
    assert_eq!(batch.validated_packets, 1);
    assert_eq!(dbg.tx, 1);
    assert_eq!(
        binding.flow.flow_cache.hits,
        hits_before_control_rehit + 1,
        "unchanged-route control must stay on the fast cache path after reseeding"
    );
    assert_egress(
        &binding,
        Ipv4Addr::new(172, 16, 80, 1),
        [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
    );
}

/// #13641: a static ingress `then count` must be charged on EVERY
/// session-hit packet, not only on cacheable ones. The ACK below is the
/// cacheable seed (charged by `stage_flow_cache_seed` when it builds the
/// entry); the FIN is a non-cacheable session hit — `should_cache`
/// declines it, `from_forward_decision` returns None, and before the fix
/// its count was silently dropped even though the packet forwarded.
#[test]
fn txn_static_input_count_charged_on_non_cacheable_session_hit_13641() {
    use std::sync::atomic::Ordering;

    let mut snapshot = nat_snapshot();
    snapshot.interfaces[0].filter_input_v4 = "count-in".to_string();
    snapshot.filters = vec![FirewallFilterSnapshot {
        name: "count-in".to_string(),
        family: "inet".to_string(),
        terms: vec![FirewallTermSnapshot {
            name: "count-all".to_string(),
            action: "accept".to_string(),
            count: "c-all".to_string(),
            ..Default::default()
        }],
        ..Default::default()
    }];
    let forwarding = build_forwarding_state(&snapshot);
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();
    let input_counter = forwarding
        .filter_state
        .iface_filter_v4_fast
        .get(&24)
        .expect("input filter compiled for ifindex 24")
        .terms
        .first()
        .expect("one term")
        .counter
        .clone();

    let run = |binding: &mut BindingWorker, sessions: &mut SessionTable, flags: u8| {
        let frame = build_txn_tcp_syn_frame_v4(
            Ipv4Addr::new(10, 0, 61, 102),
            Ipv4Addr::new(8, 8, 8, 8),
            12345,
            443,
            flags,
            crate::afxdp::tests_support::TEST_LAN_MAC,
        );
        let meta = txn_meta_v4(24, flags, frame.len() as u16);
        txn_run_descriptor_checked(
            binding,
            sessions,
            &forwarding,
            &ha_state,
            &frame,
            meta,
            true,
        )
    };

    // SYN: session miss, counted by the miss evaluator.
    run(&mut binding, &mut sessions, TCP_FLAG_SYN);
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(
        input_counter.packets(),
        1,
        "SYN session-miss count must establish the one-packet base"
    );

    // ACK: cacheable session hit; the flow-cache seed charges it.
    run(&mut binding, &mut sessions, TCP_FLAG_ACK);
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(
        input_counter.packets(),
        2,
        "cacheable ACK seed must charge the static INPUT then-count once"
    );
    assert_eq!(
        txn_flow_cache_entries(&binding),
        1,
        "the ACK must seed the flow cache"
    );

    // FIN: non-cacheable session hit (TCP control segment). It must be
    // charged exactly once even though no cache entry is built for it.
    let (_, fin_dbg) = run(
        &mut binding,
        &mut sessions,
        crate::tcp_flags::TCP_FIN | TCP_FLAG_ACK,
    );
    assert!(fin_dbg.tx >= 1, "the FIN session hit must still forward");
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(
        input_counter.packets(),
        3,
        "#13641: non-cacheable FIN session hit must charge the static \
         INPUT then-count exactly once"
    );
    // #14656: counters are coalesced per-thread in every build; flush before asserting.
    // #14656: counters are coalesced per-thread in every build; flush before asserting.
}

#[test]
fn cross_worker_reply_evidence_retains_victim_16019() {
    // #16019 fold 3: two workers, one shared map. Worker B (the reply
    // worker) accounts the reverse packet on ITS table and publishes
    // the reverse shared row stamped with the forward entry's rev
    // counter. Worker A (the shedding worker) has never seen the reply
    // locally — its counters read unreplied — yet shared_session_replied
    // must return true from B's row, and false before B publishes /
    // with a zero stamp (install-time existence proves nothing).
    use std::net::Ipv4Addr as V4;
    let forward_key = crate::session::SessionKey {
        addr_family: 2,
        protocol: crate::ip_proto::PROTO_UDP,
        src_ip: std::net::IpAddr::V4(V4::new(10, 0, 0, 1)),
        dst_ip: std::net::IpAddr::V4(V4::new(8, 8, 8, 8)),
        src_port: 12345,
        dst_port: 53,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let nat = crate::nat::NatDecision::default();
    let reverse_key = crate::session::reverse_session_key(&forward_key, nat);
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat = std::sync::Arc::new(std::sync::Mutex::new(
        crate::afxdp::types::FastMap::default(),
    ));
    let shared_wire = std::sync::Arc::new(std::sync::Mutex::new(
        crate::afxdp::types::FastMap::default(),
    ));
    let indexes = SharedSessionOwnerRgIndexes::default();

    // Install-time reverse row (rev_packets 0): NOT reply proof.
    let mut meta = crate::session::SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false,
        ingress_zone: TEST_WAN_ZONE_ID,
        egress_zone: TEST_LAN_ZONE_ID,
        ingress_zone_check: 0,
        egress_zone_check: 0,
        ingress_ifindex: 0,
        ingress_vlan_id: 0,
        forward_ingress_vlan_id: None,
        owner_rg_id: 0,
        fabric_ingress: false,
        is_reverse: true,
        nat64_reverse: None,
        log_session_init: false,
        log_session_close: false,
        policy_id: 0,
        inactivity_timeout_ns: None,
        policy_counter_idx: 0,
        policy_counter: None,
        nat_scope_ifindex: None,
    };
    let decision = {
        let sessions = SessionTable::new();
        let _ = sessions;
        crate::session::SessionDecision {
            resolution: crate::afxdp::ForwardingResolution {
                disposition: crate::afxdp::ForwardingDisposition::ForwardCandidate,
                local_ifindex: 0,
                egress_ifindex: 12,
                tx_ifindex: 12,
                tunnel_endpoint_id: 0,
                next_hop: Some(std::net::IpAddr::V4(V4::new(172, 16, 50, 1))),
                neighbor_mac: Some([0, 1, 2, 3, 4, 5]),
                src_mac: None,
                tx_vlan_id: 0,
                source_ifindex: 0,
                route_mtu: 0,
                transport_route_mtu: 0,
                outer_egress_ifindex: 0,
            },
            nat,
            install_table_domain: 0,
            install_table_check: 0,
        }
    };
    let reverse_entry = |rev_packets: u64| SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
        sibling_last_seen_ns: 0, last_served_ns: 0,
        key: reverse_key.clone(),
        decision,
        metadata: meta.clone(),
        persistent_lease_hold: None,
        source_nat_static: None,
        leak_incarnation: 0,
        origin: SessionOrigin::ReverseFlow,
        protocol: crate::ip_proto::PROTO_UDP,
        tcp_flags: 0,
        generation: 0,
        session_id: 7,
        tcp_close_class: 0,
        tcp_handshake_state: 0,
        pptp_call_ids: 0,
        rev_packets,
        fwd_packets: 0,
    };
    crate::afxdp::shared_ops::publish_shared_session(
        &shared_sessions,
        &shared_nat,
        &shared_wire,
        &indexes,
        &reverse_entry(0),
    );
    assert!(
        !crate::afxdp::shared_ops::shared_session_replied(&shared_sessions, &forward_key, nat),
        "install-time reverse row with rev_packets 0 is not reply proof"
    );

    // Worker B accounts the reply on its own table, then publishes the
    // reverse row stamped from B's forward entry — the fold-3 fix.
    let mut worker_b = SessionTable::new();
    let now = 1_000_000_000u64;
    assert!(worker_b.install_with_protocol(
        forward_key.clone(),
        decision,
        {
            let mut m = meta.clone();
            m.is_reverse = false;
            m.ingress_zone = TEST_LAN_ZONE_ID;
            m.egress_zone = TEST_WAN_ZONE_ID;
            m
        },
        now,
        crate::ip_proto::PROTO_UDP,
        0,
    ));
    let rev_meta = meta.clone();
    assert!(worker_b.install_with_protocol(
        reverse_key.clone(),
        decision,
        rev_meta.clone(),
        now,
        crate::ip_proto::PROTO_UDP,
        0,
    ));
    worker_b.account_packet(&reverse_key, 100, 0, 0);
    assert!(
        worker_b.session_replied(&forward_key),
        "B saw the reply locally"
    );
    let stamped = worker_b.rev_packets_wire_for(&forward_key);
    assert_eq!(stamped, 1, "B's forward entry folded one reverse packet");
    crate::afxdp::shared_ops::publish_shared_session(
        &shared_sessions,
        &shared_nat,
        &shared_wire,
        &indexes,
        &reverse_entry(stamped),
    );

    // Worker A never accounted anything; shared evidence alone retains.
    let worker_a = SessionTable::new();
    assert!(
        !worker_a.session_replied(&forward_key),
        "A has no local reply evidence"
    );
    assert!(
        crate::afxdp::shared_ops::shared_session_replied(&shared_sessions, &forward_key, nat),
        "cross-worker reply proof: B's stamped reverse row retains the victim on A"
    );
    meta.is_reverse = false;
    let _ = meta;
}

/// #17012: ForwardCandidate must refuse a new flow when the all-victim shed
/// lease is contended. MissingNeighbor already had this policy (#14661),
/// but transit's copy proceeded to install after a failed shed lease,
/// potentially colliding with the still-published victim identity.
#[test]
fn txn_pressure_shed_lease_failure_refuses_new_syn_17012() {
    fn key(port: u16) -> SessionKey {
        SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_TCP,
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            src_port: port,
            dst_port: 443,
            discriminator: Default::default(),
            routing_domain: 0,
        }
    }

    let forwarding = build_forwarding_state(&nat_snapshot());
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();
    sessions.set_max_sessions_for_test(2);
    let victim = key(31_001);
    let decision = tunnel_marked_decision(ForwardingDisposition::ForwardCandidate);
    let mut victim_metadata = icmp_err_metadata();
    victim_metadata.is_reverse = false;
    let mut reverse_metadata = victim_metadata.clone();
    reverse_metadata.is_reverse = true;
    let victim_reverse = crate::session::reverse_session_key(&victim, decision.nat);
    assert!(sessions.install_with_protocol(
        victim.clone(),
        decision,
        victim_metadata,
        1_000_000_000,
        PROTO_TCP,
        TCP_FLAG_SYN,
    ));
    assert!(sessions.install_with_protocol(
        victim_reverse,
        decision,
        reverse_metadata,
        1_000_000_000,
        PROTO_TCP,
        TCP_FLAG_SYN,
    ));
    assert_eq!(sessions.len(), 2);
    let _held = crate::afxdp::bpf_map::global_tuple_gate()
        .acquire_lease([victim.clone()])
        .expect("hold the victim tuple lease");

    let frame = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(8, 8, 8, 8),
        31_002,
        443,
        TCP_FLAG_SYN,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let meta = txn_meta_v4(24, TCP_FLAG_SYN, frame.len() as u16);
    let (batch, dbg) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame,
        meta,
        true,
    );
    let deferred_sheds = sessions.take_deferred_pressure_shed();
    assert_eq!(
        deferred_sheds.len(),
        2,
        "holding one victim tuple must force the all-key lease to defer the pair"
    );
    assert_eq!(dbg.tx, 0, "contended shed lease must refuse the new SYN");
    assert_eq!(batch.session_creates, 0, "refused SYN must not install");
    assert_eq!(
        sessions.len(),
        0,
        "victim is locally removed; new pair is refused"
    );
    assert_eq!(sessions.admission_refused(), 1);
}
