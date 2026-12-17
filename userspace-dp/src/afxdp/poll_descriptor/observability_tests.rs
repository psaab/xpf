use super::*;
use crate::afxdp::trace::{TraceSessionConfig, TraceStageKind, TraceStageOutcome, TraceVerdict};
use crate::afxdp::types::{ForwardingDisposition, ForwardingResolution, ForwardingState};
use crate::nat::NatDecision;
use crate::session::{SessionKey, SessionMetadata, SessionOrigin, TunnelDiscriminator};
use std::net::{IpAddr, Ipv4Addr};

fn test_forward_decision(egress_ifindex: i32) -> SessionDecision {
    SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex,
            tx_ifindex: egress_ifindex,
            tunnel_endpoint_id: 0,
            next_hop: None,
            neighbor_mac: None,
            src_mac: None,
            tx_vlan_id: 0,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 0,
            outer_egress_ifindex: 0,
        },
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    }
}

fn test_session_metadata(policy_id: u32, egress_zone: u32) -> SessionMetadata {
    SessionMetadata {
        peer_egress_ifindex: None,
        forward_wire_alias_origin: false,
        ingress_zone: 1,
        egress_zone,
        ingress_zone_check: 0,
        egress_zone_check: 0,
        ingress_ifindex: 10,
        ingress_vlan_id: 0,
        forward_ingress_vlan_id: None,
        owner_rg_id: 0,
        fabric_ingress: false,
        is_reverse: false,
        nat64_reverse: None,
        log_session_init: false,
        log_session_close: false,
        policy_id,
        inactivity_timeout_ns: None,
        policy_counter_idx: 0,
        policy_counter: None,
        nat_scope_ifindex: None,
    }
}

#[test]
fn trace_decision_cold_reports_miss_on_new_flow_then_hit_on_warm_19681() {
    let obs = ObservabilityHub::new();
    obs.arm_trace(TraceSessionConfig::default(), 1_000_000_000);

    let src = IpAddr::V4(Ipv4Addr::new(10, 0, 1, 5));
    let dst = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
    let key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: 6,
        src_ip: src,
        dst_ip: dst,
        src_port: 40000,
        dst_port: 443,
        routing_domain: 0,
        discriminator: TunnelDiscriminator::None,
    };
    let flow = SessionFlow {
        src_ip: src,
        dst_ip: dst,
        forward_key: key.clone(),
    };
    let decision = test_forward_decision(20);

    // Simulate the cold-miss path: session is installed in SessionTable BEFORE
    // trace_decision_cold runs, while pre-install lookup returned Miss.
    let mut sessions = SessionTable::new();
    assert!(sessions.install_with_protocol_with_origin_and_source_nat(
        key.clone(),
        decision,
        test_session_metadata(0, 0),
        SessionOrigin::ForwardFlow,
        1_000_000_100,
        6,
        0x02,
        None,
    ));
    let installed_sid = sessions.session_id_for(&key);
    assert_ne!(installed_sid, 0);

    let fwd = ForwardingState::default();
    let meta = UserspaceDpMeta {
        ingress_ifindex: 10,
        protocol: 6,
        pkt_len: 128,
        ..UserspaceDpMeta::default()
    };

    // Packet 1 (cold miss + install): must record SessionLookup::Miss with installed_sid.
    let b1 = PacketTraceBuilder::start_from_flow(
        &obs,
        1_000_000_200,
        0,
        10,
        10,
        0,
        meta,
        &fwd,
        None,
        Some(&flow),
        false,
    )
    .expect("start trace 1");
    trace_decision_cold(
        &obs,
        b1,
        &decision,
        Some(&flow),
        &sessions,
        false,
        None,
        1_000_000_300,
    );

    // Packet 2 (warm session hit): must record SessionLookup::Hit with the same installed_sid.
    let b2 = PacketTraceBuilder::start_from_flow(
        &obs,
        1_000_000_400,
        0,
        10,
        10,
        0,
        meta,
        &fwd,
        None,
        Some(&flow),
        false,
    )
    .expect("start trace 2");
    trace_decision_cold(
        &obs,
        b2,
        &decision,
        Some(&flow),
        &sessions,
        true,
        None,
        1_000_000_500,
    );

    let snap = obs.trace_snapshot(1_000_000_600);
    assert_eq!(snap.records.len(), 2);

    let cold = &snap.records[0];
    assert!(
        !cold.session_hit,
        "first packet must NOT be labeled session_hit=true"
    );
    assert_eq!(cold.session_id, installed_sid);
    let cold_stage = cold.stages[..cold.stage_count as usize]
        .iter()
        .find(|s| s.stage == TraceStageKind::SessionLookup)
        .expect("SessionLookup stage present on cold packet");
    assert_eq!(cold_stage.outcome, TraceStageOutcome::Miss);

    let warm = &snap.records[1];
    assert!(
        warm.session_hit,
        "warm table-hit packet must be session_hit=true"
    );
    assert_eq!(warm.session_id, installed_sid);
    let warm_stage = warm.stages[..warm.stage_count as usize]
        .iter()
        .find(|s| s.stage == TraceStageKind::SessionLookup)
        .expect("SessionLookup stage present on warm packet");
    assert_eq!(warm_stage.outcome, TraceStageOutcome::Hit);
}

#[test]
fn live_trace_records_policy_id_and_egress_zone_on_cold_and_cached_hits_19682() {
    let obs = ObservabilityHub::new();
    obs.arm_trace(TraceSessionConfig::default(), 1_000_000_000);

    let src = IpAddr::V4(Ipv4Addr::new(10, 0, 1, 5));
    let dst = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
    let key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: 6,
        src_ip: src,
        dst_ip: dst,
        src_port: 41000,
        dst_port: 443,
        routing_domain: 0,
        discriminator: TunnelDiscriminator::None,
    };
    let flow = SessionFlow {
        src_ip: src,
        dst_ip: dst,
        forward_key: key.clone(),
    };
    let decision = test_forward_decision(20);
    let sess_meta = test_session_metadata(77, 4);

    let mut sessions = SessionTable::new();
    assert!(sessions.install_with_protocol_with_origin_and_source_nat(
        key.clone(),
        decision,
        sess_meta,
        SessionOrigin::ForwardFlow,
        1_000_000_100,
        6,
        0x02,
        None,
    ));

    let fwd = ForwardingState::default();
    let meta = UserspaceDpMeta {
        ingress_ifindex: 10,
        protocol: 6,
        pkt_len: 128,
        ..UserspaceDpMeta::default()
    };

    // 1. Cold new-flow trace carrying evaluated policy_id=77, egress_zone=4.
    let b_cold = PacketTraceBuilder::start_from_flow(
        &obs,
        1_000_000_200,
        0,
        10,
        10,
        0,
        meta,
        &fwd,
        None,
        Some(&flow),
        false,
    )
    .expect("start cold");
    trace_decision_cold(
        &obs,
        b_cold,
        &decision,
        Some(&flow),
        &sessions,
        false,
        Some((TraceStageOutcome::Permit, 77, 4)),
        1_000_000_300,
    );

    // 2. Flow-cache hit trace recovers saved policy_id=77 and egress_zone=4
    // from session metadata without reevaluating policy.
    let cache = FlowCache::new();
    let b_cached = PacketTraceBuilder::start_from_flow(
        &obs,
        1_000_000_400,
        0,
        10,
        10,
        0,
        meta,
        &fwd,
        None,
        Some(&flow),
        false,
    )
    .expect("start cached");
    trace_flow_cache_hit_cold(
        &obs,
        Box::new(b_cached),
        &cache,
        10,
        &sessions,
        10,
        Some(&flow),
        FlowCacheTraceOutcome::Forwarded,
        1_000_000_500,
    );

    let snap = obs.trace_snapshot(1_000_000_600);
    assert_eq!(snap.records.len(), 2);
    for (idx, rec) in snap.records.iter().enumerate() {
        assert_eq!(rec.policy_id, 77, "record {idx} missing policy_id");
        assert_eq!(rec.egress_zone_id, 4, "record {idx} missing egress_zone_id");
        let pstage = rec.stages[..rec.stage_count as usize]
            .iter()
            .find(|s| s.stage == TraceStageKind::Policy)
            .expect("Policy stage must be recorded");
        assert_eq!(pstage.outcome, TraceStageOutcome::Permit);
        assert_eq!(pstage.detail_a, 77);
        assert_eq!(pstage.detail_c, 4);
    }

    // 3. Cold miss-path PolicyDenied + Reject must map to TraceDropReason::PolicyReject.
    let mut reject_dec = decision;
    reject_dec.resolution.disposition = ForwardingDisposition::PolicyDenied;
    let b_rej = PacketTraceBuilder::start_from_flow(
        &obs,
        1_000_000_700,
        0,
        10,
        10,
        0,
        meta,
        &fwd,
        None,
        Some(&flow),
        false,
    )
    .expect("start reject");
    trace_decision_cold(
        &obs,
        b_rej,
        &reject_dec,
        Some(&flow),
        &sessions,
        false,
        Some((TraceStageOutcome::Reject, 88, 4)),
        1_000_000_800,
    );
    let snap2 = obs.trace_snapshot(1_000_000_900);
    let rej_rec = snap2.records.last().expect("reject record");
    assert_eq!(rej_rec.policy_id, 88);
    assert_eq!(rej_rec.drop_reason, TraceDropReason::PolicyReject);
}

#[test]
fn input_filter_accept_discard_and_reject_commit_exact_trace_verdicts_19684() {
    let obs = ObservabilityHub::new();
    obs.arm_trace(TraceSessionConfig::default(), 1_000_000_000);

    let src = IpAddr::V4(Ipv4Addr::new(10, 0, 1, 5));
    let dst = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
    let key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: 6,
        src_ip: src,
        dst_ip: dst,
        src_port: 42000,
        dst_port: 443,
        routing_domain: 0,
        discriminator: TunnelDiscriminator::None,
    };
    let flow = SessionFlow {
        src_ip: src,
        dst_ip: dst,
        forward_key: key.clone(),
    };
    let decision = test_forward_decision(20);
    let mut sessions = SessionTable::new();
    assert!(sessions.install_with_protocol_with_origin_and_source_nat(
        key.clone(),
        decision,
        test_session_metadata(0, 0),
        SessionOrigin::ForwardFlow,
        1_000_000_050,
        6,
        0x02,
        None,
    ));
    let sid = sessions.session_id_for(&key);
    let fwd = ForwardingState::default();
    let meta = UserspaceDpMeta {
        ingress_ifindex: 10,
        protocol: 6,
        pkt_len: 128,
        ..UserspaceDpMeta::default()
    };
    let batch = PollBatchObs {
        obs: Some(&obs),
        mask: OBS_BIT_TRACE,
        prof: None,
        worker_id: 0,
        now_ns: 1_000_000_200,
    };

    // 1. Cold-path discard commits exactly once with InputFilter:Deny + InputFilterDiscard.
    let mut t1 = batch.start_trace(10, 10, 0, meta, &fwd, None, Some(&flow), false);
    batch.trace_input_filter_drop(&mut t1, crate::filter::FilterAction::Discard, None);
    assert!(t1.is_none(), "builder must be consumed after drop commit");

    // 2. Established-path reject commits with SessionLookup:Hit + InputFilter:Reject + InputFilterReject
    //    and preserves the pre-revocation session_id even after the session is deleted.
    let mut t2 = batch.start_trace(10, 10, 0, meta, &fwd, None, Some(&flow), false);
    batch.trace_input_filter_drop(
        &mut t2,
        crate::filter::FilterAction::Reject(crate::filter::RejectMessage::ADMIN_PROHIBITED),
        Some(sid),
    );
    assert!(t2.is_none());

    // 3. Accepted input filter records InputFilter:Permit and continues to trace_decision.
    let mut t3 = batch.start_trace(10, 10, 0, meta, &fwd, None, Some(&flow), false);
    PollBatchObs::trace_input_filter_pass(&mut t3);
    batch.trace_decision(&mut t3, &decision, Some(&flow), &sessions, true, None);
    assert!(t3.is_none());

    let snap = obs.trace_snapshot(1_000_000_300);
    assert_eq!(snap.records.len(), 3);

    // Verify cold discard
    let r1 = &snap.records[0];
    assert_eq!(r1.verdict, TraceVerdict::Drop);
    assert_eq!(r1.drop_reason, TraceDropReason::InputFilterDiscard);
    let s1 = r1.stages[..r1.stage_count as usize]
        .iter()
        .find(|s| s.stage == TraceStageKind::InputFilter)
        .expect("InputFilter stage on cold discard");
    assert_eq!(s1.outcome, TraceStageOutcome::Deny);

    // Verify established reject
    let r2 = &snap.records[1];
    assert_eq!(r2.verdict, TraceVerdict::Drop);
    assert_eq!(r2.drop_reason, TraceDropReason::InputFilterReject);
    assert!(r2.session_hit);
    assert_eq!(r2.session_id, sid);
    let s2 = r2.stages[..r2.stage_count as usize]
        .iter()
        .find(|s| s.stage == TraceStageKind::InputFilter)
        .expect("InputFilter stage on established reject");
    assert_eq!(s2.outcome, TraceStageOutcome::Reject);

    // Verify accepted packet includes InputFilter:Permit and Forward verdict
    let r3 = &snap.records[2];
    assert_eq!(r3.verdict, TraceVerdict::Forward);
    let s3 = r3.stages[..r3.stage_count as usize]
        .iter()
        .find(|s| s.stage == TraceStageKind::InputFilter)
        .expect("InputFilter stage on accepted packet");
    assert_eq!(s3.outcome, TraceStageOutcome::Permit);
}

#[test]
fn flow_cache_trace_reports_ttl_expiry_policer_drop_and_unknown_truthfully_19685() {
    let obs = ObservabilityHub::new();
    obs.arm_trace(TraceSessionConfig::default(), 1_000_000_000);

    let src = IpAddr::V4(Ipv4Addr::new(10, 0, 1, 5));
    let dst = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
    let key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: 17,
        src_ip: src,
        dst_ip: dst,
        src_port: 43000,
        dst_port: 53,
        routing_domain: 0,
        discriminator: TunnelDiscriminator::None,
    };
    let flow = SessionFlow {
        src_ip: src,
        dst_ip: dst,
        forward_key: key.clone(),
    };
    let decision = test_forward_decision(20);
    let mut sessions = SessionTable::new();
    let sess_meta = test_session_metadata(55, 3);
    assert!(sessions.install_with_protocol_with_origin_and_source_nat(
        key.clone(),
        decision,
        sess_meta,
        SessionOrigin::ForwardFlow,
        1_000_000_050,
        17,
        0,
        None,
    ));
    let cache = FlowCache::new();
    let fwd = ForwardingState::default();
    let meta = UserspaceDpMeta {
        ingress_ifindex: 10,
        protocol: 17,
        pkt_len: 128,
        ..UserspaceDpMeta::default()
    };

    let outcomes = [
        FlowCacheTraceOutcome::TtlExceededReply,
        FlowCacheTraceOutcome::OutputPolicerDrop,
        FlowCacheTraceOutcome::Unknown,
    ];
    for (i, outcome) in outcomes.into_iter().enumerate() {
        let b = PacketTraceBuilder::start_from_flow(
            &obs,
            1_000_000_100 + i as u64,
            0,
            10,
            10,
            0,
            meta,
            &fwd,
            None,
            Some(&flow),
            false,
        )
        .expect("start trace");
        trace_flow_cache_hit_cold(
            &obs,
            Box::new(b),
            &cache,
            10,
            &sessions,
            10,
            Some(&flow),
            outcome,
            1_000_000_200 + i as u64,
        );
    }

    let snap = obs.trace_snapshot(1_000_000_300);
    assert_eq!(snap.records.len(), 3);

    let ttl_rec = &snap.records[0];
    assert!(ttl_rec.session_hit);
    assert_eq!(ttl_rec.verdict, TraceVerdict::Drop);
    assert_eq!(ttl_rec.drop_reason, TraceDropReason::TtlExceeded);
    assert_eq!(ttl_rec.policy_id, 55);

    let pol_rec = &snap.records[1];
    assert!(pol_rec.session_hit);
    assert_eq!(pol_rec.verdict, TraceVerdict::Drop);
    assert_eq!(pol_rec.drop_reason, TraceDropReason::OutputFilterDiscard);
    assert!(
        pol_rec.stages[..pol_rec.stage_count as usize]
            .iter()
            .any(
                |s| s.stage == TraceStageKind::OutputFilter && s.outcome == TraceStageOutcome::Drop
            )
    );

    let unk_rec = &snap.records[2];
    assert_eq!(unk_rec.verdict, TraceVerdict::Unknown);
}

#[test]
fn flow_cache_hit_attributes_lookup_filter_and_rewrite_separately_19689() {
    use super::super::flow_cache_hit::{
        FlowCacheHitHints, FlowCacheOutcome, InlineTxBindings, InlineTxTarget, stage_flow_cache_hit,
    };
    use crate::afxdp::flow_cache::{FlowCacheEntry, FlowCacheStamp, RewriteDescriptor};
    use crate::afxdp::types::{
        DebugPollCounters, EgressInterface, LearnedNeighborDedup, MirrorTargetMap, ValidationState,
        WorkerBindingLookup,
    };
    use crate::afxdp::umem::UmemAreaHandle;
    use crate::afxdp::worker::BindingWorker;
    use crate::afxdp::{
        BatchCounters, CachedTxSelectionDescriptor, ExceptionEventRing, ForwardingActiveRgs,
        HAGroupRuntime, LocalTunnelDelivery, MAX_RG_EPOCHS, ShardedNeighborMap,
        ShardedSharedSessions, SharedSessionOwnerRgIndexes, TelemetryContext, USERSPACE_META_MAGIC,
        USERSPACE_META_VERSION, WorkerCommandQueues, WorkerContext,
    };
    use crate::xsk_ffi::xdp::XdpDesc;
    use arc_swap::ArcSwap;
    use std::collections::BTreeMap;
    use std::sync::atomic::AtomicU32;
    use std::sync::{Arc, Mutex};

    let src = IpAddr::V4(Ipv4Addr::new(10, 0, 1, 100));
    let dst = IpAddr::V4(Ipv4Addr::new(172, 16, 50, 200));
    let key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: 17,
        src_ip: src,
        dst_ip: dst,
        src_port: 41000,
        dst_port: 53,
        routing_domain: 0,
        discriminator: TunnelDiscriminator::None,
    };
    let flow = SessionFlow {
        src_ip: src,
        dst_ip: dst,
        forward_key: key.clone(),
    };

    // Build minimal valid Ethernet + IPv4 + UDP frame.
    let mut frame = Vec::new();
    frame.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef, 0x00, 0x01]);
    frame.extend_from_slice(&[0x02, 0xbf, 0x72, 0x00, 0x01, 0x01]);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    let total_len = (20 + 8 + 4) as u16;
    let mut ip = [0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&total_len.to_be_bytes());
    ip[8] = 64;
    ip[9] = 17;
    ip[12..16].copy_from_slice(&[10, 0, 1, 100]);
    ip[16..20].copy_from_slice(&[172, 16, 50, 200]);
    frame.extend_from_slice(&ip);
    frame.extend_from_slice(&41000u16.to_be_bytes());
    frame.extend_from_slice(&53u16.to_be_bytes());
    frame.extend_from_slice(&12u16.to_be_bytes());
    frame.extend_from_slice(&0u16.to_be_bytes());
    frame.extend_from_slice(b"prof");

    let meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        l3_offset: 14,
        l4_offset: 34,
        addr_family: libc::AF_INET as u8,
        protocol: 17,
        pkt_len: frame.len() as u16,
        ingress_ifindex: 10,
        ..UserspaceDpMeta::default()
    };

    let mut decision = test_forward_decision(10);
    decision.resolution.neighbor_mac = Some([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    decision.resolution.src_mac = Some([0x02, 0xbf, 0x72, 0x00, 0x01, 0x01]);
    decision.resolution.route_mtu = 1500;
    let sess_meta = test_session_metadata(10, 2);

    let mut forwarding = ForwardingState::default();
    forwarding.egress.insert(
        10,
        EgressInterface {
            bind_ifindex: 10,
            vlan_id: 0,
            mtu: 1500,
            src_mac: [0x02, 0xbf, 0x72, 0x00, 0x01, 0x01],
            zone_id: 2,
            redundancy_group: 0,
            primary_v4: Some(Ipv4Addr::new(10, 0, 1, 1)),
            primary_v6: None,
        },
    );
    let descriptor = RewriteDescriptor {
        dst_mac: [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
        src_mac: [0x02, 0xbf, 0x72, 0x00, 0x01, 0x01],
        fabric_redirect: false,
        tx_vlan_id: 0,
        ether_type: 0x0800,
        eth_header: [0; 18],
        eth_len: 0,
        rewrite_src_ip: None,
        rewrite_dst_ip: None,
        rewrite_src_port: None,
        rewrite_dst_port: None,
        ip_csum_delta: 0,
        l4_csum_delta: 0,
        egress_ifindex: 10,
        tx_ifindex: 10,
        target_binding_index: Some(0),
        input_filter_log: None,
        input_filter_counters: crate::filter::CachedFilterCounters::default(),
        tx_selection: CachedTxSelectionDescriptor::default(),
        nat64: false,
        nptv6: false,
        apply_nat_on_fabric: false,
        last_queue_id: None,
    };

    let mut sessions = SessionTable::new();
    assert!(sessions.install_with_protocol_with_origin_and_source_nat(
        key.clone(),
        decision,
        sess_meta.clone(),
        SessionOrigin::ForwardFlow,
        1_000_000_000,
        17,
        0,
        None,
    ));
    let mut b_in = BindingWorker::new_for_mirror_test(0, 0, 10, 0);
    b_in.flow.flow_cache.insert(FlowCacheEntry {
        key: key.clone(),
        ingress_ifindex: 10,
        logical_ingress_ifindex: 10,
        decision,
        metadata: sess_meta,
        descriptor,
        stamp: FlowCacheStamp {
            config_generation: 0,
            fib_generation: 0,
            owner_rg_id: 0,
            owner_rg_epoch: 0,
            owner_rg_lease_until: 0,
        },
        policy_deny: None,
        deny_expires_at_secs: 0,
        cluster_terminal_source_ifindex: 0,
        cluster_terminal_stamp_owner_rg: 0,
        observed_bytes: 0,
        last_used_epoch: 0,
        fwd_group_decision: 0,
        neighbor_mac_epoch: 0,
        neighbor_shard: crate::afxdp::flow_cache::NEIGHBOR_SHARD_NONE,
        fabric_established: false,
        dest_owner_memo: Default::default(),
        backing_install_epoch: crate::session::PROBE_ANY_INCARNATION,
        backing_handle_hint: std::cell::Cell::new(u32::MAX),
        backing_fwd_handle_hint: std::cell::Cell::new(u32::MAX),
    });

    let area = UmemAreaHandle::from_umem(&b_in.umem);
    let frame_offset = 0u64;
    unsafe {
        area.area()
            .slice_mut_unchecked(frame_offset as usize, frame.len())
            .expect("umem slice")
            .copy_from_slice(&frame);
    }
    let desc = XdpDesc {
        addr: frame_offset,
        len: frame.len() as u32,
        options: 0,
    };
    let lookup = WorkerBindingLookup::from_bindings(std::slice::from_ref(&b_in));
    let mirror_targets = MirrorTargetMap::default();
    let ident = b_in.identity();
    let live = Arc::clone(&b_in.live);
    let ha_state = BTreeMap::<i32, HAGroupRuntime>::new();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::default());
    let shared_sessions = Arc::new(ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(crate::afxdp::FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(crate::afxdp::FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let ike_exchanges = Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new());
    let local_tunnel_deliveries: Arc<ArcSwap<BTreeMap<i32, LocalTunnelDelivery>>> =
        Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let last_resolution = Arc::new(Mutex::new(None));
    let peer_worker_commands = Vec::new();
    let worker_commands_by_id = WorkerCommandQueues::new(BTreeMap::new());
    let pptp_control = Arc::new(crate::session::pptp_control::PptpControlInbox::default());
    let rg_epochs: [AtomicU32; MAX_RG_EPOCHS] = std::array::from_fn(|_| AtomicU32::new(0));
    let fresh_active_rgs = ForwardingActiveRgs::new();
    let worker_ctx = WorkerContext {
        ident: &ident,
        binding_lookup: &lookup,
        mirror_targets: &mirror_targets,
        forwarding: &forwarding,
        ha_state: &ha_state,
        forwarding_active_rgs: &fresh_active_rgs,
        dynamic_neighbors: &dynamic_neighbors,
        pptp_control: &pptp_control,
        neighbor_resolver: None,
        shared_sessions: &shared_sessions,
        shared_nat_sessions: &shared_nat_sessions,
        shared_forward_wire_sessions: &shared_forward_wire_sessions,
        shared_owner_rg_indexes: &shared_owner_rg_indexes,
        ike_exchanges: &ike_exchanges,
        slow_path: None,
        event_stream: None,
        local_tunnel_deliveries: &local_tunnel_deliveries,
        recent_exceptions: &recent_exceptions,
        last_resolution: &last_resolution,
        peer_worker_commands: &peer_worker_commands,
        worker_commands_by_id: &worker_commands_by_id,
        rg_epochs: &rg_epochs,
        cold_path_sample_mask: 0,
    };

    let obs = ObservabilityHub::new();
    obs.arm_profile(1, 10, true, 1_000_000_000);
    let mut acc = obs
        .maybe_begin_profile_batch(0, 1_000_000_100)
        .expect("begin profile batch");

    let mut inline_tx = InlineTxBindings {
        ingress: InlineTxTarget {
            tx_pipeline: &mut b_in.tx_pipeline,
            tx_counters: &mut b_in.tx_counters,
        },
        left: &mut [],
        right: &mut [],
    };
    let mut mirror_sample_counter = 0u64;
    let mut owned_packet_frame = None;
    let mut last_learned_neighbor = LearnedNeighborDedup::default();
    let mut dbg = DebugPollCounters::default();
    let mut counters = BatchCounters::default();
    let mut telemetry = TelemetryContext {
        dbg: &mut dbg,
        counters: &mut counters,
    };
    let raw_frame = area
        .area()
        .slice(frame_offset as usize, frame.len())
        .expect("raw frame");

    // 1. Flow-cache HIT must attribute SessionLookup, Filter, and Rewrite separately.
    let out_hit = stage_flow_cache_hit(
        &mut b_in.flow,
        &mut inline_tx,
        &mut b_in.scratch,
        &mut mirror_sample_counter,
        &live,
        0,
        0,
        &b_in.umem,
        desc,
        &area,
        raw_frame,
        &mut owned_packet_frame,
        meta,
        &flow,
        false,
        None,
        false,
        false,
        ValidationState::default(),
        &mut sessions,
        crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD,
        -1,
        1_000_000_200,
        1,
        &worker_ctx,
        &mut last_learned_neighbor,
        &mut telemetry,
        FlowCacheHitHints {
            logical_ingress_ifindex: Some(10),
            profile_acc: Some(&mut acc),
            ..FlowCacheHitHints::default()
        },
    );
    assert!(matches!(out_hit, FlowCacheOutcome::Consumed));

    // 2. Flow-cache MISS (FallThrough) must NOT charge Filter or Rewrite (nor double-charge SessionLookup).
    let mut miss_key = key.clone();
    miss_key.src_port = 49999;
    let miss_flow = SessionFlow {
        src_ip: src,
        dst_ip: dst,
        forward_key: miss_key,
    };
    let out_miss = stage_flow_cache_hit(
        &mut b_in.flow,
        &mut inline_tx,
        &mut b_in.scratch,
        &mut mirror_sample_counter,
        &live,
        0,
        0,
        &b_in.umem,
        desc,
        &area,
        raw_frame,
        &mut owned_packet_frame,
        meta,
        &miss_flow,
        false,
        None,
        false,
        false,
        ValidationState::default(),
        &mut sessions,
        crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD,
        -1,
        1_000_000_300,
        1,
        &worker_ctx,
        &mut last_learned_neighbor,
        &mut telemetry,
        FlowCacheHitHints {
            logical_ingress_ifindex: Some(10),
            profile_acc: Some(&mut acc),
            ..FlowCacheHitHints::default()
        },
    );
    assert!(matches!(out_miss, FlowCacheOutcome::FallThrough));

    obs.flush_profile_batch(acc, 0);
    let snap = obs.profile_snapshot(1_000_000_400);
    let sl = snap
        .stages
        .iter()
        .find(|r| r.stage == "session_lookup")
        .unwrap();
    let flt = snap.stages.iter().find(|r| r.stage == "filter").unwrap();
    let rw = snap.stages.iter().find(|r| r.stage == "rewrite").unwrap();
    assert_eq!(sl.calls, 1, "exactly 1 SessionLookup call on cache hit");
    assert_eq!(sl.packets, 1);
    assert_eq!(
        flt.calls, 1,
        "cached filter replay must be charged to Filter"
    );
    assert_eq!(flt.packets, 1);
    assert_eq!(rw.calls, 1, "inline rewrite must be charged to Rewrite");
    assert_eq!(rw.packets, 1);
}

#[test]
fn poll_batch_obs_and_boxed_trace_builder_stack_footprint_pinned() {
    // Option<Box<PacketTraceBuilder>> must stay niche-optimized to a single
    // pointer width (8 bytes on 64-bit) instead of 696 bytes on stack.
    assert_eq!(
        core::mem::size_of::<Option<Box<PacketTraceBuilder>>>(),
        core::mem::size_of::<usize>(),
        "Option<Box<PacketTraceBuilder>> must be a single pointer on stack"
    );
    // PollBatchObs boxes BatchStageAccumulator only when armed so the
    // per-RX-batch stack state stays <= 32 bytes (down from 232 bytes).
    assert!(
        core::mem::size_of::<PollBatchObs<'_>>() <= 32,
        "PollBatchObs<'_> size {} exceeds 32-byte stack budget",
        core::mem::size_of::<PollBatchObs<'_>>()
    );
}
