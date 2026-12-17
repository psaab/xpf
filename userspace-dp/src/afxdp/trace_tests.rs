use super::*;
use crate::afxdp::capture::CapturePrefixFilter;
use std::net::{Ipv4Addr, Ipv6Addr};

#[test]
fn trace_builder_records_full_pipeline_ipv4_and_ipv6_with_pre_post_rewrite() {
    let hub = TraceHub::new();
    let mut cfg = TraceSessionConfig::default();
    cfg.max_packets = 4;
    cfg.timeout_secs = 30;
    cfg.filter.protocol = 6;
    cfg.filter.src = CapturePrefixFilter::parse("10.0.1.0/24").unwrap();
    cfg.filter.dst_port = 443;
    hub.arm(cfg, 1_000_000_000);

    // Non-matching port does not allocate a trace builder.
    assert!(
        hub.maybe_start_packet(
            1_000_001_000,
            0,
            10,
            1,
            100,
            2,
            6,
            IpAddr::V4(Ipv4Addr::new(10, 0, 1, 5)),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
            40000,
            80,
            128,
        )
        .is_none()
    );

    // Matching packet records every stage verdict including SNAT pre/post 5-tuple.
    let mut builder = hub
        .maybe_start_packet(
            1_000_002_000,
            1,
            10,
            1,
            100,
            2,
            6,
            IpAddr::V4(Ipv4Addr::new(10, 0, 1, 5)),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
            40000,
            443,
            128,
        )
        .expect("matching IPv4 TCP/443 packet should trace");

    builder.record_screen(true, 0);
    builder.record_input_filter(TraceStageOutcome::Permit, 1, 2);
    builder.record_session(false, 42, false);
    builder.record_nat(
        TRACE_NAT_SNAT,
        7,
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
        50123,
        443,
    );
    builder.record_policy(TraceStageOutcome::Permit, 11, 3);
    builder.record_fib(
        TraceStageOutcome::Hit,
        0,
        20,
        Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 254))),
    );
    builder.record_egress(TraceVerdict::Forward, 20, 2);
    assert!(builder.commit(&hub, 1_000_003_000));

    let snap = hub.snapshot(1_000_004_000);
    assert!(snap.armed);
    assert_eq!(snap.records.len(), 1);
    let r = &snap.records[0];
    assert_eq!(r.seq, 1);
    assert_eq!(r.worker_id, 1);
    assert_eq!(r.vlan_id, 100);
    assert_eq!(r.ingress_zone_id, 2);
    assert_eq!(r.egress_zone_id, 3);
    assert_eq!(ip_bytes_to_string(r.addr_family, &r.src_ip), "10.0.1.5");
    assert_eq!(
        ip_bytes_to_string(r.addr_family, &r.nat_src_ip),
        "203.0.113.1"
    );
    assert_eq!(r.src_port, 40000);
    assert_eq!(r.nat_src_port, 50123);
    assert!(r.nat_applied);
    assert_eq!(nat_kind_label(r.nat_kind), "snat");
    assert_eq!(r.policy_id, 11);
    assert_eq!(r.egress_ifindex, 20);
    assert_eq!(r.egress_cos_queue, 2);
    assert_eq!(r.verdict, TraceVerdict::Forward);
    assert_eq!(r.drop_reason, TraceDropReason::None);
    assert_eq!(
        ip_bytes_to_string(r.fib_nexthop_family, &r.fib_nexthop_ip),
        "203.0.113.254"
    );
    assert_eq!(r.stage_count, 8);
    assert_eq!(r.stages[0].stage, TraceStageKind::Ingress);
    assert_eq!(r.stages[4].stage, TraceStageKind::Nat);
    assert_eq!(r.stages[7].stage, TraceStageKind::EgressTx);
}

#[test]
fn trace_hub_auto_disarms_on_cap_and_timeout_and_records_drop_reason() {
    let hub = TraceHub::new();
    let mut cfg = TraceSessionConfig::default();
    cfg.max_packets = 2;
    cfg.timeout_secs = 5;
    hub.arm(cfg, 10_000_000_000);

    for i in 0..2u16 {
        let mut b = hub
            .maybe_start_packet(
                10_000_001_000 + u64::from(i),
                0,
                5,
                0,
                0,
                1,
                17,
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2)),
                1000 + i,
                53,
                96,
            )
            .expect("should trace within cap");
        b.record_policy(TraceStageOutcome::Deny, 99, 2);
        b.record_drop(TraceDropReason::PolicyDeny);
        assert!(b.commit(&hub, 10_000_002_000));
    }

    assert!(!hub.is_armed(), "trace must auto-disarm once cap reached");
    let snap = hub.snapshot(10_000_003_000);
    assert!(!snap.armed);
    assert_eq!(snap.records.len(), 2);
    assert_eq!(snap.records[0].verdict, TraceVerdict::Drop);
    assert_eq!(snap.records[0].drop_reason, TraceDropReason::PolicyDeny);
    assert_eq!(
        ip_bytes_to_string(snap.records[0].addr_family, &snap.records[0].src_ip),
        "2001:db8::1"
    );

    // Timeout auto-disarm test.
    let mut cfg2 = TraceSessionConfig::default();
    cfg2.max_packets = 16;
    cfg2.timeout_secs = 2;
    let sid2 = hub.arm(cfg2, 20_000_000_000);
    assert!(hub.is_armed());

    // Stale builder started in session 2 must NEVER contaminate session 3.
    let mut stale_builder = hub
        .maybe_start_packet(
            20_000_001_000,
            0,
            5,
            0,
            0,
            1,
            6,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            1111,
            2222,
            64,
        )
        .expect("builder from session 2");
    let sid3 = hub.arm(cfg2, 20_500_000_000);
    assert_ne!(sid2, sid3);
    stale_builder.record_drop(TraceDropReason::NoRoute);
    assert!(!stale_builder.commit(&hub, 20_600_000_000));
    assert!(
        hub.is_armed(),
        "stale session commit must not disarm session 3"
    );
    assert_eq!(hub.snapshot(20_600_000_000).records.len(), 0);

    assert!(!hub.check_expiry(22_500_000_000));
    assert!(!hub.is_armed());
}

#[test]
fn trace_xlate64_preserves_independent_post_xlate_addr_families_19686() {
    let hub = TraceHub::new();
    let mut cfg = TraceSessionConfig::default();
    cfg.max_packets = 4;
    cfg.timeout_secs = 30;
    hub.arm(cfg, 1_000_000_000);

    // 1. Forward NAT64: IPv6 -> IPv4.
    let v6_src = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 5));
    let v6_dst = IpAddr::V6(Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0xc000, 0x020a));
    let mut fwd = hub
        .maybe_start_packet(
            1_000_001_000,
            0,
            10,
            0,
            0,
            1,
            6,
            v6_src,
            v6_dst,
            40000,
            443,
            128,
        )
        .expect("start forward nat64 trace");
    fwd.record_nat(
        TRACE_NAT_NAT64 | TRACE_NAT_SNAT | TRACE_NAT_DNAT,
        0,
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        50001,
        443,
    );
    fwd.record_egress(TraceVerdict::Forward, 20, 0);
    assert!(fwd.commit(&hub, 1_000_002_000));

    // 2. Reverse NAT64: IPv4 -> IPv6.
    let v4_src = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
    let v4_dst = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
    let mut rev = hub
        .maybe_start_packet(
            1_000_003_000,
            0,
            20,
            0,
            0,
            2,
            6,
            v4_src,
            v4_dst,
            443,
            50001,
            128,
        )
        .expect("start reverse nat64 trace");
    rev.record_nat(
        TRACE_NAT_NAT64 | TRACE_NAT_SNAT | TRACE_NAT_DNAT,
        0,
        v6_dst,
        v6_src,
        443,
        40000,
    );
    rev.record_egress(TraceVerdict::Forward, 10, 0);
    assert!(rev.commit(&hub, 1_000_004_000));

    let snap = hub.snapshot(1_000_005_000);
    assert_eq!(snap.records.len(), 2);

    let r_fwd = &snap.records[0];
    assert_eq!(r_fwd.addr_family, libc::AF_INET6 as u8);
    assert_eq!(r_fwd.nat_src_addr_family, libc::AF_INET as u8);
    assert_eq!(r_fwd.nat_dst_addr_family, libc::AF_INET as u8);
    assert_eq!(
        ip_bytes_to_string(r_fwd.addr_family, &r_fwd.src_ip),
        "2001:db8:1::5"
    );
    assert_eq!(
        ip_bytes_to_string(r_fwd.nat_src_addr_family, &r_fwd.nat_src_ip),
        "198.51.100.1"
    );
    assert_eq!(
        ip_bytes_to_string(r_fwd.nat_dst_addr_family, &r_fwd.nat_dst_ip),
        "192.0.2.10"
    );

    let r_rev = &snap.records[1];
    assert_eq!(r_rev.addr_family, libc::AF_INET as u8);
    assert_eq!(r_rev.nat_src_addr_family, libc::AF_INET6 as u8);
    assert_eq!(r_rev.nat_dst_addr_family, libc::AF_INET6 as u8);
    assert_eq!(
        ip_bytes_to_string(r_rev.addr_family, &r_rev.src_ip),
        "192.0.2.10"
    );
    assert_eq!(
        ip_bytes_to_string(r_rev.nat_src_addr_family, &r_rev.nat_src_ip),
        "64:ff9b::c000:20a"
    );
    assert_eq!(
        ip_bytes_to_string(r_rev.nat_dst_addr_family, &r_rev.nat_dst_ip),
        "2001:db8:1::5"
    );
}

#[test]
fn trace_physical_trunk_filter_captures_tagged_children_and_child_stays_selective_19698() {
    let hub = TraceHub::new();
    let mut cfg = TraceSessionConfig::default();
    cfg.max_packets = 8;
    cfg.timeout_secs = 30;
    cfg.filter.ingress_parent_ifindex = 5;
    cfg.filter.ingress_ifindexes[0] = 5;
    cfg.filter.ingress_ifindexes[1] = 10;
    cfg.filter.ingress_ifindexes[2] = 20;
    cfg.filter.ingress_ifindex_count = 3;
    hub.arm(cfg, 1_000_000_000);

    let src = IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1));
    let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 2, 2));

    // Tagged child VLAN 10 and VLAN 20 arriving on physical trunk 5 both match.
    assert!(
        hub.maybe_start_packet_with_mask(
            1_000_001_000,
            0,
            10,
            5,
            0,
            10,
            1,
            6,
            src,
            dst,
            1000,
            443,
            64,
            None
        )
        .is_some()
    );
    assert!(
        hub.maybe_start_packet_with_mask(
            1_000_002_000,
            0,
            20,
            5,
            0,
            20,
            1,
            6,
            src,
            dst,
            1001,
            443,
            64,
            None
        )
        .is_some()
    );
    // Even a 33rd child VLAN arriving on trunk 5 matches via ingress_parent_ifindex.
    assert!(
        hub.maybe_start_packet_with_mask(
            1_000_003_000,
            0,
            333,
            5,
            0,
            333,
            1,
            6,
            src,
            dst,
            1002,
            443,
            64,
            None
        )
        .is_some()
    );
    // Untagged physical trunk packet matches.
    assert!(
        hub.maybe_start_packet_with_mask(
            1_000_004_000,
            0,
            5,
            5,
            0,
            0,
            1,
            6,
            src,
            dst,
            1003,
            443,
            64,
            None
        )
        .is_some()
    );
    // Unrelated port 9 is rejected.
    assert!(
        hub.maybe_start_packet_with_mask(
            1_000_005_000,
            0,
            9,
            9,
            0,
            0,
            1,
            6,
            src,
            dst,
            1004,
            443,
            64,
            None
        )
        .is_none()
    );

    // Child-only trace stays selective to VLAN 10.
    let mut child_cfg = TraceSessionConfig::default();
    child_cfg.filter.ingress_ifindexes[0] = 10;
    child_cfg.filter.ingress_ifindex_count = 1;
    hub.arm(child_cfg, 2_000_000_000);
    assert!(
        hub.maybe_start_packet_with_mask(
            2_000_001_000,
            0,
            10,
            5,
            0,
            10,
            1,
            6,
            src,
            dst,
            1000,
            443,
            64,
            None
        )
        .is_some()
    );
    assert!(
        hub.maybe_start_packet_with_mask(
            2_000_002_000,
            0,
            20,
            5,
            0,
            20,
            1,
            6,
            src,
            dst,
            1001,
            443,
            64,
            None
        )
        .is_none()
    );
}

#[test]
fn trace_zone_filter_resolves_afxdp_ingress_zone_and_preserves_overrides_19683() {
    use crate::afxdp::stage_profile::ObservabilityHub;
    use crate::afxdp::types::{ForwardingState, SessionFlow, UserspaceDpMeta};
    use crate::session::{SessionKey, TunnelDiscriminator};

    let mut forwarding = ForwardingState::default();
    forwarding.ifindex_to_zone_id.insert(10, 7);

    let src = IpAddr::V4(Ipv4Addr::new(10, 0, 1, 5));
    let dst = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20));
    let flow = SessionFlow {
        src_ip: src,
        dst_ip: dst,
        forward_key: SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: 6,
            src_ip: src,
            dst_ip: dst,
            src_port: 40000,
            dst_port: 443,
            routing_domain: 0,
            discriminator: TunnelDiscriminator::None,
        },
    };
    let native_meta = UserspaceDpMeta {
        ingress_ifindex: 5,
        ingress_zone: 0,
        protocol: 6,
        pkt_len: 128,
        ..UserspaceDpMeta::default()
    };

    // 1. Zone filter matching configured zone 7 admits native ingress and stamps zone 7.
    let obs = ObservabilityHub::new();
    let mut cfg = TraceSessionConfig::default();
    cfg.filter.ingress_zone_id = 7;
    obs.arm_trace(cfg, 1_000_000_000);
    let b = PacketTraceBuilder::start_from_flow(
        &obs,
        1_000_001_000,
        0,
        10,
        5,
        0,
        native_meta,
        &forwarding,
        None,
        Some(&flow),
        false,
    )
    .expect("native AF_XDP ingress with meta.ingress_zone=0 must match configured zone 7");
    assert_eq!(b.record().ingress_zone_id, 7);

    // 2. Different-zone filter (zone 9) excludes native ingress on zone 7.
    let mut wrong_cfg = TraceSessionConfig::default();
    wrong_cfg.filter.ingress_zone_id = 9;
    obs.arm_trace(wrong_cfg, 2_000_000_000);
    assert!(
        PacketTraceBuilder::start_from_flow(
            &obs,
            2_000_001_000,
            0,
            10,
            5,
            0,
            native_meta,
            &forwarding,
            None,
            Some(&flow),
            false,
        )
        .is_none()
    );

    // 3. Unrestricted trace attributes zone 7 for native ingress.
    obs.arm_trace(TraceSessionConfig::default(), 3_000_000_000);
    let b_unrestricted = PacketTraceBuilder::start_from_flow(
        &obs,
        3_000_001_000,
        0,
        10,
        5,
        0,
        native_meta,
        &forwarding,
        None,
        Some(&flow),
        false,
    )
    .expect("unrestricted native trace");
    assert_eq!(b_unrestricted.record().ingress_zone_id, 7);

    // 4. Validated fabric override and decapsulated meta.ingress_zone are preserved.
    let b_fabric = PacketTraceBuilder::start_from_flow(
        &obs,
        3_000_002_000,
        0,
        10,
        5,
        0,
        native_meta,
        &forwarding,
        Some(12),
        Some(&flow),
        false,
    )
    .expect("fabric override trace");
    assert_eq!(b_fabric.record().ingress_zone_id, 12);

    let mut decap_meta = native_meta;
    decap_meta.ingress_zone = 15;
    let b_decap = PacketTraceBuilder::start_from_flow(
        &obs,
        3_000_003_000,
        0,
        10,
        10,
        0,
        decap_meta,
        &forwarding,
        None,
        Some(&flow),
        true,
    )
    .expect("decapped trace");
    assert_eq!(b_decap.record().ingress_zone_id, 15);
}

#[test]
fn trace_preserves_full_u32_zone_ids_across_filter_record_and_stages_19862() {
    // StableZoneID("dept96") = 3747813571 (low16 = 6339)
    // StableZoneID("dept772") = 2639599811 (low16 = 6339)
    // StableZoneID("dept5146") = 4065525760 (low16 = 0)
    const DEPT96: u32 = 3_747_813_571;
    const DEPT772: u32 = 2_639_599_811;
    const DEPT5146: u32 = 4_065_525_760;
    assert_eq!(DEPT96 as u16, DEPT772 as u16);
    assert_eq!(DEPT5146 as u16, 0);

    let obs = crate::afxdp::stage_profile::ObservabilityHub::new();
    let mut forwarding = crate::afxdp::types::ForwardingState::default();
    forwarding.ifindex_to_zone_id.insert(10, DEPT96);
    forwarding.ifindex_to_zone_id.insert(11, DEPT772);
    forwarding.ifindex_to_zone_id.insert(12, DEPT5146);

    let meta = crate::afxdp::types::UserspaceDpMeta {
        ingress_ifindex: 10,
        ingress_vlan_id: 250,
        protocol: 6,
        pkt_len: 128,
        ..Default::default()
    };
    let flow = crate::afxdp::types::SessionFlow {
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 1, 0, 1)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(10, 2, 0, 2)),
        forward_key: crate::session::SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: 6,
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 1, 0, 1)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(10, 2, 0, 2)),
            src_port: 12345,
            dst_port: 443,
            routing_domain: 0,
            discriminator: Default::default(),
        },
    };

    // 1. Selecting DEPT96 matches DEPT96 only, never DEPT772 (same low16) or DEPT5146.
    let mut cfg = TraceSessionConfig::default();
    cfg.filter.ingress_zone_id = DEPT96;
    obs.arm_trace(cfg, 1_000_000_000);
    let mut b96 = PacketTraceBuilder::start_from_flow(
        &obs,
        1_000_001_000,
        0,
        10,
        10,
        3,
        meta,
        &forwarding,
        None,
        Some(&flow),
        false,
    )
    .expect("dept96 packet must match dept96 filter");
    assert!(
        PacketTraceBuilder::start_from_flow(
            &obs,
            1_000_002_000,
            0,
            11,
            11,
            3,
            meta,
            &forwarding,
            None,
            Some(&flow),
            false,
        )
        .is_none(),
        "dept772 shares low16 with dept96 and must NOT cross-match"
    );
    b96.record_policy(TraceStageOutcome::Permit, 77, DEPT772);
    assert!(obs.commit_trace(b96, 1_000_003_000));

    let snap = obs.trace_snapshot(1_000_004_000);
    assert_eq!(snap.records.len(), 1);
    let rec = &snap.records[0];
    assert_eq!(rec.ingress_zone_id, DEPT96);
    assert_eq!(rec.egress_zone_id, DEPT772);
    assert_eq!(rec.vlan_id, 250);
    assert_eq!(rec.ingress_queue, 3);
    assert_eq!(rec.stages[0].stage, TraceStageKind::Ingress);
    assert_eq!(rec.stages[0].detail_b, (250u32 << 16) | 3u32);
    assert_eq!(rec.stages[0].detail_c, DEPT96);
    assert_eq!(rec.stages[1].stage, TraceStageKind::Policy);
    assert_eq!(rec.stages[1].detail_b, DEPT96);
    assert_eq!(rec.stages[1].detail_c, DEPT772);

    // 2. Selecting DEPT5146 (low16 == 0) must NOT become a wildcard.
    let mut cfg_zero_low = TraceSessionConfig::default();
    cfg_zero_low.filter.ingress_zone_id = DEPT5146;
    obs.arm_trace(cfg_zero_low, 2_000_000_000);
    assert!(
        PacketTraceBuilder::start_from_flow(
            &obs,
            2_000_001_000,
            0,
            10,
            10,
            0,
            meta,
            &forwarding,
            None,
            Some(&flow),
            false,
        )
        .is_none(),
        "dept5146 (low16=0) must NOT match dept96 as a wildcard"
    );
    let b5146 = PacketTraceBuilder::start_from_flow(
        &obs,
        2_000_002_000,
        0,
        12,
        12,
        0,
        meta,
        &forwarding,
        None,
        Some(&flow),
        false,
    )
    .expect("dept5146 packet must match dept5146 filter");
    assert_eq!(b5146.record().ingress_zone_id, DEPT5146);
}

#[test]
fn trace_stop_rejects_late_commit_from_outstanding_builder_20707() {
    let hub = TraceHub::new();
    let start_ns = 1_000_000_000u64;
    let sid1 = hub.arm(
        TraceSessionConfig {
            max_packets: 16,
            timeout_secs: 60,
            ..Default::default()
        },
        start_ns,
    );

    // 1. Control: commit before stop succeeds.
    let mut before_stop = hub
        .maybe_start_packet(
            start_ns + 100,
            0,
            10,
            0,
            0,
            1,
            6,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            12345,
            443,
            128,
        )
        .expect("before-stop builder");
    before_stop.record_egress(TraceVerdict::Forward, 20, 0);
    assert!(before_stop.commit(&hub, start_ns + 150));

    // 2. Acquire a second builder BEFORE explicit stop.
    let mut late_builder = hub
        .maybe_start_packet(
            start_ns + 200,
            0,
            10,
            0,
            0,
            1,
            6,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 4)),
            12346,
            443,
            128,
        )
        .expect("outstanding builder before stop");
    late_builder.record_egress(TraceVerdict::Forward, 20, 0);
    let mut rec_late = late_builder.record().clone();

    // 3. Explicit stop + snapshot.
    hub.disarm_with_mask(None);
    let snap_at_stop = hub.snapshot(start_ns + 300);
    assert!(!snap_at_stop.armed);
    assert_eq!(snap_at_stop.session_id, sid1);
    assert_eq!(snap_at_stop.records.len(), 1);

    // 4. Late commit from the pre-stop same-session builder MUST be rejected,
    //    and subsequent snapshots MUST remain identical to `snap_at_stop`.
    assert!(
        !late_builder.commit(&hub, start_ns + 350),
        "#20707: outstanding builder from stopped session must be rejected after disarm"
    );
    let snap_after = hub.snapshot(start_ns + 400);
    assert!(!snap_after.armed);
    assert_eq!(snap_after.session_id, sid1);
    assert_eq!(
        snap_after.records.len(),
        snap_at_stop.records.len(),
        "#20707: stopped trace snapshot must remain immutable"
    );
    assert_eq!(snap_after.captured_packets, 1);

    // 5. Replacement-session control: re-arming session 2 still rejects session 1 record,
    //    and deadline expiry via non-blocking `check_expiry_with_mask` + `snapshot_with_mask`
    //    quiesces & rejects pre-expiry builders without spinning on workers (#20707).
    let sid2 = hub.arm(
        TraceSessionConfig {
            max_packets: 16,
            timeout_secs: 1,
            ..Default::default()
        },
        start_ns + 500,
    );
    assert_ne!(sid1, sid2);
    assert!(!hub.commit_record_with_mask(sid1, &mut rec_late, start_ns + 550, None));
    assert_eq!(hub.snapshot(start_ns + 600).records.len(), 0);

    let mut pre_expiry_builder = hub
        .maybe_start_packet(
            start_ns + 700,
            0,
            10,
            0,
            0,
            1,
            6,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 6)),
            12347,
            443,
            128,
        )
        .expect("pre-expiry builder");
    pre_expiry_builder.record_egress(TraceVerdict::Forward, 20, 0);
    // Worker-side non-blocking expiry check past the 1s deadline closes admissions.
    let expired_ns = start_ns + 2_000_000_000;
    assert!(!hub.check_expiry_with_mask(expired_ns, None));
    // Even if commit is attempted with a stale pre-expiry timestamp, closed bit rejects it.
    assert!(
        !pre_expiry_builder.commit(&hub, start_ns + 800),
        "#20707: pre-expiry builder must be rejected after check_expiry closes admissions"
    );
    let snap_expired = hub.snapshot(expired_ns);
    assert!(!snap_expired.armed);
    assert_eq!(snap_expired.records.len(), 0);
}
