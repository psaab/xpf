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
fn trace_nat64_preserves_independent_post_nat_address_families_19686() {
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
