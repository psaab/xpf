use super::ForwardingGroupEngine;
use super::elig::{ELIG_MAX_TARGETS, EligBuilder, EligCoverage, EligReason, EligState};
use super::policy::{
    DECISION_FALLBACK_FIB, DECISION_USE_DROP, FallbackAction, ForwardingVerdict, FwdDecision,
    GroupCounters, GroupSpec, MEMBER_BASE_ID, MemberCounterShard, MemberCounters, MemberSpec,
    PacketTuple, PaddedAtomicU64, PolicySpec, PortRange, ProgramSpec, TermSpec, build_buckets,
    flow_hash4, flow_hash6,
};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

#[test]
fn decision_layout_and_go_hash_parity() {
    // Structural invariants: FwdDecision is 2 bytes; counter structs are 64-byte aligned.
    assert_eq!(std::mem::size_of::<FwdDecision>(), 2);
    assert_eq!(std::mem::align_of::<FwdDecision>(), 2);
    assert_eq!(std::mem::align_of::<PaddedAtomicU64>(), 64);
    assert_eq!(std::mem::size_of::<MemberCounterShard>(), 64);
    assert_eq!(std::mem::align_of::<MemberCounterShard>(), 64);
    assert_eq!(std::mem::size_of::<MemberCounters>(), 1024);
    assert_eq!(std::mem::align_of::<MemberCounters>(), 64);
    assert_eq!(std::mem::align_of::<GroupCounters>(), 64);

    // Bit-for-bit parity with Go pkg/forwarding.FlowHash4 / FlowHash6
    // (pinned in pkg/forwarding/groups_test.go TestFlowHashVectors).
    let h4 = flow_hash4(
        u32::from(Ipv4Addr::new(10, 0, 0, 1)),
        u32::from(Ipv4Addr::new(198, 51, 100, 2)),
        6,
        true,
        12345,
        443,
    );
    assert_eq!(h4, 0x875a_32d3);

    let h6 = flow_hash6(
        "2001:db8::1".parse::<Ipv6Addr>().unwrap().octets(),
        "2001:db8::2".parse::<Ipv6Addr>().unwrap().octets(),
        17,
        true,
        53000,
        53,
    );
    assert_eq!(h6, 0x87eb_c932);
}

#[test]
fn elig_trie_v4_v6_covering_or_pruning_and_zero_mask_default() {
    let mut b = EligBuilder::with_capacity(8);
    // Out-of-order insertion (longer before shorter) -> counting sort handles LPM.
    // Peer A (0b01) announces 0.0.0.0/0; Peer B (0b10) announces 203.0.113.0/24 ->
    // 203.0.113.5 MUST return 0b11 (covering ancestor OR-ed into more-specific!).
    b.add_v4("203.0.113.0/24".parse::<Ipv4Net>().unwrap(), 0b10);
    b.add_v4("198.51.100.0/24".parse::<Ipv4Net>().unwrap(), 0b01); // subset of /0 -> pruned
    b.add_v4("0.0.0.0/0".parse::<Ipv4Net>().unwrap(), 0b01);
    b.add_v4("203.0.113.128/25".parse::<Ipv4Net>().unwrap(), 0b100);

    b.add_v6("::/0".parse::<Ipv6Net>().unwrap(), 0b01);
    b.add_v6("2001:db8:abcd::/48".parse::<Ipv6Net>().unwrap(), 0b10);
    b.add_v6("2001:db8:abcd:1::/64".parse::<Ipv6Net>().unwrap(), 0b11); // already 0b11 -> pruned

    let top_bit = 1u32 << (ELIG_MAX_TARGETS - 1);
    b.add_v4("10.0.0.0/8".parse::<Ipv4Net>().unwrap(), top_bit);

    let tab = b.build();
    assert_eq!(tab.pruned, 2);
    assert_eq!(tab.nets4, 4);
    assert_eq!(tab.all_mask4, 0b01);
    assert_eq!(tab.all_mask6, 0b01);
    assert_eq!(tab.coverage_of(0b01, false), EligCoverage::All);
    assert_eq!(tab.coverage_of(0b10, false), EligCoverage::Partial);
    assert_eq!(tab.coverage_of(0b01, true), EligCoverage::All);
    assert_eq!(tab.coverage_of(0b10, true), EligCoverage::Partial);

    assert_eq!(tab.lookup_ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))), 0b01);
    assert_eq!(
        tab.lookup_ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))),
        0b11
    );
    assert_eq!(
        tab.lookup_ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 200))),
        0b111
    );
    assert_eq!(
        tab.lookup_ip(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))),
        top_bit | 0b01
    );
    assert_eq!(
        tab.lookup_ip(IpAddr::V6("2001:db8:abcd::1".parse().unwrap())),
        0b11
    );
    assert_eq!(
        tab.lookup_ip(IpAddr::V6("2001:db8:abcd:1::1".parse().unwrap())),
        0b11
    );

    // Zero-mask /0 must NEVER set all_mask4/all_mask6 bypass!
    let mut zb = EligBuilder::with_capacity(2);
    zb.add_v4("0.0.0.0/0".parse::<Ipv4Net>().unwrap(), 0);
    zb.add_v4("203.0.113.0/24".parse::<Ipv4Net>().unwrap(), 0b01);
    zb.add_v6("::/0".parse::<Ipv6Net>().unwrap(), 0);
    zb.add_v6("2001:db8::/32".parse::<Ipv6Net>().unwrap(), 0b10);
    let ztab = zb.build();
    assert_eq!(ztab.all_mask4, 0, "zero-mask /0 must not set all_mask4");
    assert_eq!(ztab.all_mask6, 0, "zero-mask /0 must not set all_mask6");
    assert_eq!(ztab.lookup_ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))), 0);
    assert_eq!(
        ztab.lookup_ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))),
        0b01
    );
}

#[test]
fn weighted_apportionment_and_large_equal_group() {
    let buckets = build_buckets(&[4, 5, 6], &[70, 20, 10]);
    assert!(buckets.len() >= 64);
    let mut counts: HashMap<u16, usize> = HashMap::new();
    for &id in &buckets {
        *counts.entry(id).or_default() += 1;
    }
    assert!(counts[&4] > counts[&5] && counts[&5] > counts[&6]);

    // >64 equal-weight members must all receive at least one bucket.
    let ids: Vec<u16> = (0..80).map(|i| MEMBER_BASE_ID + i).collect();
    let weights = vec![1u16; 80];
    let eq = build_buckets(&ids, &weights);
    let mut seen: HashMap<u16, usize> = HashMap::new();
    for &id in &eq {
        *seen.entry(id).or_default() += 1;
    }
    for &id in &ids {
        assert!(
            seen.get(&id).copied().unwrap_or(0) > 0,
            "member {id} missing"
        );
    }
}

#[test]
fn drain_preserves_pinned_flows_and_steers_new_flows_elsewhere() {
    let engine = ForwardingGroupEngine::new();
    // Unconfigured fast path returns None with zero allocations.
    let sample_pkt = PacketTuple {
        ingress_ifindex: 10,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)),
        proto: 6,
        src_port: 40000,
        dst_port: 443,
        app_id: 0,
    };
    let (res, allocs) = crate::test_alloc::count_allocs(|| {
        engine.evaluate_packet(&sample_pkt, 1200, FwdDecision::UNDECIDED, false)
    });
    assert!(res.is_none());
    assert_eq!(allocs, 0, "unconfigured fast path must perform 0 allocs");

    // Configure group with isp-a (id=4, draining: live=true, eligible=false) and isp-b (id=5, active).
    let spec = ProgramSpec {
        groups: vec![GroupSpec {
            name: "wan".to_string(),
            fallback: FallbackAction::Fib,
            gated: false,
            members: vec![
                MemberSpec {
                    id: 4,
                    name: "isp-a".to_string(),
                    next_hop: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
                    egress_ifindex: 20,
                    weight: 50,
                    live: true,      // draining stays live for pinned flows
                    eligible: false, // excluded from new flows
                    elig_tab: 0,
                    elig_bit: 0,
                },
                MemberSpec {
                    id: 5,
                    name: "isp-b".to_string(),
                    next_hop: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))),
                    egress_ifindex: 21,
                    weight: 50,
                    live: true,
                    eligible: true,
                    elig_tab: 0,
                    elig_bit: 0,
                },
            ],
        }],
        policies: vec![PolicySpec {
            name: "lan-in".to_string(),
            ingress_ifindexes: vec![10],
            terms: vec![TermSpec {
                name: "all".to_string(),
                src_prefixes: vec![],
                dst_prefixes: vec![],
                protocols: vec![],
                src_ports: vec![],
                dst_ports: vec![],
                app_ids: vec![],
                group_index: Some(0),
            }],
        }],
    };
    engine.install_program(&spec);

    // Warm up arc-swap's one-time per-thread TLS debt slot before measuring
    // steady-state hot-path allocations.
    let _ = engine.evaluate_packet(&sample_pkt, 0, FwdDecision::pack(4, true), true);

    // 1. Existing flow already pinned to draining isp-a (id=4) stays on isp-a.
    let pinned_a = FwdDecision::pack(4, true);
    let (out_pinned, allocs_pinned) = crate::test_alloc::count_allocs(|| {
        engine
            .evaluate_packet(&sample_pkt, 1200, pinned_a, true)
            .unwrap()
    });
    assert_eq!(allocs_pinned, 0, "pinned hot path must perform 0 allocs");
    assert!(!out_pinned.updated_pin);
    assert_eq!(
        out_pinned.verdict,
        ForwardingVerdict::Member {
            member_id: 4,
            egress_ifindex: 20,
            next_hop: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        }
    );

    // 2. Every new flow (200 distinct source ports) must go to isp-b (id=5), never isp-a.
    for sp in 50000u16..50200 {
        let pkt = PacketTuple {
            src_port: sp,
            ..sample_pkt
        };
        let (out, allocs_new) = crate::test_alloc::count_allocs(|| {
            engine
                .evaluate_packet(&pkt, 100, FwdDecision::UNDECIDED, true)
                .unwrap()
        });
        assert_eq!(allocs_new, 0, "new-flow hot path must perform 0 allocs");
        assert!(out.updated_pin);
        assert_eq!(out.decision.member_id(), Some(5));
    }
}

#[test]
fn eligibility_withdrawal_failover_and_provisional_fallback_recovery() {
    let engine = ForwardingGroupEngine::new();
    let spec = ProgramSpec {
        groups: vec![GroupSpec {
            name: "gated-wan".to_string(),
            fallback: FallbackAction::Drop,
            gated: true,
            members: vec![
                MemberSpec {
                    id: 4,
                    name: "isp-a".to_string(),
                    next_hop: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
                    egress_ifindex: 20,
                    weight: 80,
                    live: true,
                    eligible: true,
                    elig_tab: 0,
                    elig_bit: 0b01,
                },
                MemberSpec {
                    id: 5,
                    name: "isp-b".to_string(),
                    next_hop: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))),
                    egress_ifindex: 21,
                    weight: 20,
                    live: true,
                    eligible: true,
                    elig_tab: 0,
                    elig_bit: 0b10,
                },
            ],
        }],
        policies: vec![PolicySpec {
            name: "p".to_string(),
            ingress_ifindexes: vec![10],
            terms: vec![TermSpec {
                name: "all".to_string(),
                src_prefixes: vec![],
                dst_prefixes: vec![],
                protocols: vec![],
                src_ports: vec![],
                dst_ports: vec![],
                app_ids: vec![],
                group_index: Some(0),
            }],
        }],
    };
    engine.install_program(&spec);

    let pkt = PacketTuple {
        ingress_ifindex: 10,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42)),
        proto: 6,
        src_port: 33333,
        dst_port: 443,
        app_id: 0,
    };

    // Pending (no eligibility table yet) -> fallback drop (provisional).
    engine.install_eligibility(0, None, EligState::Pending);
    let out0 = engine
        .evaluate_packet(&pkt, 64, FwdDecision::UNDECIDED, true)
        .unwrap();
    assert_eq!(out0.verdict, ForwardingVerdict::Drop);
    assert_eq!(out0.decision.decision(), DECISION_USE_DROP);
    assert!(out0.decision.is_provisional());

    // Explain reports NoData for both members.
    let ex0 = engine.explain(&pkt).unwrap();
    assert_eq!(ex0.verdict, ForwardingVerdict::Drop);
    assert_eq!(ex0.members[0].elig_reason, EligReason::NoData);

    // BMP dump arrives: only isp-a has 203.0.113.0/24 -> provisional drop flow RECOVERS onto isp-a!
    let mut b1 = EligBuilder::with_capacity(1);
    b1.add_v4("203.0.113.0/24".parse().unwrap(), 0b01);
    engine.install_eligibility(0, Some(Arc::new(b1.build())), EligState::Fresh);
    let out1 = engine
        .evaluate_packet(&pkt, 64, out0.decision, true)
        .unwrap();
    assert_eq!(out1.decision.member_id(), Some(4));
    assert!(out1.updated_pin);

    // BMP withdraws 203.0.113.0/24 from isp-a and only isp-b advertises it ->
    // pinned flow on isp-a immediately fails usability and re-decides to isp-b!
    let mut b2 = EligBuilder::with_capacity(1);
    b2.add_v4("203.0.113.0/24".parse().unwrap(), 0b10);
    engine.install_eligibility(0, Some(Arc::new(b2.build())), EligState::Fresh);
    let (out2, allocs) = crate::test_alloc::count_allocs(|| {
        engine
            .evaluate_packet(&pkt, 64, out1.decision, true)
            .unwrap()
    });
    assert_eq!(allocs, 0);
    assert_eq!(out2.decision.member_id(), Some(5));
    assert!(out2.updated_pin);

    let prog_guard = engine.program.load();
    let prog = prog_guard.as_ref().as_ref().unwrap();
    assert_eq!(prog.redecided(), 1);

    // Withdraw from BOTH -> drops again.
    let b3 = EligBuilder::with_capacity(0);
    engine.install_eligibility(0, Some(Arc::new(b3.build())), EligState::Expired);
    let out3 = engine
        .evaluate_packet(&pkt, 64, out2.decision, true)
        .unwrap();
    assert_eq!(out3.verdict, ForwardingVerdict::Drop);
    assert_eq!(
        engine.explain(&pkt).unwrap().members[0].elig_reason,
        EligReason::Expired
    );
}

#[test]
fn late_dpi_application_rebinding_executes_once() {
    let engine = ForwardingGroupEngine::new();
    let spec = ProgramSpec {
        groups: vec![
            GroupSpec {
                name: "bulk-wan".to_string(),
                fallback: FallbackAction::Fib,
                gated: false,
                members: vec![MemberSpec {
                    id: 4,
                    name: "isp-bulk".to_string(),
                    next_hop: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
                    egress_ifindex: 20,
                    weight: 100,
                    live: true,
                    eligible: true,
                    elig_tab: 0,
                    elig_bit: 0,
                }],
            },
            GroupSpec {
                name: "voice-wan".to_string(),
                fallback: FallbackAction::Fib,
                gated: false,
                members: vec![MemberSpec {
                    id: 5,
                    name: "isp-lowlat".to_string(),
                    next_hop: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))),
                    egress_ifindex: 21,
                    weight: 100,
                    live: true,
                    eligible: true,
                    elig_tab: 0,
                    elig_bit: 0,
                }],
            },
        ],
        policies: vec![PolicySpec {
            name: "app-steer".to_string(),
            ingress_ifindexes: vec![10],
            terms: vec![
                TermSpec {
                    name: "zoom-lowlat".to_string(),
                    src_prefixes: vec!["10.0.0.0/8".parse::<IpNet>().unwrap()],
                    dst_prefixes: vec![],
                    protocols: vec![17],
                    src_ports: vec![],
                    dst_ports: vec![PortRange {
                        min: 443,
                        max: 8801,
                    }],
                    app_ids: vec![42], // Zoom
                    group_index: Some(1),
                },
                TermSpec {
                    name: "default".to_string(),
                    src_prefixes: vec![],
                    dst_prefixes: vec![],
                    protocols: vec![],
                    src_ports: vec![],
                    dst_ports: vec![],
                    app_ids: vec![],
                    group_index: Some(0),
                },
            ],
        }],
    };
    engine.install_program(&spec);

    // Packet 1: DPI has not classified yet (app_id=0, app_final=false) -> bulk-wan (id=4), APP_BOUND=false.
    let mut pkt = PacketTuple {
        ingress_ifindex: 10,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)),
        proto: 17,
        src_port: 51000,
        dst_port: 8801,
        app_id: 0,
    };
    let out1 = engine
        .evaluate_packet(&pkt, 200, FwdDecision::UNDECIDED, false)
        .unwrap();
    assert_eq!(out1.decision.member_id(), Some(4));
    assert!(!out1.decision.app_bound());
    // #19648: selection alone must not increment forwarded member volume counters.
    assert_eq!(
        engine
            .program
            .load()
            .as_ref()
            .as_ref()
            .unwrap()
            .member_stats(4),
        Some((0, 0))
    );
    engine.record_member_forwarded(0, 4, 200);

    // Packet 2: DPI settles as app_id=42 (app_final=true) -> re-steered to voice-wan (id=5), APP_BOUND=true.
    pkt.app_id = 42;
    let out2 = engine
        .evaluate_packet(&pkt, 200, out1.decision, true)
        .unwrap();
    assert_eq!(out2.decision.member_id(), Some(5));
    assert!(out2.decision.app_bound());
    assert!(out2.updated_pin);
    engine.record_member_forwarded(1, 5, 200);

    // Packet 3: already APP_BOUND -> stays pinned without re-walking.
    let out3 = engine
        .evaluate_packet(&pkt, 200, out2.decision, true)
        .unwrap();
    assert_eq!(out3.decision.member_id(), Some(5));
    assert!(!out3.updated_pin);
    engine.record_member_forwarded(2, 5, 200);

    let prog_guard = engine.program.load();
    let prog = prog_guard.as_ref().as_ref().unwrap();
    let snap = engine.stats_snapshot();
    assert_eq!(snap.app_rewalks, 1);
    assert_eq!(prog.app_resteered(), 1);
    assert_eq!(prog.redecided(), 0);
    assert_eq!(prog.member_stats(4), Some((1, 200)));
    assert_eq!(prog.member_stats(5), Some((2, 400)));
    assert_eq!(prog.group_stats(0), Some((1, 0, 0)));
    assert_eq!(prog.group_stats(1), Some((1, 0, 0)));
    assert_eq!(DECISION_FALLBACK_FIB, 3);
}

#[test]
fn equal_weight_no_skew_reload_preserves_counters_and_dpi_preserves_draining() {
    // 1. Equal-weight 3-member group has exact 1:1:1 buckets (no 64%3 skew).
    assert_eq!(build_buckets(&[4, 5, 6], &[50, 50, 50]), vec![4, 5, 6]);

    // 2. Non-live member with eligible=true MUST NOT enter candidate selection.
    let engine = ForwardingGroupEngine::new();
    let mut spec = ProgramSpec {
        groups: vec![GroupSpec {
            name: "wan".to_string(),
            fallback: FallbackAction::Fib,
            gated: false,
            members: vec![
                MemberSpec {
                    id: 4,
                    name: "dead-link".to_string(),
                    next_hop: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
                    egress_ifindex: 20,
                    weight: 50,
                    live: false,
                    eligible: true,
                    elig_tab: 0,
                    elig_bit: 0,
                },
                MemberSpec {
                    id: 5,
                    name: "healthy".to_string(),
                    next_hop: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))),
                    egress_ifindex: 21,
                    weight: 50,
                    live: true,
                    eligible: true,
                    elig_tab: 0,
                    elig_bit: 0,
                },
            ],
        }],
        policies: vec![PolicySpec {
            name: "steer".to_string(),
            ingress_ifindexes: vec![10],
            terms: vec![
                TermSpec {
                    name: "special-app".to_string(),
                    src_prefixes: vec![],
                    dst_prefixes: vec![],
                    protocols: vec![6],
                    src_ports: vec![],
                    dst_ports: vec![],
                    app_ids: vec![99],
                    group_index: Some(0),
                },
                TermSpec {
                    name: "default".to_string(),
                    src_prefixes: vec![],
                    dst_prefixes: vec![],
                    protocols: vec![],
                    src_ports: vec![],
                    dst_ports: vec![],
                    app_ids: vec![],
                    group_index: Some(0),
                },
            ],
        }],
    };
    engine.install_program(&spec);
    let pkt = PacketTuple {
        ingress_ifindex: 10,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)),
        proto: 6,
        src_port: 40000,
        dst_port: 443,
        app_id: 0,
    };
    let out1 = engine
        .evaluate_packet(&pkt, 128, FwdDecision::UNDECIDED, false)
        .unwrap();
    assert_eq!(
        out1.decision.member_id(),
        Some(5),
        "non-live member 4 must not be selected"
    );
    engine.record_member_forwarded(0, 5, 128);

    // 3. Reload program marking member 5 draining (live=true, eligible=false) and
    //    member 4 healthy: counters on member 5 MUST survive reload, AND late DPI
    //    settling with non-matching app_id MUST NOT eject the draining flow!
    spec.groups[0].members[0].live = true;
    spec.groups[0].members[0].eligible = true;
    spec.groups[0].members[1].live = true;
    spec.groups[0].members[1].eligible = false;
    engine.install_program(&spec);

    let out2 = engine
        .evaluate_packet(&pkt, 256, out1.decision, true)
        .unwrap();
    assert_eq!(
        out2.decision.member_id(),
        Some(5),
        "late DPI with no matching app term must not eject draining flow"
    );
    assert!(out2.decision.app_bound());
    engine.record_member_forwarded(1, 5, 256);

    let snap = engine.stats_snapshot();
    let m5 = snap.members.iter().find(|m| m.id == 5).unwrap();
    assert_eq!(
        m5.pkts, 2,
        "member 5 packet counter must survive program reload"
    );
    assert_eq!(
        m5.bytes, 384,
        "member 5 byte counter must survive program reload"
    );
}

#[test]
fn term_hit_counters_export_and_survive_reload_20273() {
    let engine = ForwardingGroupEngine::new();
    let mut spec = ProgramSpec {
        groups: vec![GroupSpec {
            name: "wan".to_string(),
            fallback: FallbackAction::Fib,
            gated: false,
            members: vec![MemberSpec {
                id: 4,
                name: "isp-a".to_string(),
                next_hop: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
                egress_ifindex: 20,
                weight: 100,
                live: true,
                eligible: true,
                elig_tab: 0,
                elig_bit: 0,
            }],
        }],
        policies: vec![PolicySpec {
            name: "lan-steer".to_string(),
            ingress_ifindexes: vec![10],
            terms: vec![
                TermSpec {
                    name: "video".to_string(),
                    src_prefixes: vec![],
                    dst_prefixes: vec![],
                    protocols: vec![6],
                    src_ports: vec![],
                    dst_ports: vec![],
                    app_ids: vec![77],
                    group_index: Some(0),
                },
                TermSpec {
                    name: "default".to_string(),
                    src_prefixes: vec![],
                    dst_prefixes: vec![],
                    protocols: vec![],
                    src_ports: vec![],
                    dst_ports: vec![],
                    app_ids: vec![],
                    group_index: Some(0),
                },
            ],
        }],
    };
    engine.install_program(&spec);

    let mut pkt = PacketTuple {
        ingress_ifindex: 10,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)),
        proto: 6,
        src_port: 40000,
        dst_port: 443,
        app_id: 0,
    };
    // Initial flow hits default term.
    let out1 = engine
        .evaluate_packet(&pkt, 100, FwdDecision::UNDECIDED, false)
        .unwrap();
    // Late DPI settles with app_id=77 and hits video term.
    pkt.app_id = 77;
    let _out2 = engine
        .evaluate_packet(&pkt, 100, out1.decision, true)
        .unwrap();

    // Reload program and evaluate one more new flow hitting default.
    spec.groups[0].members[0].weight = 50;
    engine.install_program(&spec);
    pkt.app_id = 0;
    pkt.src_port = 40001;
    let _out3 = engine
        .evaluate_packet(&pkt, 100, FwdDecision::UNDECIDED, false)
        .unwrap();

    let snap = engine.stats_snapshot();
    let video = snap
        .terms
        .iter()
        .find(|t| t.policy == "lan-steer" && t.term == "video")
        .expect("video term counter must be exported");
    let def = snap
        .terms
        .iter()
        .find(|t| t.policy == "lan-steer" && t.term == "default")
        .expect("default term counter must be exported");
    assert_eq!(video.hits, 1, "video term hits must survive reload");
    assert_eq!(def.hits, 2, "default term hits must accumulate across reload");
}
