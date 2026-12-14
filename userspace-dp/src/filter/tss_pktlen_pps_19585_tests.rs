//! Tests and benchmarks for #19585:
//! 1. Large-ACL Tuple-Space Search (TSS) classifier (`tss.rs`):
//!    - Auto-activation threshold (>48 terms)
//!    - 10,000+ randomized differential IPv4/IPv6 rulesets proving byte-for-byte
//!      identical verdicts and counters vs linear evaluation
//!    - 1,000-term and 5,000-term IPv4/IPv6 speedups (>=5x) and zero hot-path allocs
//! 2. `from packet-length` match condition (single, range, multi-range, IPv4/IPv6 frames,
//!    cache sensitivity, rotation change detection, fail-closed integrity)
//! 3. Per-packet (PPS) filter policers (exact token bucket, conform/exceed actions
//!    including discard and DSCP remark, multi-worker small-packet flood accuracy,
//!    sharded zero-bounce counters & worker leases, zero hot-path allocs)

use super::tss::DEFAULT_TSS_THRESHOLD;
use super::*;
use crate::afxdp::WorkerCounterSlotGuard;
use crate::afxdp::frame::extract_frame_term_extra_for_test;
use crate::ip_proto::{PROTO_ICMP, PROTO_ICMPV6, PROTO_TCP, PROTO_UDP};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// Simple deterministic xorshift64* PRNG (zero external deps, reproducible).
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed | 1)
    }
    #[inline]
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    #[inline]
    fn range(&mut self, upper: usize) -> usize {
        (self.next_u64() as usize) % upper
    }
    #[inline]
    fn coin(&mut self, num: usize, den: usize) -> bool {
        self.range(den) < num
    }
}

fn build_v4_term_snap(rng: &mut Rng, idx: usize) -> FirewallTermSnapshot {
    let mut snap = FirewallTermSnapshot {
        name: format!("t{idx}"),
        ..Default::default()
    };
    // Source addresses (0, 1, or 2 prefixes; occasionally except)
    match rng.range(10) {
        0..=2 => {} // unconstrained
        3..=7 => {
            let plen = [8u8, 16, 24, 32][rng.range(4)];
            let a = (rng.range(4) as u8) + 10;
            let b = rng.range(8) as u8;
            let c = rng.range(8) as u8;
            let d = rng.range(8) as u8;
            snap.source_addresses
                .push(format!("{a}.{b}.{c}.{d}/{plen}"));
        }
        8 => {
            // Multi-prefix (2 prefixes)
            let p1 = [16u8, 24, 32][rng.range(3)];
            let p2 = [16u8, 24, 32][rng.range(3)];
            snap.source_addresses.push(format!(
                "10.{}.{}.{}/{p1}",
                rng.range(4),
                rng.range(4),
                rng.range(4)
            ));
            snap.source_addresses.push(format!(
                "11.{}.{}.{}/{p2}",
                rng.range(4),
                rng.range(4),
                rng.range(4)
            ));
        }
        _ => {
            // Except prefix
            snap.source_addresses
                .push(format!("10.{}.0.0/16", rng.range(4)));
            snap.source_except = true;
            snap.source_constrained = true;
        }
    }
    // Destination addresses
    match rng.range(10) {
        0..=3 => {}
        4..=8 => {
            let plen = [16u8, 24, 32][rng.range(3)];
            let a = (rng.range(4) as u8) + 192;
            let b = rng.range(8) as u8;
            let c = rng.range(8) as u8;
            let d = rng.range(8) as u8;
            snap.destination_addresses
                .push(format!("{a}.{b}.{c}.{d}/{plen}"));
        }
        _ => {
            snap.destination_addresses
                .push(format!("192.{}.0.0/16", rng.range(4)));
            snap.destination_except = true;
            snap.destination_constrained = true;
        }
    }
    // Protocol
    let proto_kind = rng.range(6);
    match proto_kind {
        0 => {}
        1 => snap.protocols.push("tcp".into()),
        2 => snap.protocols.push("udp".into()),
        3 => {
            snap.protocols.push("tcp".into());
            snap.protocols.push("udp".into());
        }
        4 => snap.protocols.push("icmp".into()),
        _ => snap.protocols.push("gre".into()),
    }
    let port_ok = matches!(proto_kind, 0 | 1 | 2 | 3);
    let tcp_ok = matches!(proto_kind, 0 | 1);
    let icmp_ok = proto_kind == 4;

    if port_ok {
        match rng.range(8) {
            0..=3 => {}
            4..=5 => {
                let port = [22u16, 53, 80, 443, 8080][rng.range(5)];
                snap.destination_ports.push(port.to_string());
            }
            6 => {
                let lo = 1000 + (rng.range(5) * 100) as u16;
                let hi = lo + 250;
                snap.destination_ports.push(format!("{lo}-{hi}"));
            }
            _ => {
                let port = [22u16, 80, 443][rng.range(3)];
                snap.destination_ports_except.push(port.to_string());
            }
        }
        if rng.coin(1, 5) {
            let sp = [10000u16, 20000, 30000, 40000][rng.range(4)];
            snap.source_ports.push(sp.to_string());
        }
    }
    if tcp_ok && rng.coin(1, 6) {
        snap.tcp_flags = Some(0x02);
        if rng.coin(1, 2) {
            snap.tcp_flags_forbidden = Some(0x10);
        }
    }
    if icmp_ok && rng.coin(1, 3) {
        snap.icmp_types.push([0u8, 3, 8, 11][rng.range(4)]);
    }
    if rng.coin(1, 7) {
        snap.dscp_values.push([0u8, 10, 26, 46][rng.range(4)]);
    }
    if rng.coin(1, 6) {
        let lo = [40u16, 64, 128, 512][rng.range(4)];
        let hi = lo + [0u16, 64, 256, 1000][rng.range(4)];
        if lo == hi {
            snap.packet_lengths.push(lo.to_string());
        } else {
            snap.packet_lengths.push(format!("{lo}-{hi}"));
        }
    }
    // Action / modifiers
    if rng.coin(1, 4) {
        snap.next_term = true;
        snap.count = format!("cnt-{idx}");
        if rng.coin(1, 2) {
            snap.dscp_rewrite = Some([10u8, 26, 46][rng.range(3)]);
        }
        if rng.coin(1, 3) {
            snap.log = true;
        }
    } else {
        snap.action = match rng.range(3) {
            0 => "accept".into(),
            1 => "discard".into(),
            _ => "reject".into(),
        };
        if rng.coin(1, 2) {
            snap.count = format!("cnt-{idx}");
        }
        if rng.coin(1, 4) {
            snap.log = true;
        }
    }
    snap
}

fn build_v6_term_snap(rng: &mut Rng, idx: usize) -> FirewallTermSnapshot {
    let mut snap = FirewallTermSnapshot {
        name: format!("t6-{idx}"),
        ..Default::default()
    };
    match rng.range(10) {
        0..=2 => {}
        3..=7 => {
            let plen = [32u8, 48, 64, 128][rng.range(4)];
            let g1 = rng.range(4) as u16;
            let g2 = rng.range(4) as u16;
            let host = rng.range(8) as u16;
            snap.source_addresses
                .push(format!("2001:db8:{g1:x}:{g2:x}::{host:x}/{plen}"));
        }
        8 => {
            let g1 = rng.range(4) as u16;
            let g2 = rng.range(4) as u16;
            snap.source_addresses.push(format!("2001:db8:{g1:x}::/48"));
            snap.source_addresses.push(format!("2001:db9:{g2:x}::/48"));
        }
        _ => {
            snap.source_addresses
                .push(format!("2001:db8:{:x}::/48", rng.range(4)));
            snap.source_except = true;
            snap.source_constrained = true;
        }
    }
    match rng.range(10) {
        0..=3 => {}
        4..=8 => {
            let plen = [48u8, 64, 128][rng.range(3)];
            let g1 = rng.range(4) as u16;
            let host = rng.range(8) as u16;
            snap.destination_addresses
                .push(format!("2001:db8:ff{g1:x}::{host:x}/{plen}"));
        }
        _ => {
            snap.destination_addresses
                .push(format!("2001:db8:ff{:x}::/48", rng.range(4)));
            snap.destination_except = true;
            snap.destination_constrained = true;
        }
    }
    let proto_kind = rng.range(6);
    match proto_kind {
        0 => {}
        1 => snap.protocols.push("tcp".into()),
        2 => snap.protocols.push("udp".into()),
        3 => {
            snap.protocols.push("tcp".into());
            snap.protocols.push("udp".into());
        }
        4 => snap.protocols.push("icmpv6".into()),
        _ => snap.protocols.push("gre".into()),
    }
    let port_ok = matches!(proto_kind, 0 | 1 | 2 | 3);
    if port_ok {
        match rng.range(7) {
            0..=3 => {}
            4..=5 => {
                let port = [22u16, 53, 80, 443][rng.range(4)];
                snap.destination_ports.push(port.to_string());
            }
            _ => {
                let lo = 1000 + (rng.range(4) * 100) as u16;
                snap.destination_ports.push(format!("{lo}-{}", lo + 200));
            }
        }
        if rng.coin(1, 5) {
            let sp = [10000u16, 20000, 30000][rng.range(3)];
            snap.source_ports.push(sp.to_string());
        }
    }
    if rng.coin(1, 6) {
        let lo = [40u16, 64, 128, 1280][rng.range(4)];
        let hi = lo + [0u16, 64, 256][rng.range(3)];
        snap.packet_lengths.push(format!("{lo}-{hi}"));
    }
    if rng.coin(1, 4) {
        snap.next_term = true;
        snap.count = format!("cnt6-{idx}");
    } else {
        snap.action = match rng.range(3) {
            0 => "accept".into(),
            1 => "discard".into(),
            _ => "reject".into(),
        };
        if rng.coin(1, 2) {
            snap.count = format!("cnt6-{idx}");
        }
    }
    snap
}

#[test]
fn tss_auto_activates_above_threshold_19585() {
    let make_filter = |n: usize| {
        let terms: Vec<FirewallTermSnapshot> = (0..n)
            .map(|i| FirewallTermSnapshot {
                name: format!("t{i}"),
                source_addresses: vec![format!("10.0.{}.{}/32", i / 256, i % 256)],
                protocols: vec!["tcp".into()],
                destination_ports: vec!["443".into()],
                action: "discard".into(),
                ..Default::default()
            })
            .collect();
        let state = parse_filter_state(
            &[FirewallFilterSnapshot {
                name: "f".into(),
                family: "inet".into(),
                terms,
                ..Default::default()
            }],
            &[],
            &[],
            "",
            "",
        )
        .expect("filter compiles");
        state.filters.get("inet:f").unwrap().clone()
    };

    let f48 = make_filter(DEFAULT_TSS_THRESHOLD);
    assert!(
        f48.tss.is_none(),
        "<= {DEFAULT_TSS_THRESHOLD} terms must keep linear scan"
    );
    let f49 = make_filter(DEFAULT_TSS_THRESHOLD + 1);
    assert!(
        f49.tss.is_some(),
        "> {DEFAULT_TSS_THRESHOLD} terms must auto-compile TSS"
    );
    let tss = f49.tss.as_ref().unwrap();
    assert_eq!(tss.shape_count_v4(), 1);
    assert_eq!(tss.fallback_count_v4(), 0);
    assert_eq!(tss.shape_count_v6(), 0);
    assert_eq!(tss.fallback_count_v6(), 0);

    // inet6 filter also auto-activates above DEFAULT_TSS_THRESHOLD
    let terms_v6: Vec<FirewallTermSnapshot> = (0..=DEFAULT_TSS_THRESHOLD)
        .map(|i| FirewallTermSnapshot {
            name: format!("t6-{i}"),
            source_addresses: vec![format!("2001:db8::{i:x}/128")],
            protocols: vec!["udp".into()],
            destination_ports: vec!["53".into()],
            action: "discard".into(),
            ..Default::default()
        })
        .collect();
    let state_v6 = parse_filter_state(
        &[FirewallFilterSnapshot {
            name: "f6".into(),
            family: "inet6".into(),
            terms: terms_v6,
            ..Default::default()
        }],
        &[],
        &[],
        "",
        "",
    )
    .expect("inet6 filter compiles");
    let f6 = state_v6.filters.get("inet6:f6").unwrap();
    let tss6 = f6
        .tss
        .as_ref()
        .expect("> threshold inet6 filter must auto-compile TSS");
    assert_eq!(tss6.shape_count_v6(), 1);
    assert_eq!(tss6.fallback_count_v6(), 0);
    assert_eq!(tss6.shape_count_v4(), 0);
}

#[test]
fn tss_differential_10000_randomized_v4_v6_rulesets_19585() {
    let mut rng = Rng::new(0x19585_cafe_babe);
    const RULESETS_PER_FAMILY: usize = 5_000;
    const PKTS_PER_RULESET: usize = 6;

    // 5,000 randomized IPv4 rulesets
    for rs in 0..RULESETS_PER_FAMILY {
        let n_terms = 4 + rng.range(12);
        let terms: Vec<FirewallTermSnapshot> = (0..n_terms)
            .map(|i| build_v4_term_snap(&mut rng, i))
            .collect();
        let state = parse_filter_state(
            &[FirewallFilterSnapshot {
                name: "f4".into(),
                family: "inet".into(),
                terms,
                ..Default::default()
            }],
            &[],
            &[],
            "",
            "",
        )
        .expect("v4 filter compiles");
        let base = state.filters.get("inet:f4").unwrap();
        let mut linear = (**base).clone();
        linear.tss = None;
        for t in &mut linear.terms {
            t.counter = Arc::new(FilterTermCounter::default());
        }
        let mut tss_filter = (**base).clone();
        for t in &mut tss_filter.terms {
            t.counter = Arc::new(FilterTermCounter::default());
        }
        tss_filter.rebuild_tss_with_threshold(0);
        assert!(tss_filter.tss.is_some());

        let mut linear_state = FilterState::default();
        linear_state
            .filters
            .insert("inet:f4".into(), Arc::new(linear));
        let mut tss_state = FilterState::default();
        tss_state
            .filters
            .insert("inet:f4".into(), Arc::new(tss_filter));

        for _ in 0..PKTS_PER_RULESET {
            let src = IpAddr::V4(Ipv4Addr::new(
                (rng.range(4) as u8) + 10,
                rng.range(8) as u8,
                rng.range(8) as u8,
                rng.range(8) as u8,
            ));
            let dst = IpAddr::V4(Ipv4Addr::new(
                (rng.range(4) as u8) + 192,
                rng.range(8) as u8,
                rng.range(8) as u8,
                rng.range(8) as u8,
            ));
            let (proto, native_sent, frag_proto) = match rng.range(6) {
                0 => (PROTO_TCP, false, None),
                1 => (PROTO_UDP, false, None),
                2 => (PROTO_ICMP, false, None),
                3 => (crate::ip_proto::PROTO_GRE, false, None),
                4 => (
                    crate::session::SHIM_PROTO_FRAGMENT_NO_L4,
                    true,
                    Some(PROTO_TCP),
                ),
                _ => (crate::session::SHIM_PROTO_FRAGMENT_NO_L4, true, None),
            };
            let sp = [10000u16, 20000, 30000, 40000, 55555][rng.range(5)];
            let dp = [22u16, 53, 80, 443, 1150, 1350, 8080][rng.range(7)];
            let dscp = [0u8, 10, 26, 46][rng.range(4)];
            let pkt_len = [40u32, 64, 128, 256, 512, 1200, 1500][rng.range(7)];
            let extra = TermMatchExtra {
                tcp_flags: [0x02u8, 0x10, 0x12, 0x04][rng.range(4)],
                is_fragment: native_sent,
                icmp_type: [0u8, 3, 8, 11][rng.range(4)],
                icmp_code: 0,
                l4_present: !native_sent,
                flex_l3: None,
                flex_l4: None,
                ports_unknown: rng.coin(1, 10),
                native_fragment_sentinel: native_sent,
                fragment_protocol: frag_proto,
                packet_len: Some(pkt_len),
                geo: None,
                dpi_app_id: 0,
                dpi_category_id: 0,
            };

            let r_lin = evaluate_filter_counted(
                &linear_state,
                "inet:f4",
                src,
                dst,
                proto,
                sp,
                dp,
                dscp,
                extra,
                u64::from(pkt_len),
            );
            let r_tss = evaluate_filter_counted(
                &tss_state,
                "inet:f4",
                src,
                dst,
                proto,
                sp,
                dp,
                dscp,
                extra,
                u64::from(pkt_len),
            );
            assert_eq!(
                r_tss, r_lin,
                "v4 ruleset {rs} verdict mismatch for pkt ({src}->{dst} p={proto} {sp}->{dp} dscp={dscp} len={pkt_len})"
            );
        }
        flush_recorded_filter_counters();
        let lin_f = linear_state.filters.get("inet:f4").unwrap();
        let tss_f = tss_state.filters.get("inet:f4").unwrap();
        for (i, (lt, tt)) in lin_f.terms.iter().zip(tss_f.terms.iter()).enumerate() {
            assert_eq!(
                (tt.counter.packets(), tt.counter.bytes()),
                (lt.counter.packets(), lt.counter.bytes()),
                "v4 ruleset {rs} term {i} counter mismatch"
            );
        }
    }

    // 5,000 randomized IPv6 rulesets
    for rs in 0..RULESETS_PER_FAMILY {
        let n_terms = 4 + rng.range(12);
        let terms: Vec<FirewallTermSnapshot> = (0..n_terms)
            .map(|i| build_v6_term_snap(&mut rng, i))
            .collect();
        let state = parse_filter_state(
            &[FirewallFilterSnapshot {
                name: "f6".into(),
                family: "inet6".into(),
                terms,
                ..Default::default()
            }],
            &[],
            &[],
            "",
            "",
        )
        .expect("v6 filter compiles");
        let base = state.filters.get("inet6:f6").unwrap();
        let mut linear = (**base).clone();
        linear.tss = None;
        for t in &mut linear.terms {
            t.counter = Arc::new(FilterTermCounter::default());
        }
        let mut tss_filter = (**base).clone();
        for t in &mut tss_filter.terms {
            t.counter = Arc::new(FilterTermCounter::default());
        }
        tss_filter.rebuild_tss_with_threshold(0);
        assert!(tss_filter.tss.is_some());

        let mut linear_state = FilterState::default();
        linear_state
            .filters
            .insert("inet6:f6".into(), Arc::new(linear));
        let mut tss_state = FilterState::default();
        tss_state
            .filters
            .insert("inet6:f6".into(), Arc::new(tss_filter));

        for _ in 0..PKTS_PER_RULESET {
            let src = IpAddr::V6(Ipv6Addr::new(
                0x2001,
                0x0db8,
                rng.range(4) as u16,
                rng.range(4) as u16,
                0,
                0,
                0,
                rng.range(8) as u16,
            ));
            let dst = IpAddr::V6(Ipv6Addr::new(
                0x2001,
                0x0db8,
                0xff00 | (rng.range(4) as u16),
                0,
                0,
                0,
                0,
                rng.range(8) as u16,
            ));
            let proto = [
                PROTO_TCP,
                PROTO_UDP,
                PROTO_ICMPV6,
                crate::ip_proto::PROTO_GRE,
            ][rng.range(4)];
            let sp = [10000u16, 20000, 30000, 55555][rng.range(4)];
            let dp = [22u16, 53, 80, 443, 1150, 8080][rng.range(6)];
            let dscp = [0u8, 10, 46][rng.range(3)];
            let pkt_len = [40u32, 64, 128, 300, 1280, 1500][rng.range(6)];
            let extra = TermMatchExtra {
                l4_present: true,
                packet_len: Some(pkt_len),
                ..Default::default()
            };

            let r_lin = evaluate_filter_counted(
                &linear_state,
                "inet6:f6",
                src,
                dst,
                proto,
                sp,
                dp,
                dscp,
                extra,
                u64::from(pkt_len),
            );
            let r_tss = evaluate_filter_counted(
                &tss_state,
                "inet6:f6",
                src,
                dst,
                proto,
                sp,
                dp,
                dscp,
                extra,
                u64::from(pkt_len),
            );
            assert_eq!(r_tss, r_lin, "v6 ruleset {rs} verdict mismatch");
        }
        flush_recorded_filter_counters();
        let lin_f = linear_state.filters.get("inet6:f6").unwrap();
        let tss_f = tss_state.filters.get("inet6:f6").unwrap();
        for (i, (lt, tt)) in lin_f.terms.iter().zip(tss_f.terms.iter()).enumerate() {
            assert_eq!(
                (tt.counter.packets(), tt.counter.bytes()),
                (lt.counter.packets(), lt.counter.bytes()),
                "v6 ruleset {rs} term {i} counter mismatch"
            );
        }
    }
}

#[test]
fn tss_benchmark_1000_and_5000_terms_v4_v6_zero_alloc_19585() {
    use std::hint::black_box;
    use std::time::Instant;

    let build_v4_large = |n: usize| -> (Filter, Filter) {
        let mut terms = Vec::with_capacity(n + 1);
        for i in 0..n {
            let b1 = ((i >> 16) & 0xff) as u8;
            let b2 = ((i >> 8) & 0xff) as u8;
            let b3 = (i & 0xff) as u8;
            let (src, dst, proto, dp) = match i % 4 {
                0 => (
                    vec![format!("10.{b1}.{b2}.{b3}/32")],
                    vec![],
                    vec!["tcp".into()],
                    vec!["443".into()],
                ),
                1 => (
                    vec![format!("172.{}.{}.0/24", 16 + (b1 % 16), b2)],
                    vec![format!("198.51.{}.0/24", b3)],
                    vec!["udp".into()],
                    vec!["53".into()],
                ),
                2 => (
                    vec![format!("192.0.{}.{}/32", b2, b3)],
                    vec![format!("203.0.113.{}/32", b3)],
                    vec!["tcp".into()],
                    vec![],
                ),
                _ => (
                    vec![format!("100.{}.{}.0/24", 64 + (b1 % 64), b2)],
                    vec![],
                    vec![],
                    vec![],
                ),
            };
            terms.push(FirewallTermSnapshot {
                name: format!("rule-{i}"),
                source_addresses: src,
                destination_addresses: dst,
                protocols: proto,
                destination_ports: dp,
                action: "discard".into(),
                ..Default::default()
            });
        }
        terms.push(FirewallTermSnapshot {
            name: "default-accept".into(),
            action: "accept".into(),
            ..Default::default()
        });
        let state = parse_filter_state(
            &[FirewallFilterSnapshot {
                name: "ddos4".into(),
                family: "inet".into(),
                terms,
                ..Default::default()
            }],
            &[],
            &[],
            "",
            "",
        )
        .expect("v4 large compiles");
        let tss_f = (**state.filters.get("inet:ddos4").unwrap()).clone();
        assert!(tss_f.tss.is_some());
        let mut lin_f = tss_f.clone();
        lin_f.tss = None;
        (lin_f, tss_f)
    };

    let build_v6_large = |n: usize| -> (Filter, Filter) {
        let mut terms = Vec::with_capacity(n + 1);
        for i in 0..n {
            let g1 = ((i >> 8) & 0xffff) as u16;
            let g2 = (i & 0xff) as u16;
            let (src, dst, proto, dp) = match i % 4 {
                0 => (
                    vec![format!("2001:db8:{g1:x}::{g2:x}/128")],
                    vec![],
                    vec!["tcp".into()],
                    vec!["443".into()],
                ),
                1 => (
                    vec![format!("2001:db8:1{g1:03x}:{g2:x}::/64")],
                    vec![format!("2001:db8:2000:{g2:x}::/64")],
                    vec!["udp".into()],
                    vec!["53".into()],
                ),
                2 => (
                    vec![format!("2001:db8:3{g1:03x}::{g2:x}/128")],
                    vec![format!("2001:db8:4000::{g2:x}/128")],
                    vec!["tcp".into()],
                    vec![],
                ),
                _ => (
                    vec![format!("2001:db8:5{g1:03x}::/48")],
                    vec![],
                    vec![],
                    vec![],
                ),
            };
            terms.push(FirewallTermSnapshot {
                name: format!("rule6-{i}"),
                source_addresses: src,
                destination_addresses: dst,
                protocols: proto,
                destination_ports: dp,
                action: "discard".into(),
                ..Default::default()
            });
        }
        terms.push(FirewallTermSnapshot {
            name: "default-accept".into(),
            action: "accept".into(),
            ..Default::default()
        });
        let state = parse_filter_state(
            &[FirewallFilterSnapshot {
                name: "ddos6".into(),
                family: "inet6".into(),
                terms,
                ..Default::default()
            }],
            &[],
            &[],
            "",
            "",
        )
        .expect("v6 large compiles");
        let tss_f = (**state.filters.get("inet6:ddos6").unwrap()).clone();
        assert!(tss_f.tss.is_some());
        let mut lin_f = tss_f.clone();
        lin_f.tss = None;
        (lin_f, tss_f)
    };

    for &n in &[1_000usize, 5_000usize] {
        // IPv4
        let (lin4, tss4) = build_v4_large(n);
        let probes4: Vec<(IpAddr, IpAddr, u8, u16, u16)> = (0..64)
            .map(|k| {
                if k % 2 == 0 {
                    // Deep hit near end of filter
                    let idx = (n - 4) - (k * 4) % (n / 2);
                    let idx = idx - (idx % 4);
                    (
                        IpAddr::V4(Ipv4Addr::new(
                            10,
                            ((idx >> 16) & 0xff) as u8,
                            ((idx >> 8) & 0xff) as u8,
                            (idx & 0xff) as u8,
                        )),
                        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
                        PROTO_TCP,
                        40000 + k as u16,
                        443,
                    )
                } else {
                    // Non-matching clean traffic hitting default-accept at end
                    (
                        IpAddr::V4(Ipv4Addr::new(198, 18, (k >> 4) as u8, (k & 0xf) as u8)),
                        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
                        PROTO_TCP,
                        40000 + k as u16,
                        443,
                    )
                }
            })
            .collect();

        // Verify identical verdicts + zero hot-path allocations
        let (_, allocs4) = crate::test_alloc::count_allocs(|| {
            for &(s, d, p, sp, dp) in &probes4 {
                let r_lin =
                    filter_ref_static_verdict(&lin4, s, d, p, sp, dp, 0, TermMatchExtra::default());
                let r_tss =
                    filter_ref_static_verdict(&tss4, s, d, p, sp, dp, 0, TermMatchExtra::default());
                assert_eq!(r_tss, r_lin);
            }
        });
        assert_eq!(
            allocs4, 0,
            "v4 {n}-term TSS hot path must perform zero heap allocations"
        );

        let iters = if n == 1_000 { 4_000 } else { 1_000 };
        let t0 = Instant::now();
        let mut sink = 0u64;
        for iter in 0..iters {
            let &(s, d, p, sp, dp) = &probes4[iter & 63];
            let a = filter_ref_static_verdict(
                black_box(&lin4),
                black_box(s),
                black_box(d),
                p,
                sp,
                dp,
                0,
                TermMatchExtra::default(),
            );
            sink += u64::from(a == FilterAction::Discard);
        }
        let lin_ns = t0.elapsed().as_nanos() as f64 / iters as f64;

        let t1 = Instant::now();
        let mut sink2 = 0u64;
        for iter in 0..iters {
            let &(s, d, p, sp, dp) = &probes4[iter & 63];
            let a = filter_ref_static_verdict(
                black_box(&tss4),
                black_box(s),
                black_box(d),
                p,
                sp,
                dp,
                0,
                TermMatchExtra::default(),
            );
            sink2 += u64::from(a == FilterAction::Discard);
        }
        let tss_ns = t1.elapsed().as_nanos() as f64 / iters as f64;
        assert_eq!(sink, sink2);
        let speedup4 = lin_ns / tss_ns.max(0.01);
        eprintln!(
            "TSS_BENCH v4 {n}-term: linear={lin_ns:.1} ns/pkt, tss={tss_ns:.1} ns/pkt, speedup={speedup4:.1}x (allocs={allocs4})"
        );
        #[cfg(not(debug_assertions))]
        assert!(
            speedup4 >= 5.0,
            "v4 {n}-term TSS speedup {speedup4:.1}x < 5.0x (linear={lin_ns:.1}ns, tss={tss_ns:.1}ns)"
        );

        // IPv6
        let (lin6, tss6) = build_v6_large(n);
        let probes6: Vec<(IpAddr, IpAddr, u8, u16, u16)> = (0..64)
            .map(|k| {
                if k % 2 == 0 {
                    let idx = (n - 4) - (k * 4) % (n / 2);
                    let idx = idx - (idx % 4);
                    let g1 = ((idx >> 8) & 0xffff) as u16;
                    let g2 = (idx & 0xff) as u16;
                    (
                        IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, g1, 0, 0, 0, 0, g2)),
                        IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0xffff, 0, 0, 0, 0, 1)),
                        PROTO_TCP,
                        40000 + k as u16,
                        443,
                    )
                } else {
                    (
                        IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db9, 0x9999, 0, 0, 0, 0, k as u16)),
                        IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0xffff, 0, 0, 0, 0, 1)),
                        PROTO_TCP,
                        40000 + k as u16,
                        443,
                    )
                }
            })
            .collect();

        let (_, allocs6) = crate::test_alloc::count_allocs(|| {
            for &(s, d, p, sp, dp) in &probes6 {
                let r_lin =
                    filter_ref_static_verdict(&lin6, s, d, p, sp, dp, 0, TermMatchExtra::default());
                let r_tss =
                    filter_ref_static_verdict(&tss6, s, d, p, sp, dp, 0, TermMatchExtra::default());
                assert_eq!(r_tss, r_lin);
            }
        });
        assert_eq!(
            allocs6, 0,
            "v6 {n}-term TSS hot path must perform zero heap allocations"
        );

        let t2 = Instant::now();
        let mut sink6a = 0u64;
        for iter in 0..iters {
            let &(s, d, p, sp, dp) = &probes6[iter & 63];
            let a = filter_ref_static_verdict(
                black_box(&lin6),
                black_box(s),
                black_box(d),
                p,
                sp,
                dp,
                0,
                TermMatchExtra::default(),
            );
            sink6a += u64::from(a == FilterAction::Discard);
        }
        let lin6_ns = t2.elapsed().as_nanos() as f64 / iters as f64;

        let t3 = Instant::now();
        let mut sink6b = 0u64;
        for iter in 0..iters {
            let &(s, d, p, sp, dp) = &probes6[iter & 63];
            let a = filter_ref_static_verdict(
                black_box(&tss6),
                black_box(s),
                black_box(d),
                p,
                sp,
                dp,
                0,
                TermMatchExtra::default(),
            );
            sink6b += u64::from(a == FilterAction::Discard);
        }
        let tss6_ns = t3.elapsed().as_nanos() as f64 / iters as f64;
        assert_eq!(sink6a, sink6b);
        let speedup6 = lin6_ns / tss6_ns.max(0.01);
        eprintln!(
            "TSS_BENCH v6 {n}-term: linear={lin6_ns:.1} ns/pkt, tss={tss6_ns:.1} ns/pkt, speedup={speedup6:.1}x (allocs={allocs6})"
        );
        #[cfg(not(debug_assertions))]
        assert!(
            speedup6 >= 5.0,
            "v6 {n}-term TSS speedup {speedup6:.1}x < 5.0x (linear={lin6_ns:.1}ns, tss={tss6_ns:.1}ns)"
        );
    }
}

#[test]
fn packet_length_match_ipv4_and_ipv6_frames_and_cache_sensitivity_19585() {
    let state = parse_filter_state(
        &[
            FirewallFilterSnapshot {
                name: "pktlen-v4".into(),
                family: "inet".into(),
                terms: vec![
                    FirewallTermSnapshot {
                        name: "drop-tiny".into(),
                        packet_lengths: vec!["0-63".into()],
                        action: "discard".into(),
                        ..Default::default()
                    },
                    FirewallTermSnapshot {
                        name: "drop-exact-or-amp".into(),
                        packet_lengths: vec!["512".into(), "1400-1500".into()],
                        action: "discard".into(),
                        ..Default::default()
                    },
                    FirewallTermSnapshot {
                        name: "allow".into(),
                        action: "accept".into(),
                        ..Default::default()
                    },
                ],
                ..Default::default()
            },
            FirewallFilterSnapshot {
                name: "pktlen-v6".into(),
                family: "inet6".into(),
                terms: vec![
                    FirewallTermSnapshot {
                        name: "drop-amp-v6".into(),
                        packet_lengths: vec!["1040-1500".into()],
                        action: "discard".into(),
                        ..Default::default()
                    },
                    FirewallTermSnapshot {
                        name: "allow".into(),
                        action: "accept".into(),
                        ..Default::default()
                    },
                ],
                ..Default::default()
            },
        ],
        &[],
        &[],
        "",
        "",
    )
    .expect("packet-length filters compile");

    // Cache-sensitivity (#1431): packet length varies per packet within a flow!
    let f4 = state.filters.get("inet:pktlen-v4").unwrap();
    assert!(f4.has_per_packet_l4_match_terms);
    assert!(f4.varies_per_packet_within_flow());
    let f6 = state.filters.get("inet6:pktlen-v6").unwrap();
    assert!(f6.has_per_packet_l4_match_terms);
    assert!(f6.varies_per_packet_within_flow());

    // Build a real IPv4 Ethernet frame with total_len = 46 (14 + 46 = 60, padded on Ethernet to 64B)
    let mut v4_frame = vec![0u8; 64];
    v4_frame[12] = 0x08;
    v4_frame[13] = 0x00;
    v4_frame[14] = 0x45; // IPv4, IHL=20
    v4_frame[16..18].copy_from_slice(&46u16.to_be_bytes()); // total_len = 46
    v4_frame[23] = PROTO_UDP;
    let extra4 =
        extract_frame_term_extra_for_test(&v4_frame, libc::AF_INET as u8, PROTO_UDP, 14, 34);
    assert_eq!(
        extra4.packet_len,
        Some(46),
        "IPv4 must match declared total_len (46), not padded Ethernet frame length (64)"
    );
    let r4_tiny = evaluate_filter(
        &state,
        "inet:pktlen-v4",
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_UDP,
        1234,
        53,
        0,
        extra4,
    );
    assert_eq!(r4_tiny.action, FilterAction::Discard);

    // Exact 512 and range 1400-1500 match; 64 and 1399 pass
    for (len, want) in [
        (0u32, FilterAction::Discard),
        (63, FilterAction::Discard),
        (64, FilterAction::Accept),
        (511, FilterAction::Accept),
        (512, FilterAction::Discard),
        (513, FilterAction::Accept),
        (1399, FilterAction::Accept),
        (1400, FilterAction::Discard),
        (1500, FilterAction::Discard),
        (1501, FilterAction::Accept),
    ] {
        let extra = TermMatchExtra {
            packet_len: Some(len),
            l4_present: true,
            ..Default::default()
        };
        let r = evaluate_filter(
            &state,
            "inet:pktlen-v4",
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            PROTO_UDP,
            1234,
            53,
            0,
            extra,
        );
        assert_eq!(r.action, want, "v4 packet-length {len}");
    }

    // TermMatchExtra::default() (packet_len == None) fails closed on packet-length terms
    let r4_none = evaluate_filter(
        &state,
        "inet:pktlen-v4",
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_UDP,
        1234,
        53,
        0,
        TermMatchExtra::default(),
    );
    assert_eq!(
        r4_none.action,
        FilterAction::Accept,
        "absent packet_len must fail packet-length terms closed"
    );

    // Real IPv6 frame: payload_len = 1000 => IP packet length = 40 + 1000 = 1040
    let mut v6_frame = vec![0u8; 14 + 40 + 1000];
    v6_frame[12] = 0x86;
    v6_frame[13] = 0xdd;
    v6_frame[14] = 0x60; // IPv6
    v6_frame[18..20].copy_from_slice(&1000u16.to_be_bytes());
    v6_frame[20] = PROTO_UDP;
    let extra6 =
        extract_frame_term_extra_for_test(&v6_frame, libc::AF_INET6 as u8, PROTO_UDP, 14, 54);
    assert_eq!(extra6.packet_len, Some(1040));
    let r6_match = evaluate_filter(
        &state,
        "inet6:pktlen-v6",
        IpAddr::V6("2001:db8::1".parse().unwrap()),
        IpAddr::V6("2001:db8::2".parse().unwrap()),
        PROTO_UDP,
        1234,
        53,
        0,
        extra6,
    );
    assert_eq!(r6_match.action, FilterAction::Discard);

    // IPv6 max non-jumbogram payload_len = 65535 => capped at 65535 (no 65536..=65575 dead zone!)
    let mut v6_max = vec![0u8; 64];
    v6_max[12] = 0x86;
    v6_max[13] = 0xdd;
    v6_max[14] = 0x60;
    v6_max[18..20].copy_from_slice(&u16::MAX.to_be_bytes());
    let extra6_max =
        extract_frame_term_extra_for_test(&v6_max, libc::AF_INET6 as u8, PROTO_UDP, 14, 54);
    assert_eq!(extra6_max.packet_len, Some(65_535));

    // IPv6 payload_len = 0 with non-HbH next_header (59 = No Next Header) => 40B
    let mut v6_empty = vec![0u8; 64];
    v6_empty[12] = 0x86;
    v6_empty[13] = 0xdd;
    v6_empty[14] = 0x60;
    v6_empty[18..20].copy_from_slice(&0u16.to_be_bytes());
    v6_empty[20] = 59; // No Next Header
    assert_eq!(
        extract_frame_term_extra_for_test(&v6_empty, libc::AF_INET6 as u8, 59, 14, 54).packet_len,
        Some(40)
    );

    // RFC 2675 IPv6 Jumbogram: payload_len = 0, next_header = 0 (HbH), Jumbo Payload (0xC2, len=4, 100_000)
    // Must return Some(40 + 100_000 = 100_040), NOT misclassify as 40B!
    let mut v6_jumbogram = vec![0u8; 14 + 40 + 8];
    v6_jumbogram[12] = 0x86;
    v6_jumbogram[13] = 0xdd;
    v6_jumbogram[14] = 0x60;
    v6_jumbogram[18..20].copy_from_slice(&0u16.to_be_bytes());
    v6_jumbogram[20] = 0; // Hop-by-Hop Options
    v6_jumbogram[54] = PROTO_UDP; // HbH next header
    v6_jumbogram[55] = 0; // Hdr Ext Len = 0 => 8 bytes total
    v6_jumbogram[56] = 0xC2; // Jumbo Payload option type
    v6_jumbogram[57] = 4; // opt_len = 4
    v6_jumbogram[58..62].copy_from_slice(&100_000u32.to_be_bytes());
    assert_eq!(
        extract_frame_term_extra_for_test(&v6_jumbogram, libc::AF_INET6 as u8, PROTO_UDP, 14, 62)
            .packet_len,
        Some(100_040)
    );

    // Malformed RFC 2675 Jumbograms must return None (fail closed):
    // (a) jumbo_len <= 65535
    let mut v6_bad_jumbo_len = v6_jumbogram.clone();
    v6_bad_jumbo_len[58..62].copy_from_slice(&65_535u32.to_be_bytes());
    assert_eq!(
        extract_frame_term_extra_for_test(
            &v6_bad_jumbo_len,
            libc::AF_INET6 as u8,
            PROTO_UDP,
            14,
            62
        )
        .packet_len,
        None
    );
    // (b) truncated HbH header
    let v6_trunc_hbh = &v6_jumbogram[..14 + 40 + 4];
    assert_eq!(
        extract_frame_term_extra_for_test(v6_trunc_hbh, libc::AF_INET6 as u8, PROTO_UDP, 14, 54)
            .packet_len,
        None
    );
    // (c) truncated IPv4 header (< l3 + ihl), invalid IHL (< 20), total_len < ihl, QinQ/version mismatch
    assert_eq!(
        extract_frame_term_extra_for_test(&v4_frame[..30], libc::AF_INET as u8, PROTO_UDP, 14, 34)
            .packet_len,
        None
    );
    let mut v4_bad_ihl = v4_frame.clone();
    v4_bad_ihl[14] = 0x44; // IHL = 16 < 20
    assert_eq!(
        extract_frame_term_extra_for_test(&v4_bad_ihl, libc::AF_INET as u8, PROTO_UDP, 14, 34)
            .packet_len,
        None
    );
    let mut v4_bad_total = v4_frame.clone();
    v4_bad_total[16..18].copy_from_slice(&12u16.to_be_bytes()); // total_len < ihl(20)
    assert_eq!(
        extract_frame_term_extra_for_test(&v4_bad_total, libc::AF_INET as u8, PROTO_UDP, 14, 34)
            .packet_len,
        None
    );
    let mut v4_qinq_shift = v4_frame.clone();
    v4_qinq_shift[14] = 0x81; // wrong version nibble (shifted QinQ header)
    assert_eq!(
        extract_frame_term_extra_for_test(&v4_qinq_shift, libc::AF_INET as u8, PROTO_UDP, 14, 34)
            .packet_len,
        None
    );
    // (d) truncated IPv6 header (< l3 + 40) and IPv6 version mismatch
    assert_eq!(
        extract_frame_term_extra_for_test(&v6_max[..50], libc::AF_INET6 as u8, PROTO_UDP, 14, 54)
            .packet_len,
        None
    );
    let mut v6_qinq_shift = v6_max.clone();
    v6_qinq_shift[14] = 0x81;
    assert_eq!(
        extract_frame_term_extra_for_test(&v6_qinq_shift, libc::AF_INET6 as u8, PROTO_UDP, 14, 54)
            .packet_len,
        None
    );

    // Snapshot integrity: unrepresentable or malformed packet-length fails closed
    let bad = parse_filter_state(
        &[FirewallFilterSnapshot {
            name: "bad".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "t".into(),
                packet_lengths: vec!["200-100".into()],
                action: "discard".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
        &[],
        "",
        "",
    );
    assert!(matches!(
        bad,
        Err(SnapshotIntegrityError::UnrepresentableFilterPacketLength { .. })
    ));

    // Rotation change detection: modifying packet_lengths breaks counter-shape equality
    let mut modified_term = f4.terms[0].clone();
    modified_term.packet_lengths = PacketLengthMatcher::Single(100);
    assert!(
        !filter_term_counter_shape_matches(&f4.terms[0], &modified_term),
        "packet_lengths change must invalidate cached filter/counter shape"
    );
}

#[test]
fn pps_policer_exact_rate_actions_and_multiworker_flood_19585() {
    // Architectural alignment pins (no false sharing across cores)
    assert_eq!(std::mem::align_of::<ThreeColorPolicerHot>(), 64);
    assert_eq!(std::mem::align_of::<ThreeColorPolicerCounter>(), 64);

    // 1. Single-thread exact PPS semantics: frame size (64B vs 1500B) does NOT affect token debit
    let pps = ThreeColorPolicerState::pps(100, 10).expect("valid PPS");
    assert_eq!(pps.mode_name(), "pps");
    for i in 0..10 {
        let pkt_bytes = if i % 2 == 0 { 64 } else { 1500 };
        let d = pps.meter(0, pkt_bytes, PacketColor::Green);
        assert_eq!(d.color, PacketColor::Green, "packet {i} within burst");
        assert!(!d.drop);
    }
    let excess = pps.meter(0, 64, PacketColor::Green);
    assert_eq!(excess.color, PacketColor::Red);
    assert!(excess.drop);

    // After 50 ms at 100 pps => exactly 5 packets refilled
    for i in 0..5 {
        let d = pps.meter(50_000_000, 64, PacketColor::Green);
        assert_eq!(d.color, PacketColor::Green, "refilled packet {i}");
    }
    assert!(pps.meter(50_000_000, 64, PacketColor::Green).drop);

    // 2. End-to-end snapshot compilation: discard PPS policer & DSCP-remark PPS policer
    let state = parse_filter_state(
        &[FirewallFilterSnapshot {
            name: "syn-protect".into(),
            family: "inet".into(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "syn-drop".into(),
                    protocols: vec!["tcp".into()],
                    destination_ports: vec!["443".into()],
                    policer: "pps-drop".into(),
                    action: "accept".into(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "udp-remark".into(),
                    protocols: vec!["udp".into()],
                    policer: "pps-dscp".into(),
                    action: "accept".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
        &[
            PolicerSnapshot {
                name: "pps-drop".into(),
                pps_limit: 1_000,
                burst_packets: 5,
                discard_excess: true,
                ..Default::default()
            },
            PolicerSnapshot {
                name: "pps-dscp".into(),
                pps_limit: 1_000,
                burst_packets: 2,
                discard_excess: false,
                then_action: "dscp af11".into(),
                ..Default::default()
            },
        ],
        &[],
        "syn-protect",
        "",
    )
    .expect("PPS policer filter compiles");

    // Verify status publishes mode == "pps"
    let statuses = state.three_color_policer_statuses();
    assert!(
        statuses
            .iter()
            .any(|s| s.name == "pps-drop" && s.mode == "pps"),
        "expected mode == \"pps\" in policer statuses: {statuses:?}"
    );

    let src = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
    let dst = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
    let extra = TermMatchExtra {
        l4_present: true,
        ..Default::default()
    };

    // First 5 TCP/443 packets conform; 6th drops (policer_drop == true)
    for i in 0..5 {
        let r = evaluate_lo0_filter_counted(
            &state,
            false,
            src,
            dst,
            PROTO_TCP,
            12345,
            443,
            0,
            extra,
            64,
            Some(0),
        );
        assert!(!r.policer_drop, "packet {i} within burst must conform");
    }
    let r_drop = evaluate_lo0_filter_counted(
        &state,
        false,
        src,
        dst,
        PROTO_TCP,
        12345,
        443,
        0,
        extra,
        64,
        Some(0),
    );
    assert!(
        r_drop.policer_drop,
        "6th packet must be dropped by PPS policer"
    );

    // UDP DSCP-remark PPS policer: first 2 pass without DSCP rewrite; 3rd gets DSCP AF11 (10) without drop
    for i in 0..2 {
        let r = evaluate_lo0_filter_counted(
            &state,
            false,
            src,
            dst,
            PROTO_UDP,
            12345,
            53,
            0,
            extra,
            64,
            Some(0),
        );
        assert!(
            !r.policer_drop && r.dscp_rewrite.is_none(),
            "udp conform {i}"
        );
    }
    let r_remark = evaluate_lo0_filter_counted(
        &state,
        false,
        src,
        dst,
        PROTO_UDP,
        12345,
        53,
        0,
        extra,
        64,
        Some(0),
    );
    assert!(!r_remark.policer_drop);
    assert_eq!(
        r_remark.dscp_rewrite,
        Some(10),
        "exceeding packet must be DSCP-remarked to AF11 (10)"
    );

    // 3. Multi-worker synthetic small-packet flood: 8 dedicated workers hammering
    //    one PPS policer (target 10_000 pps, burst 500 pkts) over 1.0 simulated second
    //    at 500_000 offered packets/sec (50x overload).
    const WORKERS: usize = 8;
    const TARGET_PPS: u64 = 10_000;
    const BURST_PKTS: u64 = 500;
    const OFFERED_PKTS: u64 = 200_000;
    const DURATION_NS: u64 = 1_000_000_000; // 1.0 s
    const STEP_NS: u64 = DURATION_NS / OFFERED_PKTS; // 5_000 ns per offered packet

    let flood_state = ThreeColorPolicerState::pps(TARGET_PPS, BURST_PKTS).expect("valid PPS");
    let flood_rt = Arc::new(ThreeColorPolicerRuntime::new(
        19_585,
        "syn-flood-pps".into(),
        flood_state,
    ));
    // Prime clock at t = 0 so the full [0, 1s] window is deterministic.
    assert!(!flood_rt.meter(0, 64, PacketColor::Green).drop);

    // Zero hot-path allocations check under dedicated worker slot
    {
        let _guard = WorkerCounterSlotGuard::enter(0);
        let (_, allocs) = crate::test_alloc::count_allocs(|| {
            for _ in 0..100 {
                let _ = flood_rt.meter(0, 64, PacketColor::Green);
            }
        });
        assert_eq!(
            allocs, 0,
            "PPS policer hot path must perform zero allocations"
        );
    }

    // Fresh runtime for the 8-worker flood accuracy measurement
    let flood_rt = Arc::new(ThreeColorPolicerRuntime::new(
        19_586,
        "syn-flood-pps-8w".into(),
        ThreeColorPolicerState::pps(TARGET_PPS, BURST_PKTS).expect("valid PPS"),
    ));
    assert!(!flood_rt.meter(0, 64, PacketColor::Green).drop);

    let clock = Arc::new(AtomicU64::new(0));
    let barrier = Arc::new(std::sync::Barrier::new(WORKERS));
    let mut handles = Vec::with_capacity(WORKERS);
    for wid in 0..WORKERS {
        let rt = Arc::clone(&flood_rt);
        let clock = Arc::clone(&clock);
        let barrier = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            let _guard = WorkerCounterSlotGuard::enter(wid as u32);
            let mut admitted = 0u64;
            barrier.wait();
            loop {
                let now_ns = clock.fetch_add(STEP_NS, Ordering::Relaxed) + STEP_NS;
                if now_ns > DURATION_NS {
                    break;
                }
                if !rt.meter(now_ns, 64, PacketColor::Green).drop {
                    admitted += 1;
                }
            }
            admitted
        }));
    }
    let total_admitted: u64 = 1 + handles.into_iter().map(|h| h.join().unwrap()).sum::<u64>();
    let expected_ceiling = TARGET_PPS + BURST_PKTS;
    assert!(
        total_admitted <= expected_ceiling,
        "multi-worker PPS flood over-admitted: {total_admitted} > {expected_ceiling}"
    );
    assert!(
        total_admitted + BURST_PKTS >= expected_ceiling,
        "multi-worker PPS flood under-admitted beyond burst tolerance: {total_admitted} vs {expected_ceiling} (burst={BURST_PKTS})"
    );
    let st = flood_rt.status();
    assert_eq!(st.green_packets, total_admitted);
    assert_eq!(st.green_packets + st.drop_packets, OFFERED_PKTS + 1);

    // 4. Stale worker lease expiry after idle: worker leases a batch at t=0, goes idle
    //    until the shared bucket refills back to full burst (t=1s), and then sends a burst;
    //    expired lease tokens must NOT stack onto the refilled burst.
    {
        let idle_pps = ThreeColorPolicerState::pps(100, 64).expect("valid PPS");
        let _guard = WorkerCounterSlotGuard::enter(0);
        // Consume 1 packet at t=0 -> leases batch=4, leaving 3 in local shard with expiry <= 40ms
        assert!(!idle_pps.meter(0, 64, PacketColor::Green).drop);
        // Jump ahead 2 seconds: shared bucket refills back to exact burst=64, local lease expired
        let t_after_idle = 2_000_000_000u64;
        let mut admitted_after_idle = 0u64;
        for _ in 0..80 {
            if !idle_pps.meter(t_after_idle, 64, PacketColor::Green).drop {
                admitted_after_idle += 1;
            }
        }
        assert_eq!(
            admitted_after_idle, 64,
            "expired worker lease must not inflate post-idle burst above 64"
        );
    }

    // 5. Wire fail-closed checks: unresolvable `then dscp` and mixed PPS+byte-rate policers
    let bad_state = parse_filter_state(
        &[FirewallFilterSnapshot {
            name: "lo0-bad-policers".into(),
            family: "inet".into(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "bad-dscp".into(),
                    protocols: vec!["tcp".into()],
                    policer: "pol-bad-dscp".into(),
                    action: "accept".into(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "mixed-mode".into(),
                    protocols: vec!["udp".into()],
                    policer: "pol-mixed".into(),
                    action: "accept".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
        &[
            PolicerSnapshot {
                name: "pol-bad-dscp".into(),
                pps_limit: 1000,
                burst_packets: 100,
                then_action: "dscp bogus".into(),
                ..Default::default()
            },
            PolicerSnapshot {
                name: "pol-mixed".into(),
                bandwidth_bps: 1_000_000,
                burst_bytes: 15_000,
                pps_limit: 1000,
                burst_packets: 100,
                discard_excess: true,
                then_action: "discard".into(),
            },
        ],
        &[],
        "lo0-bad-policers",
        "",
    )
    .expect("bad policer snapshots compile to fail-closed runtimes");
    let r_bad_dscp = evaluate_lo0_filter_counted(
        &bad_state,
        false,
        src,
        dst,
        PROTO_TCP,
        12345,
        443,
        0,
        extra,
        64,
        Some(0),
    );
    assert!(
        r_bad_dscp.policer_drop,
        "unresolvable policer `then dscp` must fail closed"
    );
    let r_mixed = evaluate_lo0_filter_counted(
        &bad_state,
        false,
        src,
        dst,
        PROTO_UDP,
        12345,
        53,
        0,
        extra,
        64,
        Some(0),
    );
    assert!(
        r_mixed.policer_drop,
        "mixed PPS + byte-rate policer on wire must fail closed"
    );
}

#[test]
fn pps_burst_packets_above_u32_max_rejected_without_clamping_19644() {
    // #19644: u32::MAX (4_294_967_295) fits the packed AtomicU64 token bucket
    // exactly; u32::MAX + 1 (4_294_967_296) and 5g (5_000_000_000) must be
    // rejected at policer construction and fail closed during filter compile
    // rather than silently clamping to u32::MAX.
    let max_ok = ThreeColorPolicerState::pps(1000, u32::MAX as u64)
        .expect("u32::MAX burst_packets must succeed");
    assert_eq!(
        max_ok.meter(0, 64, PacketColor::Green).color,
        PacketColor::Green
    );
    assert_eq!(
        ThreeColorPolicerState::pps(1000, u32::MAX as u64 + 1).unwrap_err(),
        PolicerConfigError::BurstExceedsMax
    );
    assert_eq!(
        ThreeColorPolicerState::pps(1000, 5_000_000_000).unwrap_err(),
        PolicerConfigError::BurstExceedsMax
    );

    let state = parse_filter_state(
        &[FirewallFilterSnapshot {
            family: "inet".into(),
            name: "lo0-burst-19644".into(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "max-u32".into(),
                    destination_ports: vec!["1001".into()],
                    protocols: vec!["tcp".into()],
                    policer: "pol-max-u32".into(),
                    action: "accept".into(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "over-u32-by-one".into(),
                    destination_ports: vec!["1002".into()],
                    protocols: vec!["tcp".into()],
                    policer: "pol-over-u32".into(),
                    action: "accept".into(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "over-5g".into(),
                    destination_ports: vec!["1003".into()],
                    protocols: vec!["tcp".into()],
                    policer: "pol-5g".into(),
                    action: "accept".into(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "over-5g-meter-only".into(),
                    destination_ports: vec!["1004".into()],
                    protocols: vec!["tcp".into()],
                    policer: "pol-5g-meter".into(),
                    action: "accept".into(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "over-5g-zero-rate".into(),
                    destination_ports: vec!["1005".into()],
                    protocols: vec!["tcp".into()],
                    policer: "pol-5g-zero-rate".into(),
                    action: "accept".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
        &[
            PolicerSnapshot {
                name: "pol-max-u32".into(),
                pps_limit: 1000,
                burst_packets: u32::MAX as u64,
                discard_excess: true,
                then_action: "discard".into(),
                ..Default::default()
            },
            PolicerSnapshot {
                name: "pol-over-u32".into(),
                pps_limit: 1000,
                burst_packets: u32::MAX as u64 + 1,
                discard_excess: true,
                then_action: "discard".into(),
                ..Default::default()
            },
            PolicerSnapshot {
                name: "pol-5g".into(),
                pps_limit: 1000,
                burst_packets: 5_000_000_000,
                discard_excess: true,
                then_action: "discard".into(),
                ..Default::default()
            },
            PolicerSnapshot {
                name: "pol-5g-meter".into(),
                pps_limit: 1000,
                burst_packets: 5_000_000_000,
                ..Default::default()
            },
            PolicerSnapshot {
                name: "pol-5g-zero-rate".into(),
                pps_limit: 0,
                burst_packets: 5_000_000_000,
                ..Default::default()
            },
        ],
        &[],
        "lo0-burst-19644",
        "",
    )
    .expect("snapshot compiles");

    let src = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let extra = TermMatchExtra::default();

    let r_ok = evaluate_lo0_filter_counted(
        &state,
        false,
        src,
        dst,
        PROTO_TCP,
        12345,
        1001,
        0,
        extra,
        64,
        Some(0),
    );
    assert!(
        !r_ok.policer_drop,
        "burst_packets == u32::MAX must admit within burst"
    );

    for (port, label) in [
        (1002u16, "u32::MAX + 1"),
        (1003u16, "5g discard"),
        (1004u16, "5g meter-only"),
        (1005u16, "5g zero-rate"),
    ] {
        let r = evaluate_lo0_filter_counted(
            &state,
            false,
            src,
            dst,
            PROTO_TCP,
            12345,
            port,
            0,
            extra,
            64,
            Some(0),
        );
        assert!(
            r.policer_drop,
            "burst_packets {label} must fail closed rather than silently clamp"
        );
    }
}
