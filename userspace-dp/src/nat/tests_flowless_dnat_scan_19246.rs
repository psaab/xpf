// #19246: regression tests pinning O(1)/O(active_prefix_lengths) indexed
// lookups in `DnatTable` across host rules, prefix rules, protocol-255 probes,
// and per-family exact/prefix poison splits.
//
// Uses only pre-existing `DnatTable` APIs so reverting the production fix
// turns the scaling and counter-preservation assertions RED cleanly.

use super::destination::DnatTable;
use super::*;
use crate::DestinationNATRuleSnapshot;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Instant;

fn host_v4(i: u32) -> IpAddr {
    IpAddr::V4(Ipv4Addr::from(0xCB00_0000u32 + i))
}

fn pool_v4(i: u32) -> String {
    format!("10.{}.{}.{}", (i >> 16) & 0xff, (i >> 8) & 0xff, i & 0xff)
}

fn dnat_table_with_poison_and_unrelated(
    unrelated_count: u32,
    include_poisoned: bool,
    include_v4_prefix: bool,
    v6_prefixes: u32,
) -> DnatTable {
    let mut snaps: Vec<DestinationNATRuleSnapshot> =
        Vec::with_capacity(unrelated_count as usize + v6_prefixes as usize + 2);
    if include_poisoned {
        snaps.push(DestinationNATRuleSnapshot {
            name: "poisoned-anchor".to_string(),
            destination_address: "203.0.113.250".to_string(),
            destination_port: 80,
            protocol: "tcp".to_string(),
            pool_address: "192.168.99.10".to_string(),
            lenient_match_dropped: true,
            counter_id: 42,
            ..Default::default()
        });
    }
    if include_v4_prefix {
        snaps.push(DestinationNATRuleSnapshot {
            name: "v4-prefix-unrelated".to_string(),
            destination_prefix: "10.250.0.0/24".to_string(),
            destination_port: 0,
            protocol: "udp".to_string(),
            pool_address: "192.168.250.1".to_string(),
            ..Default::default()
        });
    }
    for i in 0..unrelated_count {
        snaps.push(DestinationNATRuleSnapshot {
            name: format!("unrelated-{i}"),
            destination_address: host_v4(i).to_string(),
            destination_port: 443,
            protocol: "tcp".to_string(),
            pool_address: pool_v4(i),
            pool_port: 8443,
            ..Default::default()
        });
    }
    for i in 0..v6_prefixes {
        snaps.push(DestinationNATRuleSnapshot {
            name: format!("v6-prefix-{i}"),
            destination_prefix: format!("2001:db8:{i:x}::/48"),
            destination_port: 0,
            protocol: "udp".to_string(),
            pool_address: "fd00::1".to_string(),
            ..Default::default()
        });
    }
    let counters = NatCounterStore::default();
    DnatTable::from_snapshots(&snaps, &counters)
}

fn dnat_table_v4_prefixes(count: u32) -> DnatTable {
    let mut snaps: Vec<DestinationNATRuleSnapshot> = Vec::with_capacity(count as usize + 1);
    for i in 0..count {
        let b2 = 16 + ((i >> 8) & 0x7f);
        let b3 = i & 0xff;
        snaps.push(DestinationNATRuleSnapshot {
            name: format!("v4-pfx-{i}"),
            destination_prefix: format!("10.{b2}.{b3}.0/24"),
            destination_port: if i == count - 1 { 0 } else { 443 },
            protocol: if i == count - 1 { "udp" } else { "tcp" }.to_string(),
            pool_address: format!("192.168.{}.{}", (i >> 8) & 0xff, i & 0xff),
            pool_port: if i == count - 1 { 0 } else { 8443 },
            ..Default::default()
        });
    }
    snaps.push(DestinationNATRuleSnapshot {
        name: "v4-pfx-poisoned".to_string(),
        destination_prefix: "10.251.0.0/24".to_string(),
        destination_port: 80,
        protocol: "tcp".to_string(),
        pool_address: "192.168.251.1".to_string(),
        lenient_match_dropped: true,
        counter_id: 99,
        ..Default::default()
    });
    DnatTable::from_snapshots(&snaps, &NatCounterStore::default())
}

fn time_n<F: FnMut()>(mut f: F, iters: usize) -> f64 {
    let start = Instant::now();
    for _ in 0..iters {
        f();
    }
    start.elapsed().as_nanos() as f64 / iters as f64
}

/// Interleaved paired trials so scheduler jitter cannot systematically skew
/// `small` against `large` in CI or debug-mode runs.
fn paired_best_ns(small: &dyn Fn(), large: &dyn Fn(), iters: usize) -> (f64, f64) {
    let warmup = iters / 10;
    for _ in 0..warmup {
        small();
        large();
    }
    let mut best_small = f64::MAX;
    let mut best_large = f64::MAX;
    for round in 0..7 {
        let (s, l) = if round % 2 == 0 {
            (time_n(small, iters), time_n(large, iters))
        } else {
            let l = time_n(large, iters);
            let s = time_n(small, iters);
            (s, l)
        };
        best_small = best_small.min(s);
        best_large = best_large.min(l);
    }
    (best_small, best_large)
}

#[test]
fn flowless_dnat_probes_do_not_scale_with_table_size_19246() {
    let src: IpAddr = "198.51.100.1".parse().unwrap();
    let miss_v4: IpAddr = "198.51.100.99".parse().unwrap();
    let poisoned_dst: IpAddr = "203.0.113.250".parse().unwrap();

    // Include a live poisoned entry on another IP so `has_poisoned_exact[0]`
    // is true AND a same-family unrelated v4 prefix, plus 128 opposite-family
    // IPv6 prefixes to pin address-family isolation.
    let small_poisoned = dnat_table_with_poison_and_unrelated(1, true, true, 0);
    let large_poisoned = dnat_table_with_poison_and_unrelated(4096, true, true, 128);
    let small_clean = dnat_table_with_poison_and_unrelated(1, false, false, 0);
    let large_clean = dnat_table_with_poison_and_unrelated(4096, false, false, 128);

    // Correctness controls on the 4096-entry tables.
    assert!(
        large_poisoned
            .flowless_poisoned_claim(
                crate::ip_proto::PROTO_GRE,
                src,
                poisoned_dst,
                "",
                "",
                "",
                None,
            )
            .0,
        "poisoned anchor rule must still claim GRE"
    );
    assert!(
        large_poisoned
            .flowless_poisoned_claim(
                crate::session::SHIM_PROTO_FRAGMENT_NO_L4,
                src,
                poisoned_dst,
                "",
                "",
                "",
                None,
            )
            .0,
        "poisoned anchor rule must still claim protocol-255 fragment"
    );
    assert!(
        !large_poisoned
            .flowless_poisoned_claim(crate::ip_proto::PROTO_GRE, src, miss_v4, "", "", "", None)
            .0
    );
    assert!(
        !large_poisoned
            .flowless_poisoned_claim(
                crate::session::SHIM_PROTO_FRAGMENT_NO_L4,
                src,
                miss_v4,
                "",
                "",
                "",
                None,
            )
            .0
    );
    assert!(
        !large_poisoned
            .has_unknown_protocol_translation_match_scoped(src, miss_v4, 0, 0, "", "", "", None)
    );
    assert!(
        large_poisoned.has_unknown_protocol_translation_match_scoped(
            "2001:db8:ffff::1".parse().unwrap(),
            "2001:db8:7f::1".parse().unwrap(),
            0,
            0,
            "",
            "",
            "",
            None,
        )
    );

    // Also test 1 vs 1,000 IPv4 /24 prefixes to prove O(active_prefix_lengths)
    // prefix-bucketed indexing (not O(P) linear scans).
    let small_pfx = dnat_table_v4_prefixes(1);
    let large_pfx = dnat_table_v4_prefixes(1_000);
    let last_pfx_hit: IpAddr = format!("10.{}.{}.7", 16 + ((999 >> 8) & 0x7f), 999 & 0xff)
        .parse()
        .unwrap();
    let poisoned_pfx_hit: IpAddr = "10.251.0.42".parse().unwrap();
    assert!(
        large_pfx.has_unknown_protocol_translation_match_scoped(
            src,
            last_pfx_hit,
            0,
            0,
            "",
            "",
            "",
            None,
        ),
        "last of 1,000 /24 prefixes must still match proto-255 translation"
    );
    assert!(
        large_pfx
            .flowless_poisoned_claim(
                crate::session::SHIM_PROTO_FRAGMENT_NO_L4,
                src,
                poisoned_pfx_hit,
                "",
                "",
                "",
                None,
            )
            .0,
        "poisoned /24 prefix must still claim proto-255"
    );
    assert!(
        !large_pfx
            .flowless_poisoned_claim(
                crate::session::SHIM_PROTO_FRAGMENT_NO_L4,
                src,
                miss_v4,
                "",
                "",
                "",
                None,
            )
            .0
    );
    assert!(!large_pfx.flowless_l4_translation_possible(
        crate::ip_proto::PROTO_TCP,
        src,
        miss_v4,
        "",
        "",
        "",
        None,
    ));
    assert!(!large_pfx.flowless_non_tcp_udp_port_map_possible(None, src, miss_v4, "", "", ""));
    assert!(
        large_pfx
            .lookup_with_counter_scoped(
                crate::ip_proto::PROTO_UDP,
                src,
                miss_v4,
                0,
                0,
                "",
                "",
                "",
                None,
            )
            .is_none()
    );

    let iters = if cfg!(debug_assertions) {
        1_000usize
    } else {
        4_000usize
    };
    let cushion = if cfg!(debug_assertions) {
        1_500.0
    } else {
        250.0
    };

    let (s_gre_clean, l_gre_clean) = paired_best_ns(
        &|| {
            std::hint::black_box(small_clean.flowless_poisoned_claim(
                crate::ip_proto::PROTO_GRE,
                src,
                miss_v4,
                "",
                "",
                "",
                None,
            ));
        },
        &|| {
            std::hint::black_box(large_clean.flowless_poisoned_claim(
                crate::ip_proto::PROTO_GRE,
                src,
                miss_v4,
                "",
                "",
                "",
                None,
            ));
        },
        iters,
    );
    let (s_gre_poisoned, l_gre_poisoned) = paired_best_ns(
        &|| {
            std::hint::black_box(small_poisoned.flowless_poisoned_claim(
                crate::ip_proto::PROTO_GRE,
                src,
                miss_v4,
                "",
                "",
                "",
                None,
            ));
        },
        &|| {
            std::hint::black_box(large_poisoned.flowless_poisoned_claim(
                crate::ip_proto::PROTO_GRE,
                src,
                miss_v4,
                "",
                "",
                "",
                None,
            ));
        },
        iters,
    );
    let (s_p255_poisoned, l_p255_poisoned) = paired_best_ns(
        &|| {
            std::hint::black_box(small_poisoned.flowless_poisoned_claim(
                crate::session::SHIM_PROTO_FRAGMENT_NO_L4,
                src,
                miss_v4,
                "",
                "",
                "",
                None,
            ));
        },
        &|| {
            std::hint::black_box(large_poisoned.flowless_poisoned_claim(
                crate::session::SHIM_PROTO_FRAGMENT_NO_L4,
                src,
                miss_v4,
                "",
                "",
                "",
                None,
            ));
        },
        iters,
    );
    let (s_p255_xlat, l_p255_xlat) = paired_best_ns(
        &|| {
            std::hint::black_box(
                small_poisoned.has_unknown_protocol_translation_match_scoped(
                    src, miss_v4, 0, 0, "", "", "", None,
                ),
            );
        },
        &|| {
            std::hint::black_box(
                large_poisoned.has_unknown_protocol_translation_match_scoped(
                    src, miss_v4, 0, 0, "", "", "", None,
                ),
            );
        },
        iters,
    );
    let (s_pfx_poison, l_pfx_poison) = paired_best_ns(
        &|| {
            std::hint::black_box(small_pfx.flowless_poisoned_claim(
                crate::session::SHIM_PROTO_FRAGMENT_NO_L4,
                src,
                miss_v4,
                "",
                "",
                "",
                None,
            ));
        },
        &|| {
            std::hint::black_box(large_pfx.flowless_poisoned_claim(
                crate::session::SHIM_PROTO_FRAGMENT_NO_L4,
                src,
                miss_v4,
                "",
                "",
                "",
                None,
            ));
        },
        iters,
    );
    let (s_pfx_xlat, l_pfx_xlat) = paired_best_ns(
        &|| {
            std::hint::black_box(small_pfx.has_unknown_protocol_translation_match_scoped(
                src, miss_v4, 0, 0, "", "", "", None,
            ));
        },
        &|| {
            std::hint::black_box(large_pfx.has_unknown_protocol_translation_match_scoped(
                src, miss_v4, 0, 0, "", "", "", None,
            ));
        },
        iters,
    );
    let (s_pfx_l4, l_pfx_l4) = paired_best_ns(
        &|| {
            std::hint::black_box(small_pfx.flowless_l4_translation_possible(
                crate::ip_proto::PROTO_TCP,
                src,
                miss_v4,
                "",
                "",
                "",
                None,
            ));
        },
        &|| {
            std::hint::black_box(large_pfx.flowless_l4_translation_possible(
                crate::ip_proto::PROTO_TCP,
                src,
                miss_v4,
                "",
                "",
                "",
                None,
            ));
        },
        iters,
    );
    let (s_pfx_lookup, l_pfx_lookup) = paired_best_ns(
        &|| {
            std::hint::black_box(small_pfx.lookup_with_counter_scoped(
                crate::ip_proto::PROTO_UDP,
                src,
                miss_v4,
                0,
                0,
                "",
                "",
                "",
                None,
            ));
        },
        &|| {
            std::hint::black_box(large_pfx.lookup_with_counter_scoped(
                crate::ip_proto::PROTO_UDP,
                src,
                miss_v4,
                0,
                0,
                "",
                "",
                "",
                None,
            ));
        },
        iters,
    );

    eprintln!(
        "19246 ratios (4096h/1k-pfx vs 1): gre_clean={l_gre_clean:.0}/{s_gre_clean:.0} \
         gre_poisoned={l_gre_poisoned:.0}/{s_gre_poisoned:.0} \
         p255_poisoned={l_p255_poisoned:.0}/{s_p255_poisoned:.0} \
         p255_xlat={l_p255_xlat:.0}/{s_p255_xlat:.0} \
         pfx_poison={l_pfx_poison:.0}/{s_pfx_poison:.0} \
         pfx_xlat={l_pfx_xlat:.0}/{s_pfx_xlat:.0} \
         pfx_l4={l_pfx_l4:.0}/{s_pfx_l4:.0} \
         pfx_lookup={l_pfx_lookup:.0}/{s_pfx_lookup:.0}"
    );
    for (name, small, large) in [
        ("gre_clean", s_gre_clean, l_gre_clean),
        ("gre_poisoned", s_gre_poisoned, l_gre_poisoned),
        ("p255_poisoned", s_p255_poisoned, l_p255_poisoned),
        ("p255_xlat", s_p255_xlat, l_p255_xlat),
        ("pfx_poison_1k", s_pfx_poison, l_pfx_poison),
        ("pfx_xlat_1k", s_pfx_xlat, l_pfx_xlat),
        ("pfx_l4_1k", s_pfx_l4, l_pfx_l4),
        ("pfx_lookup_1k", s_pfx_lookup, l_pfx_lookup),
    ] {
        // Pre-fix linear scans over 4096 hosts or 1000 prefixes run ~50x-1000x
        // slower; a 4x + cushion ceiling catches any whole-table regression
        // while staying immune to VM/debug jitter.
        assert!(
            large < 4.0 * small.max(25.0) + cushion,
            "{name}: probe must stay O(1)/O(active_prefix_lengths) \
             (small={small:.0}ns large={large:.0}ns ratio={:.2})",
            large / small.max(1.0)
        );
    }
}

#[test]
fn flowless_poisoned_and_proto255_indexed_parity_19246() {
    let src4: IpAddr = "198.51.100.1".parse().unwrap();
    let other_src4: IpAddr = "198.51.100.2".parse().unwrap();
    let dst_multi: IpAddr = "203.0.113.10".parse().unwrap();
    let dst_p255_counter: IpAddr = "203.0.113.20".parse().unwrap();
    let dst_off_shadow: IpAddr = "203.0.113.30".parse().unwrap();
    let dst_v4_prefix_hit: IpAddr = "203.0.114.77".parse().unwrap();
    let dst_v4_prefix_shadowed_host: IpAddr = "203.0.114.1".parse().unwrap();
    let dst_v4_prefix_miss: IpAddr = "203.0.115.77".parse().unwrap();
    let src6: IpAddr = "2001:db8:1::1".parse().unwrap();
    let dst_v6_prefix_hit: IpAddr = "2001:db8:2::42".parse().unwrap();
    let dst_v6_prefix_miss: IpAddr = "2001:db8:3::42".parse().unwrap();

    let counters = NatCounterStore::default();
    let snaps = vec![
        // Multi-key same destination: healthy tcp/443 + poisoned udp/53 (zone-scoped)
        // + poisoned tcp/80 (source-scoped).
        DestinationNATRuleSnapshot {
            name: "multi-healthy-tcp443".to_string(),
            destination_address: dst_multi.to_string(),
            destination_port: 443,
            protocol: "tcp".to_string(),
            pool_address: "192.168.1.10".to_string(),
            pool_port: 8443,
            ..Default::default()
        },
        DestinationNATRuleSnapshot {
            name: "multi-poisoned-udp53".to_string(),
            from_zone: "untrust".to_string(),
            destination_address: dst_multi.to_string(),
            destination_port: 53,
            protocol: "udp".to_string(),
            pool_address: "192.168.1.11".to_string(),
            lenient_match_dropped: true,
            counter_id: 101,
            ..Default::default()
        },
        DestinationNATRuleSnapshot {
            name: "multi-poisoned-tcp80-src".to_string(),
            from_zone: "trust".to_string(),
            source_addresses: vec![src4.to_string()],
            destination_address: dst_multi.to_string(),
            destination_port: 80,
            protocol: "tcp".to_string(),
            pool_address: "192.168.1.12".to_string(),
            lenient_match_dropped: true,
            counter_id: 102,
            ..Default::default()
        },
        // Protocol-255 concrete-protocol poisoned rule paired with a healthy
        // address-only rule on another protocol on the SAME dst_ip: the
        // winning poisoned rule's hit counter must be returned directly without
        // being lost by a redundant `flowless_poisoned_counter` re-scan.
        DestinationNATRuleSnapshot {
            name: "p255-poisoned-tcp0".to_string(),
            destination_address: dst_p255_counter.to_string(),
            destination_port: 0,
            protocol: "tcp".to_string(),
            pool_address: "192.168.2.10".to_string(),
            lenient_match_dropped: true,
            counter_id: 201,
            ..Default::default()
        },
        DestinationNATRuleSnapshot {
            name: "p255-healthy-udp0".to_string(),
            destination_address: dst_p255_counter.to_string(),
            destination_port: 0,
            protocol: "udp".to_string(),
            pool_address: "192.168.2.11".to_string(),
            counter_id: 202,
            ..Default::default()
        },
        // Protocol-255 `off` on TCP + healthy `PROTO_ANY` on the same dst_ip:
        // probing TCP gets Exempt, so the unrepresented-protocol probe must
        // still see the `PROTO_ANY` translation.
        DestinationNATRuleSnapshot {
            name: "off-tcp0".to_string(),
            destination_address: dst_off_shadow.to_string(),
            destination_port: 0,
            protocol: "tcp".to_string(),
            off: true,
            ..Default::default()
        },
        DestinationNATRuleSnapshot {
            name: "any-translate".to_string(),
            destination_address: dst_off_shadow.to_string(),
            destination_port: 0,
            protocol: String::new(),
            pool_address: "192.168.3.10".to_string(),
            ..Default::default()
        },
        // Healthy exact host inside the poisoned v4 /24 prefix: exact-host
        // precedence must still shadow the broader poisoned prefix.
        DestinationNATRuleSnapshot {
            name: "v4-exact-healthy-shadows-prefix".to_string(),
            destination_address: dst_v4_prefix_shadowed_host.to_string(),
            destination_port: 0,
            protocol: String::new(),
            pool_address: "192.168.4.1".to_string(),
            ..Default::default()
        },
        // Prefix rules in both address families (concrete proto + poisoned).
        DestinationNATRuleSnapshot {
            name: "v4-prefix-poisoned-udp0".to_string(),
            destination_prefix: "203.0.114.0/24".to_string(),
            destination_port: 0,
            protocol: "udp".to_string(),
            pool_address: "192.168.4.10".to_string(),
            lenient_match_dropped: true,
            counter_id: 301,
            ..Default::default()
        },
        DestinationNATRuleSnapshot {
            name: "v6-prefix-poisoned-tcp80".to_string(),
            destination_prefix: "2001:db8:2::/48".to_string(),
            destination_port: 80,
            protocol: "tcp".to_string(),
            pool_address: "fd00::10".to_string(),
            lenient_match_dropped: true,
            counter_id: 302,
            ..Default::default()
        },
        DestinationNATRuleSnapshot {
            name: "v6-prefix-healthy-any".to_string(),
            destination_prefix: "2001:db8:4::/48".to_string(),
            destination_port: 0,
            protocol: String::new(),
            pool_address: "fd00::20".to_string(),
            ..Default::default()
        },
        // Boundary prefix lengths (/1, /31, /127) to pin shift masks.
        DestinationNATRuleSnapshot {
            name: "v4-slash31-healthy".to_string(),
            destination_prefix: "198.18.0.0/31".to_string(),
            destination_port: 0,
            protocol: String::new(),
            pool_address: "192.168.5.1".to_string(),
            ..Default::default()
        },
        DestinationNATRuleSnapshot {
            name: "v6-slash127-healthy".to_string(),
            destination_prefix: "2001:db8:cafe::/127".to_string(),
            destination_port: 0,
            protocol: String::new(),
            pool_address: "fd00::31".to_string(),
            ..Default::default()
        },
    ];
    let table = DnatTable::from_snapshots(&snaps, &counters);

    // 1. Multi-key zone/source filtering on `entries_by_dst` + exact counters.
    let (claimed, ctr) = table.flowless_poisoned_claim(
        crate::ip_proto::PROTO_GRE,
        src4,
        dst_multi,
        "untrust",
        "",
        "",
        None,
    );
    assert!(claimed, "untrust zone must match poisoned udp/53");
    ctr.expect("untrust poisoned claim must carry counter 101")
        .add(64);
    assert_eq!(
        counters.rule_counter(101).unwrap().snapshot(101).packets,
        1,
        "counter 101 must be incremented for untrust poisoned udp/53"
    );

    let (claimed, ctr) = table.flowless_poisoned_claim(
        crate::ip_proto::PROTO_GRE,
        src4,
        dst_multi,
        "trust",
        "",
        "",
        None,
    );
    assert!(claimed, "trust+matching-src must match poisoned tcp/80");
    ctr.expect("trust poisoned claim must carry counter 102")
        .add(64);
    assert_eq!(
        counters.rule_counter(102).unwrap().snapshot(102).packets,
        1,
        "counter 102 must be incremented for trust poisoned tcp/80"
    );

    let (claimed, _) = table.flowless_poisoned_claim(
        crate::ip_proto::PROTO_GRE,
        other_src4,
        dst_multi,
        "trust",
        "",
        "",
        None,
    );
    assert!(
        !claimed,
        "trust+non-matching-src must NOT match source-scoped poisoned tcp/80"
    );

    let (claimed, _) = table.flowless_poisoned_claim(
        crate::ip_proto::PROTO_GRE,
        src4,
        dst_multi,
        "dmz",
        "",
        "",
        None,
    );
    assert!(
        !claimed,
        "unmatched zone must NOT match zone-scoped poisoned rules"
    );

    // 2. Protocol-255 concrete-protocol poison returns the winning counter
    // directly even when another concrete protocol has a healthy rule on the
    // same destination.
    let (claimed, ctr) = table.flowless_poisoned_claim(
        crate::session::SHIM_PROTO_FRAGMENT_NO_L4,
        src4,
        dst_p255_counter,
        "",
        "",
        "",
        None,
    );
    assert!(claimed, "proto-255 must claim concrete poisoned tcp/0");
    ctr.expect("proto-255 concrete poisoned claim must preserve its hit counter")
        .add(64);
    assert_eq!(
        counters.rule_counter(201).unwrap().snapshot(201).packets,
        1,
        "counter 201 (the poisoned tcp/0 rule) must be incremented"
    );

    // 3. Protocol-255 `has_unknown_protocol_translation_match_scoped` with
    // `off` on TCP + `PROTO_ANY` translate on the same host.
    assert!(
        table.has_unknown_protocol_translation_match_scoped(
            src4,
            dst_off_shadow,
            0,
            0,
            "",
            "",
            "",
            None,
        ),
        "PROTO_ANY translate must still match an unrepresented protocol when TCP is off"
    );

    // 4. Prefix poisoned rules (both concrete proto port-0 and port-scoped),
    // exact-host shadowing, and exact counter attribution.
    assert!(
        !table
            .flowless_poisoned_claim(
                crate::ip_proto::PROTO_GRE,
                src4,
                dst_v4_prefix_shadowed_host,
                "",
                "",
                "",
                None,
            )
            .0,
        "healthy exact-host rule must shadow broader poisoned /24 prefix"
    );
    let (claimed, ctr) = table.flowless_poisoned_claim(
        crate::session::SHIM_PROTO_FRAGMENT_NO_L4,
        src4,
        dst_v4_prefix_hit,
        "",
        "",
        "",
        None,
    );
    assert!(claimed, "v4 prefix poisoned udp/0 must claim proto-255");
    ctr.expect("v4 prefix poison must carry counter 301")
        .add(64);
    assert_eq!(
        counters.rule_counter(301).unwrap().snapshot(301).packets,
        1,
        "counter 301 must be incremented for v4 prefix poison"
    );
    assert!(
        !table
            .flowless_poisoned_claim(
                crate::session::SHIM_PROTO_FRAGMENT_NO_L4,
                src4,
                dst_v4_prefix_miss,
                "",
                "",
                "",
                None,
            )
            .0
    );

    let (claimed, ctr) = table.flowless_poisoned_claim(
        crate::session::SHIM_PROTO_FRAGMENT_NO_L4,
        src6,
        dst_v6_prefix_hit,
        "",
        "",
        "",
        None,
    );
    assert!(claimed, "v6 prefix poisoned tcp/80 must claim proto-255");
    ctr.expect("v6 prefix poison must carry counter 302")
        .add(64);
    assert_eq!(
        counters.rule_counter(302).unwrap().snapshot(302).packets,
        1,
        "counter 302 must be incremented for v6 prefix poison"
    );
    assert!(
        !table
            .flowless_poisoned_claim(
                crate::session::SHIM_PROTO_FRAGMENT_NO_L4,
                src6,
                dst_v6_prefix_miss,
                "",
                "",
                "",
                None,
            )
            .0
    );

    // 5. v6 prefix `PROTO_ANY` + boundary /31 and /127 prefix masks.
    assert!(
        table.has_unknown_protocol_translation_match_scoped(
            src6,
            "2001:db8:4::99".parse::<IpAddr>().unwrap(),
            0,
            0,
            "",
            "",
            "",
            None,
        ),
        "v6 PROTO_ANY prefix must match via unknown-protocol probe"
    );
    assert!(
        !table.has_unknown_protocol_translation_match_scoped(
            src4,
            dst_v4_prefix_miss,
            0,
            0,
            "",
            "",
            "",
            None,
        ),
        "v6 PROTO_ANY prefix must not leak onto unrelated v4 destination"
    );
    assert!(table.has_unknown_protocol_translation_match_scoped(
        src4,
        "198.18.0.1".parse().unwrap(),
        0,
        0,
        "",
        "",
        "",
        None,
    ));
    assert!(!table.has_unknown_protocol_translation_match_scoped(
        src4,
        "198.18.0.2".parse().unwrap(),
        0,
        0,
        "",
        "",
        "",
        None,
    ));
    assert!(table.has_unknown_protocol_translation_match_scoped(
        src6,
        "2001:db8:cafe::1".parse().unwrap(),
        0,
        0,
        "",
        "",
        "",
        None,
    ));
    assert!(!table.has_unknown_protocol_translation_match_scoped(
        src6,
        "2001:db8:cafe::2".parse().unwrap(),
        0,
        0,
        "",
        "",
        "",
        None,
    ));

    // 6. `/0` prefix boundary (`0.0.0.0/0` and `::/0`) — shift-safe masking
    // in both debug and release builds, for healthy translation and poison.
    let zero_counters = NatCounterStore::default();
    let zero_table = DnatTable::from_snapshots(
        &[
            DestinationNATRuleSnapshot {
                name: "v4-slash0-poison".to_string(),
                destination_prefix: "0.0.0.0/0".to_string(),
                destination_port: 80,
                protocol: "tcp".to_string(),
                pool_address: "192.168.9.1".to_string(),
                lenient_match_dropped: true,
                counter_id: 401,
                ..Default::default()
            },
            DestinationNATRuleSnapshot {
                name: "v6-slash0-healthy".to_string(),
                destination_prefix: "::/0".to_string(),
                destination_port: 0,
                protocol: String::new(),
                pool_address: "fd00::9".to_string(),
                ..Default::default()
            },
        ],
        &zero_counters,
    );
    let (claimed, ctr) = zero_table.flowless_poisoned_claim(
        crate::ip_proto::PROTO_GRE,
        src4,
        "198.51.100.200".parse().unwrap(),
        "",
        "",
        "",
        None,
    );
    assert!(claimed, "0.0.0.0/0 poisoned rule must match any v4 dst");
    ctr.expect("0.0.0.0/0 poison must carry counter 401")
        .add(64);
    assert_eq!(
        zero_counters
            .rule_counter(401)
            .unwrap()
            .snapshot(401)
            .packets,
        1
    );
    assert!(
        zero_table.has_unknown_protocol_translation_match_scoped(
            src6,
            "2001:db8:abcd::1".parse().unwrap(),
            0,
            0,
            "",
            "",
            "",
            None,
        ),
        "::/0 healthy rule must match any v6 dst"
    );
    assert!(
        !zero_table
            .flowless_poisoned_claim(
                crate::ip_proto::PROTO_GRE,
                src6,
                "2001:db8:abcd::1".parse().unwrap(),
                "",
                "",
                "",
                None,
            )
            .0,
        "v4 0.0.0.0/0 poison must not claim v6 traffic"
    );

    // 7. Per-family exact-vs-prefix poison split: a poisoned IPv6 exact rule
    // combined with healthy IPv4 prefix rules must leave IPv4 unpoisoned
    // while still translating the healthy IPv4 prefix and dropping the
    // poisoned IPv6 host.
    let split_counters = NatCounterStore::default();
    let split_table = DnatTable::from_snapshots(
        &[
            DestinationNATRuleSnapshot {
                name: "v6-exact-poison".to_string(),
                destination_address: "2001:db8:99::1".to_string(),
                destination_port: 443,
                protocol: "tcp".to_string(),
                pool_address: "fd00::99".to_string(),
                lenient_match_dropped: true,
                counter_id: 501,
                ..Default::default()
            },
            DestinationNATRuleSnapshot {
                name: "v4-prefix-healthy".to_string(),
                destination_prefix: "10.88.0.0/16".to_string(),
                destination_port: 0,
                protocol: String::new(),
                pool_address: "192.168.88.1".to_string(),
                ..Default::default()
            },
        ],
        &split_counters,
    );
    assert!(
        !split_table
            .flowless_poisoned_claim(
                crate::session::SHIM_PROTO_FRAGMENT_NO_L4,
                src4,
                "10.88.1.2".parse().unwrap(),
                "",
                "",
                "",
                None,
            )
            .0,
        "poisoned v6 exact rule must not poison healthy v4 prefix traffic"
    );
    assert!(
        split_table.has_unknown_protocol_translation_match_scoped(
            src4,
            "10.88.1.2".parse().unwrap(),
            0,
            0,
            "",
            "",
            "",
            None,
        ),
        "healthy v4 prefix must remain translatable alongside v6 exact poison"
    );
    let (claimed, ctr) = split_table.flowless_poisoned_claim(
        crate::ip_proto::PROTO_GRE,
        src6,
        "2001:db8:99::1".parse().unwrap(),
        "",
        "",
        "",
        None,
    );
    assert!(claimed, "poisoned v6 exact host must still drop");
    ctr.expect("v6 exact poison must carry counter 501").add(64);
    assert_eq!(
        split_counters
            .rule_counter(501)
            .unwrap()
            .snapshot(501)
            .packets,
        1
    );
}
