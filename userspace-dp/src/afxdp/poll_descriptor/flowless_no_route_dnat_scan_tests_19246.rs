// #19246: regression tests for `flowless_no_route_requires_nat_translation`
// hoisting egress-independent destination DNAT probes out of the 5-map
// egress-ifindex loop and deduplicating egress ifindices across those maps.
//
// Uses only pre-existing `frag_assoc` / `ForwardingState` surfaces so
// reverting the production fix turns the scaling assertions RED cleanly.
use super::*;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Instant;

const SRC4: &str = "198.51.100.1";
const OTHER_SRC4: &str = "198.51.100.2";
const MISS4: &str = "198.51.100.99";
const HIT4: &str = "203.0.113.10";

fn v4_meta(protocol: u8) -> UserspaceDpMeta {
    UserspaceDpMeta {
        protocol,
        addr_family: libc::AF_INET as u8,
        l3_offset: 14,
        l4_offset: 34,
        ingress_ifindex: 6,
        pkt_len: 60,
        ..UserspaceDpMeta::default()
    }
}

fn v4_flow(src: &str, dst: &str, protocol: u8) -> SessionFlow {
    let src_ip: IpAddr = src.parse().unwrap();
    let dst_ip: IpAddr = dst.parse().unwrap();
    SessionFlow {
        src_ip,
        dst_ip,
        forward_key: crate::session::SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol,
            src_ip,
            dst_ip,
            src_port: 0,
            dst_port: 0,
            discriminator: Default::default(),
            routing_domain: 0,
        },
    }
}

fn add_egress_ifindices(fw: &mut ForwardingState, count: i32) {
    fw.zone_id_to_name.insert(1, "trust".to_string());
    fw.zone_name_to_id.insert("trust".to_string(), 1);
    fw.zone_id_to_name.insert(2, "untrust".to_string());
    fw.zone_name_to_id.insert("untrust".to_string(), 2);
    for idx in 100..(100 + count) {
        fw.ifindex_to_config_name
            .insert(idx, format!("ge-0/0/{idx}.0"));
        fw.ifindex_to_routing_instance
            .insert(idx, "default".to_string());
        fw.ifindex_to_zone_id.insert(idx, 2);
        fw.ifindex_unambiguous_zone_id.insert(idx, 2);
        fw.egress.insert(
            idx,
            EgressInterface {
                bind_ifindex: idx,
                vlan_id: 0,
                mtu: 1500,
                src_mac: [0x02, 0x00, 0x00, 0x00, 0x00, (idx & 0xff) as u8],
                zone_id: 2,
                redundancy_group: 0,
                primary_v4: Some(Ipv4Addr::new(192, 0, 2, (idx & 0xff) as u8)),
                primary_v6: None,
            },
        );
    }
}

fn time_n<F: FnMut()>(mut f: F, iters: usize) -> f64 {
    let start = Instant::now();
    for _ in 0..iters {
        f();
    }
    start.elapsed().as_nanos() as f64 / iters as f64
}

/// Interleaved paired trials so scheduler jitter cannot systematically skew
/// baseline against scaled cases in CI or debug-mode runs.
fn paired_best_ns(a: &dyn Fn(), b: &dyn Fn(), iters: usize) -> (f64, f64) {
    let warmup = iters / 10;
    for _ in 0..warmup {
        a();
        b();
    }
    let mut best_a = f64::MAX;
    let mut best_b = f64::MAX;
    for round in 0..7 {
        let (ta, tb) = if round % 2 == 0 {
            (time_n(a, iters), time_n(b, iters))
        } else {
            let tb = time_n(b, iters);
            let ta = time_n(a, iters);
            (ta, tb)
        };
        best_a = best_a.min(ta);
        best_b = best_b.min(tb);
    }
    (best_a, best_b)
}

#[test]
fn flowless_no_route_dnat_parity_and_egress_static_snat_19246() {
    let counters = crate::nat::NatCounterStore::default();

    // 1. DNAT-only table (no SNAT / static NAT / NPTv6): matching destination
    // (address-only, port-scoped, poisoned, proto-255) returns true; unrelated
    // destination returns false even with empty egress and with many egress rows.
    let mut fw = ForwardingState::default();
    fw.dnat_table = crate::nat::DnatTable::from_snapshots(
        &[
            crate::DestinationNATRuleSnapshot {
                name: "addr-only".to_string(),
                destination_address: HIT4.to_string(),
                destination_port: 0,
                protocol: String::new(),
                pool_address: "192.168.1.10".to_string(),
                ..Default::default()
            },
            crate::DestinationNATRuleSnapshot {
                name: "poisoned-port".to_string(),
                destination_address: "203.0.113.11".to_string(),
                destination_port: 80,
                protocol: "tcp".to_string(),
                pool_address: "192.168.1.11".to_string(),
                lenient_match_dropped: true,
                ..Default::default()
            },
        ],
        &counters,
    );
    let meta_gre = v4_meta(crate::ip_proto::PROTO_GRE);
    let meta_p255 = v4_meta(crate::session::SHIM_PROTO_FRAGMENT_NO_L4);

    // With empty egress (DNAT-only): hit returns true, miss returns false.
    assert!(flowless_no_route_requires_nat_translation(
        &fw,
        &v4_flow(SRC4, HIT4, crate::ip_proto::PROTO_GRE),
        meta_gre,
        None,
        None,
        None,
        1,
        0,
        NatDecision::default(),
    ));
    assert!(flowless_no_route_requires_nat_translation(
        &fw,
        &v4_flow(
            SRC4,
            "203.0.113.11",
            crate::session::SHIM_PROTO_FRAGMENT_NO_L4
        ),
        meta_p255,
        None,
        None,
        None,
        1,
        0,
        NatDecision::default(),
    ));
    assert!(!flowless_no_route_requires_nat_translation(
        &fw,
        &v4_flow(SRC4, MISS4, crate::ip_proto::PROTO_GRE),
        meta_gre,
        None,
        None,
        None,
        1,
        0,
        NatDecision::default(),
    ));
    assert!(!flowless_no_route_requires_nat_translation(
        &fw,
        &v4_flow(SRC4, MISS4, crate::session::SHIM_PROTO_FRAGMENT_NO_L4),
        meta_p255,
        None,
        None,
        None,
        1,
        0,
        NatDecision::default(),
    ));

    // When destination rewrite is already applied, DNAT-only returns false.
    let applied = NatDecision {
        rewrite_dst: Some("192.168.1.10".parse().unwrap()),
        ..NatDecision::default()
    };
    assert!(!flowless_no_route_requires_nat_translation(
        &fw,
        &v4_flow(SRC4, HIT4, crate::ip_proto::PROTO_GRE),
        meta_gre,
        None,
        None,
        None,
        1,
        0,
        applied,
    ));

    // 2. Egress-dependent port-scoped static SNAT on an ifindex present in
    // map 4 (`ifindex_unambiguous_zone_id`) + map 5 (`egress`) must still be
    // detected when `destination_applied == false`.
    let mut fw_static = ForwardingState::default();
    add_egress_ifindices(&mut fw_static, 2);
    fw_static.zone_id_to_name.insert(3, "dmz".to_string());
    fw_static.zone_name_to_id.insert("dmz".to_string(), 3);
    fw_static.ifindex_unambiguous_zone_id.insert(200, 3);
    fw_static.egress.insert(
        200,
        EgressInterface {
            bind_ifindex: 200,
            vlan_id: 0,
            mtu: 1500,
            src_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0xc8],
            zone_id: 3,
            redundancy_group: 0,
            primary_v4: Some(Ipv4Addr::new(192, 0, 2, 200)),
            primary_v6: None,
        },
    );
    fw_static.static_nat = crate::nat::StaticNatTable::from_snapshots(
        &[crate::StaticNATRuleSnapshot {
            name: "port-static-dmz".to_string(),
            from_zone: "dmz".to_string(),
            external_ip: "203.0.113.50".to_string(),
            internal_ip: SRC4.to_string(),
            match_destination_port: 443,
            mapped_port: 8443,
            ..Default::default()
        }],
        &counters,
    );
    assert!(
        flowless_no_route_requires_nat_translation(
            &fw_static,
            &v4_flow(SRC4, MISS4, crate::session::SHIM_PROTO_FRAGMENT_NO_L4),
            meta_p255,
            None,
            None,
            None,
            1,
            0,
            NatDecision::default(),
        ),
        "egress-scoped port-mapped static SNAT on dmz egress must still fence NoRoute"
    );

    // 3. Dedicated 5th-map (`forwarding.egress`) dedup check: maps 1..4 are
    // completely empty and `ifindex 200` lives SOLELY in `forwarding.egress`,
    // so only loop 5 executes (and `egress.is_empty()` is false).
    let mut fw_egress_only = ForwardingState::default();
    fw_egress_only.egress.insert(
        200,
        EgressInterface {
            bind_ifindex: 200,
            vlan_id: 0,
            mtu: 1500,
            src_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0xc8],
            zone_id: 0,
            redundancy_group: 0,
            primary_v4: Some(Ipv4Addr::new(192, 0, 2, 200)),
            primary_v6: None,
        },
    );
    fw_egress_only.static_nat = crate::nat::StaticNatTable::from_snapshots(
        &[crate::StaticNATRuleSnapshot {
            name: "port-static-unscoped".to_string(),
            external_ip: "203.0.113.51".to_string(),
            internal_ip: SRC4.to_string(),
            match_destination_port: 443,
            mapped_port: 8443,
            ..Default::default()
        }],
        &counters,
    );
    assert!(
        flowless_no_route_requires_nat_translation(
            &fw_egress_only,
            &v4_flow(SRC4, MISS4, crate::session::SHIM_PROTO_FRAGMENT_NO_L4),
            meta_p255,
            None,
            None,
            None,
            1,
            0,
            NatDecision::default(),
        ),
        "5th-map-only egress ifindex must still be probed for unscoped port-mapped static SNAT"
    );
    assert!(
        !flowless_no_route_requires_nat_translation(
            &fw_egress_only,
            &v4_flow(OTHER_SRC4, MISS4, crate::session::SHIM_PROTO_FRAGMENT_NO_L4),
            meta_p255,
            None,
            None,
            None,
            1,
            0,
            NatDecision::default(),
        ),
        "5th-map-only egress control with non-matching source must return false"
    );

    // 4. Empty `egress` with SNAT configured preserves fail-closed `true`.
    let mut fw_no_egress = ForwardingState::default();
    fw_no_egress.source_nat_rules = crate::nat::parse_source_nat_rules_with_previous(
        &[crate::SourceNATRuleSnapshot {
            name: "snat-1".to_string(),
            from_zone: "trust".to_string(),
            to_zone: "untrust".to_string(),
            source_addresses: vec!["10.0.0.0/8".to_string()],
            interface_mode: true,
            ..Default::default()
        }],
        None,
        &counters,
        0,
    );
    assert!(
        flowless_no_route_requires_nat_translation(
            &fw_no_egress,
            &v4_flow(SRC4, MISS4, crate::ip_proto::PROTO_GRE),
            meta_gre,
            None,
            None,
            None,
            1,
            0,
            NatDecision::default(),
        ),
        "empty egress with SNAT configured must keep fail-closed true"
    );
}

#[test]
fn flowless_no_route_hoists_dnat_out_of_egress_loop_19246() {
    let counters = crate::nat::NatCounterStore::default();

    // Build 64 unrelated v4 DNAT prefix rules + 1 poisoned host rule on another
    // IP + 1 non-matching source NAT rule so the egress loop still executes
    // (isolating the hoisting + 5-map dedup fix).
    let mut dnat_snaps: Vec<crate::DestinationNATRuleSnapshot> = (0..64)
        .map(|i| crate::DestinationNATRuleSnapshot {
            name: format!("pfx-{i}"),
            destination_prefix: format!("10.200.{i}.0/24"),
            destination_port: 0,
            protocol: "udp".to_string(),
            pool_address: format!("192.168.100.{i}"),
            ..Default::default()
        })
        .collect();
    dnat_snaps.push(crate::DestinationNATRuleSnapshot {
        name: "poisoned-other".to_string(),
        destination_address: "203.0.113.250".to_string(),
        destination_port: 80,
        protocol: "tcp".to_string(),
        pool_address: "192.168.100.250".to_string(),
        lenient_match_dropped: true,
        ..Default::default()
    });
    let dnat_table = crate::nat::DnatTable::from_snapshots(&dnat_snaps, &counters);
    let snat_rules = crate::nat::parse_source_nat_rules_with_previous(
        &[crate::SourceNATRuleSnapshot {
            name: "unrelated-snat".to_string(),
            from_zone: "other".to_string(),
            to_zone: "other2".to_string(),
            source_addresses: vec!["10.99.0.0/16".to_string()],
            interface_mode: true,
            ..Default::default()
        }],
        None,
        &counters,
        0,
    );

    let mut fw_64 = ForwardingState::default();
    add_egress_ifindices(&mut fw_64, 64);
    fw_64.dnat_table = dnat_table.clone();
    fw_64.source_nat_rules = snat_rules;

    // Also compare DNAT-only (0 SNAT rules) with 1 vs 64 interfaces across
    // all 5 maps: with hoisting + empty-source short-circuit, 64 interfaces
    // costs the same as 1 interface (~1x instead of ~64x-320x).
    let mut fw_dnat_only_1 = ForwardingState::default();
    add_egress_ifindices(&mut fw_dnat_only_1, 1);
    fw_dnat_only_1.dnat_table = dnat_table.clone();

    let mut fw_dnat_only_64 = ForwardingState::default();
    add_egress_ifindices(&mut fw_dnat_only_64, 64);
    fw_dnat_only_64.dnat_table = dnat_table;

    let flow_p255 = v4_flow(SRC4, MISS4, crate::session::SHIM_PROTO_FRAGMENT_NO_L4);
    let meta_p255 = v4_meta(crate::session::SHIM_PROTO_FRAGMENT_NO_L4);
    let dst_applied = NatDecision {
        rewrite_dst: Some("192.168.1.1".parse().unwrap()),
        ..NatDecision::default()
    };

    assert!(!flowless_no_route_requires_nat_translation(
        &fw_64,
        &flow_p255,
        meta_p255,
        None,
        None,
        None,
        1,
        0,
        NatDecision::default(),
    ));
    assert!(!flowless_no_route_requires_nat_translation(
        &fw_dnat_only_64,
        &flow_p255,
        meta_p255,
        None,
        None,
        None,
        1,
        0,
        NatDecision::default(),
    ));

    let iters = if cfg!(debug_assertions) {
        150usize
    } else {
        500usize
    };
    let cushion_dnat = if cfg!(debug_assertions) {
        3_000.0
    } else {
        500.0
    };
    let cushion_snat = if cfg!(debug_assertions) {
        10_000.0
    } else {
        2_000.0
    };

    let (dnat_only_1, dnat_only_64) = paired_best_ns(
        &|| {
            std::hint::black_box(flowless_no_route_requires_nat_translation(
                &fw_dnat_only_1,
                &flow_p255,
                meta_p255,
                None,
                None,
                None,
                1,
                0,
                NatDecision::default(),
            ));
        },
        &|| {
            std::hint::black_box(flowless_no_route_requires_nat_translation(
                &fw_dnat_only_64,
                &flow_p255,
                meta_p255,
                None,
                None,
                None,
                1,
                0,
                NatDecision::default(),
            ));
        },
        iters,
    );
    // Paired comparison of `destination_applied = false` vs `true` on `fw_64`:
    // with destination DNAT hoisted once (not repeated across 64x5 egress
    // keys), `with_snat_64` stays tightly bounded by `with_snat_64_dst_applied`
    // plus one destination probe.
    let (with_snat_64_dst_applied, with_snat_64) = paired_best_ns(
        &|| {
            std::hint::black_box(flowless_no_route_requires_nat_translation(
                &fw_64,
                &flow_p255,
                meta_p255,
                None,
                None,
                None,
                1,
                0,
                dst_applied,
            ));
        },
        &|| {
            std::hint::black_box(flowless_no_route_requires_nat_translation(
                &fw_64,
                &flow_p255,
                meta_p255,
                None,
                None,
                None,
                1,
                0,
                NatDecision::default(),
            ));
        },
        iters,
    );

    eprintln!(
        "19246 NoRoute timings: dnat_only_1={dnat_only_1:.0}ns dnat_only_64={dnat_only_64:.0}ns \
         with_snat_64={with_snat_64:.0}ns dst_applied_64={with_snat_64_dst_applied:.0}ns \
         snat_ratio={:.2}",
        with_snat_64 / with_snat_64_dst_applied.max(1.0)
    );
    assert!(
        dnat_only_64 < 4.0 * dnat_only_1.max(25.0) + cushion_dnat,
        "DNAT-only NoRoute must not scale with egress map count \
         (1-if={dnat_only_1:.0}ns 64-if={dnat_only_64:.0}ns ratio={:.2})",
        dnat_only_64 / dnat_only_1.max(1.0)
    );
    assert!(
        with_snat_64
            < 3.0 * with_snat_64_dst_applied.max(100.0)
                + 4.0 * dnat_only_1.max(100.0)
                + cushion_snat,
        "NoRoute destination DNAT cost must stay O(1) hoisted, not multiplied across \
         64x5 egress entries (single_dnat={dnat_only_1:.0}ns with_snat_64={with_snat_64:.0}ns \
         dst_applied_64={with_snat_64_dst_applied:.0}ns)"
    );
}
