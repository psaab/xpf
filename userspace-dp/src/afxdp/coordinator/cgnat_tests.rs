use super::*;
use crate::nat::{
    InterfaceNatAllocators, NatHolder, NatScopeCtx, SourceNatLookup,
    match_source_nat_result_for_tuple, parse_source_nat_rules, release_source_nat_allocation,
};
use crate::protocol::SourceNATRuleSnapshot;
use crate::session::SessionKey;
use std::net::Ipv4Addr;

fn make_pba_coordinator(
    pool_name: &str,
    ext_ip: &str,
    port_low: u16,
    port_high: u16,
    block_size: u16,
    hold_down_secs: u32,
    active_timeout_secs: u32,
) -> Coordinator {
    let mut coord = Coordinator::new();
    let snap = SourceNATRuleSnapshot {
        rule_set: "rs-cgnat".into(),
        name: format!("r-{pool_name}"),
        from_zone: "trust".into(),
        to_zone: "untrust".into(),
        pool_name: pool_name.into(),
        pool_addresses: vec![format!("{ext_ip}/32")],
        port_low,
        port_high,
        pba_block_size: block_size,
        pba_max_blocks_per_host: 1,
        pba_active_block_timeout_secs: active_timeout_secs,
        pba_block_hold_down_secs: hold_down_secs,
        ..Default::default()
    };
    coord.forwarding.source_nat_rules = parse_source_nat_rules(&[snap]);
    coord
}

#[test]
fn pba_paged_export_snapshot_survives_inter_page_expiry_without_skip_19743() {
    let mut coord = make_pba_coordinator("pba1", "203.0.113.10", 1024, 3072, 1, 5, 0);
    let iface_allocs = InterfaceNatAllocators::default();
    let scope = NatScopeCtx::default();
    let t0 = 10_000_000_000u64;

    // Allocate 2049 distinct 1-port PBA blocks across 2049 subscribers.
    let mut first_key = None;
    let mut first_nat = None;
    for idx in 0..2049u32 {
        let sub = IpAddr::V4(Ipv4Addr::new(100, 64, (idx >> 8) as u8, (idx & 0xff) as u8));
        let dst = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        let mut counter = None;
        let SourceNatLookup::Matched(nat) = match_source_nat_result_for_tuple(
            &iface_allocs,
            &coord.forwarding.source_nat_rules,
            &scope,
            "trust",
            "untrust",
            sub,
            dst,
            Some(17),
            40000,
            53,
            None,
            None,
            t0,
            false,
            false,
            NatHolder::Untracked,
            &mut counter,
        ) else {
            panic!("PBA allocation {idx} failed");
        };
        if nat.rewrite_src_port == Some(1024) {
            first_key = Some(SessionKey {
                addr_family: libc::AF_INET as u8,
                protocol: 17,
                src_ip: sub,
                dst_ip: dst,
                src_port: 40000,
                dst_port: 53,
                discriminator: Default::default(),
                routing_domain: 0,
            });
            first_nat = Some(nat);
        }
    }
    // Release the lowest-port block (port 1024) at t0 -> enters 5s hold-down.
    let k0 = first_key.expect("port 1024 allocated");
    let n0 = first_nat.expect("port 1024 nat decision");
    assert!(release_source_nat_allocation(
        &iface_allocs,
        &coord.forwarding.source_nat_rules,
        &k0,
        n0,
        false,
        t0,
    ));

    // Page 1 at t0 + 1s (before port 1024's hold-down expires): 2048 leases.
    let (page1, more1, cursor1) = coord.export_pba_leases_paged_at(0, 2048, t0 + 1_000_000_000);
    assert_eq!(page1.len(), 2048);
    assert!(more1);
    assert_eq!(cursor1, 2048);

    // Before page 2, port 1024's 5s hold-down expires at t0 + 6s and is swept!
    let swept = coord.forwarding.source_nat_rules[0]
        .pool_allocator
        .sweep_pba_expired(t0 + 6_000_000_000);
    assert_eq!(
        swept, 1,
        "lowest-key hold-down block must expire between pages"
    );

    // Page 2 MUST still deliver the 2049th live lease (port 3072) instead of
    // returning empty because the live vector shrank to 2048!
    let (page2, more2, cursor2) =
        coord.export_pba_leases_paged_at(cursor1, 2048, t0 + 6_000_000_000);
    assert_eq!(
        page2.len(),
        1,
        "tail live lease must not be skipped on inter-page expiry"
    );
    assert!(!more2);
    assert_eq!(cursor2, 0);
    assert!(
        coord.pba_export_snapshot.is_none(),
        "snapshot must be released on final page"
    );

    // Verify exact 2049 unique ports (1024..=3072) across page1 + page2.
    let mut seen_ports = HashSet::new();
    for (_, rec) in page1.into_iter().chain(page2.into_iter()) {
        assert!(
            seen_ports.insert(rec.port_low),
            "duplicate port {}",
            rec.port_low
        );
    }
    assert_eq!(seen_ports.len(), 2049);
    assert!(
        seen_ports.contains(&3072),
        "tail live block 3072 must be exported"
    );

    // Verify snapshot TTL expires abandoned cursors cleanly.
    let (_, more_ttl, cur_ttl) = coord.export_pba_leases_paged_at(0, 1024, t0 + 7_000_000_000);
    assert!(more_ttl);
    let (after_ttl, more_after, _) = coord.export_pba_leases_paged_at(
        cur_ttl,
        1024,
        t0 + 7_000_000_000 + PBA_EXPORT_SNAPSHOT_TTL_NS + 1,
    );
    assert!(after_ttl.is_empty() && !more_after);
    assert!(coord.pba_export_snapshot.is_none());
}

#[test]
fn pba_full_set_snapshot_prunes_vanished_blocks_across_chunks_and_pools_19744() {
    let mut standby = Coordinator::new();
    let snaps = vec![
        SourceNATRuleSnapshot {
            rule_set: "rs-cgnat".into(),
            name: "r-pool-a".into(),
            from_zone: "trust".into(),
            to_zone: "untrust".into(),
            pool_name: "pool-a".into(),
            pool_addresses: vec!["203.0.113.10/32".into()],
            port_low: 1024,
            port_high: 1151,
            pba_block_size: 64,
            pba_max_blocks_per_host: 2,
            pba_active_block_timeout_secs: 0,
            pba_block_hold_down_secs: 0,
            ..Default::default()
        },
        SourceNATRuleSnapshot {
            rule_set: "rs-cgnat".into(),
            name: "r-pool-b".into(),
            from_zone: "trust".into(),
            to_zone: "untrust".into(),
            pool_name: "pool-b".into(),
            pool_addresses: vec!["203.0.113.20/32".into()],
            port_low: 1024,
            port_high: 1151,
            pba_block_size: 64,
            pba_max_blocks_per_host: 2,
            pba_active_block_timeout_secs: 0,
            pba_block_hold_down_secs: 0,
            ..Default::default()
        },
    ];
    standby.forwarding.source_nat_rules = parse_source_nat_rules(&snaps);

    let rec = |pool: &str, sub_d: u8, ext_d: u8, lo: u16, hi: u16, generation: u64| {
        (
            pool.to_string(),
            PbaBlockSyncRecord {
                subscriber_ip: IpAddr::V4(Ipv4Addr::new(100, 64, 0, sub_d)),
                routing_scope: 0,
                external_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, ext_d)),
                port_low: lo,
                port_high: hi,
                generation,
                remaining_active_ns: 0,
                remaining_hold_down_ns: 0,
                state: 1,
            },
        )
    };

    let a1 = rec("pool-a", 1, 10, 1024, 1087, 1);
    let a2 = rec("pool-a", 2, 10, 1088, 1151, 2);
    let b1 = rec("pool-b", 3, 20, 1024, 1087, 1);

    // Initial full snapshot installs 2 blocks in pool-a and 1 block in pool-b.
    assert_eq!(
        standby.import_pba_leases(&[a1.clone(), a2.clone(), b1.clone()], true, true),
        3
    );
    assert_eq!(
        standby.forwarding.source_nat_rules[0]
            .pool_allocator
            .pba_snapshot()
            .pba_active_blocks,
        2
    );
    assert_eq!(
        standby.forwarding.source_nat_rules[1]
            .pool_allocator
            .pba_snapshot()
            .pba_active_blocks,
        1
    );

    // Nonempty full-set transition (2->1 in pool-a, 1->0 in pool-b):
    // a1 and b1 vanished on the primary with hold_down=0 and active_timeout=0.
    // Multi-chunk import: chunk 1 begins snapshot (no prune yet), chunk 2 ends it.
    assert_eq!(standby.import_pba_leases(&[a2.clone()], true, false), 1);
    // Before snapshot_end, vanished blocks are NOT pruned yet.
    assert_eq!(
        standby.forwarding.source_nat_rules[0]
            .pool_allocator
            .pba_snapshot()
            .pba_active_blocks,
        2,
        "mid-snapshot must not prune before snapshot_end"
    );
    // Final chunk completes snapshot -> vanished a1 AND vanished b1 are pruned!
    assert_eq!(standby.import_pba_leases(&[], false, true), 0);
    let snap_a = standby.forwarding.source_nat_rules[0]
        .pool_allocator
        .pba_snapshot();
    let snap_b = standby.forwarding.source_nat_rules[1]
        .pool_allocator
        .pba_snapshot();
    assert_eq!(snap_a.pba_active_blocks, 1, "vanished a1 must be pruned");
    assert_eq!(
        snap_a.pba_subscribers, 1,
        "vanished a1 subscriber must be pruned"
    );
    assert_eq!(
        snap_b.pba_active_blocks, 0,
        "vanished b1 across pool-b must be pruned"
    );
    assert_eq!(
        snap_b.pba_subscribers, 0,
        "vanished b1 subscriber must be pruned"
    );
}

#[test]
fn drain_nat_logs_fair_across_pools_without_starvation_19748() {
    let mut coord = Coordinator::new();
    let snaps = vec![
        SourceNATRuleSnapshot {
            rule_set: "rs-cgnat".into(),
            name: "r-pool-a".into(),
            from_zone: "trust".into(),
            to_zone: "untrust".into(),
            pool_name: "pool-a".into(),
            pool_addresses: vec!["198.51.100.1/32".into()],
            port_low: 1024,
            port_high: 2047,
            pba_block_size: 64,
            pba_max_blocks_per_host: 2,
            ..Default::default()
        },
        SourceNATRuleSnapshot {
            rule_set: "rs-cgnat".into(),
            name: "r-pool-b".into(),
            from_zone: "trust".into(),
            to_zone: "untrust".into(),
            pool_name: "pool-b".into(),
            pool_addresses: vec!["198.51.101.1/32".into()],
            port_low: 1024,
            port_high: 2047,
            pba_block_size: 64,
            pba_max_blocks_per_host: 2,
            ..Default::default()
        },
    ];
    coord.forwarding.source_nat_rules = parse_source_nat_rules(&snaps);

    // Queue >512 events in pool-a and 1 event in pool-b.
    let now = monotonic_nanos();
    for _ in 0..600 {
        let _ = coord.forwarding.source_nat_rules[0]
            .pool_allocator
            .emit_test_nat_log(now);
    }
    let _ = coord.forwarding.source_nat_rules[1]
        .pool_allocator
        .emit_test_nat_log(now);

    let (batch1, _, _) = coord.drain_nat_logs(512);
    assert_eq!(batch1.len(), 512, "work-conserving fill up to 512 cap");
    let pool_a_count = batch1.iter().filter(|(p, _)| p == "pool-a").count();
    let pool_b_count = batch1.iter().filter(|(p, _)| p == "pool-b").count();
    assert_eq!(
        pool_b_count, 1,
        "pool-b event must drain immediately without starvation"
    );
    assert_eq!(
        pool_a_count, 511,
        "pool-a uses remaining work-conserving budget"
    );

    // Sustained replenishment of pool-a (>512 events every tick) while pool-b
    // gets 1 event per tick: pool-b must continue draining every tick within
    // the 512 response cap.
    for tick in 0..3 {
        for _ in 0..600 {
            let _ = coord.forwarding.source_nat_rules[0]
                .pool_allocator
                .emit_test_nat_log(now);
        }
        let _ = coord.forwarding.source_nat_rules[1]
            .pool_allocator
            .emit_test_nat_log(now);
        let (batch, _, _) = coord.drain_nat_logs(512);
        assert!(batch.len() <= 512, "tick {tick}: response cap exceeded");
        assert_eq!(
            batch.iter().filter(|(p, _)| p == "pool-b").count(),
            1,
            "tick {tick}: pool-b must drain every tick despite saturated pool-a"
        );
    }
}

#[test]
fn nat_log_interim_paged_snapshot_covers_all_active_blocks_19749() {
    let mut coord = Coordinator::new();
    let snaps = vec![
        SourceNATRuleSnapshot {
            rule_set: "rs-cgnat".into(),
            name: "r-pool-a".into(),
            from_zone: "trust".into(),
            to_zone: "untrust".into(),
            pool_name: "pool-a".into(),
            pool_addresses: vec!["198.51.100.1/32".into()],
            port_low: 1024,
            port_high: 4023,
            pba_block_size: 1,
            pba_max_blocks_per_host: 1,
            pba_active_block_timeout_secs: 60,
            pba_block_hold_down_secs: 0,
            ..Default::default()
        },
        SourceNATRuleSnapshot {
            rule_set: "rs-cgnat".into(),
            name: "r-pool-b".into(),
            from_zone: "trust".into(),
            to_zone: "untrust".into(),
            pool_name: "pool-b".into(),
            pool_addresses: vec!["198.51.101.1/32".into()],
            port_low: 1024,
            port_high: 4023,
            pba_block_size: 1,
            pba_max_blocks_per_host: 1,
            pba_active_block_timeout_secs: 60,
            pba_block_hold_down_secs: 0,
            ..Default::default()
        },
    ];
    coord.forwarding.source_nat_rules = parse_source_nat_rules(&snaps);

    // Install 2500 active 1-port blocks across two pools (1500 in pool-a, 1000 in pool-b).
    let t0 = 50_000_000_000u64;
    let mut leases = Vec::with_capacity(2500);
    for i in 0..1500u32 {
        let port = 1024 + i as u16;
        leases.push((
            "pool-a".to_string(),
            PbaBlockSyncRecord {
                subscriber_ip: IpAddr::V4(Ipv4Addr::new(
                    10,
                    0,
                    ((i >> 8) & 0xff) as u8,
                    (i & 0xff) as u8,
                )),
                routing_scope: 0,
                external_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
                port_low: port,
                port_high: port,
                generation: (i + 1) as u64,
                remaining_active_ns: 60_000_000_000,
                remaining_hold_down_ns: 0,
                state: 1,
            },
        ));
    }
    for i in 0..1000u32 {
        let port = 1024 + i as u16;
        leases.push((
            "pool-b".to_string(),
            PbaBlockSyncRecord {
                subscriber_ip: IpAddr::V4(Ipv4Addr::new(
                    10,
                    1,
                    ((i >> 8) & 0xff) as u8,
                    (i & 0xff) as u8,
                )),
                routing_scope: 0,
                external_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 101, 1)),
                port_low: port,
                port_high: port,
                generation: (i + 1) as u64,
                remaining_active_ns: 60_000_000_000,
                remaining_hold_down_ns: 0,
                state: 1,
            },
        ));
    }
    assert_eq!(coord.import_pba_leases(&leases, true, true), 2500);

    // Page 1: capped at 2048 events.
    let (page1, _, _, more1, cur1) = coord.snapshot_nat_log_interim_paged_at(0, 0, t0);
    assert_eq!(page1.len(), NAT_LOG_INTERIM_DEFAULT_PAGE);
    assert!(more1);
    assert_eq!(cur1, NAT_LOG_INTERIM_DEFAULT_PAGE as u32);
    assert!(coord.nat_log_interim_snapshot.is_some());

    // Expire all live imported leases in pool-a between page 1 and page 2:
    // snapshot isolation must still deliver the remaining 452 blocks cleanly.
    let _ = coord.forwarding.source_nat_rules[0]
        .pool_allocator
        .clear_imported_pba_leases();

    let (page2, _, _, more2, cur2) =
        coord.snapshot_nat_log_interim_paged_at(cur1, 0, t0 + 1_000_000_000);
    assert_eq!(page2.len(), 2500 - NAT_LOG_INTERIM_DEFAULT_PAGE);
    assert!(!more2);
    assert_eq!(cur2, 0);
    assert!(
        coord.nat_log_interim_snapshot.is_none(),
        "snapshot must be freed once final page completes"
    );

    let mut seen = BTreeSet::new();
    for (pool, ev) in page1.into_iter().chain(page2.into_iter()) {
        assert!(
            seen.insert((pool.clone(), ev.port_low)),
            "duplicate interim block ({pool}, {})",
            ev.port_low
        );
    }
    assert_eq!(seen.len(), 2500);

    // Abandoned cursor expires cleanly after TTL.
    let (_, _, _, more_ttl, cur_ttl) =
        coord.snapshot_nat_log_interim_paged_at(0, 100, t0 + 2_000_000_000);
    assert!(more_ttl);
    let (after_ttl, _, _, more_after, _) = coord.snapshot_nat_log_interim_paged_at(
        cur_ttl,
        100,
        t0 + 2_000_000_000 + NAT_LOG_INTERIM_SNAPSHOT_TTL_NS + 1,
    );
    assert!(after_ttl.is_empty() && !more_after);
    assert!(coord.nat_log_interim_snapshot.is_none());
}
