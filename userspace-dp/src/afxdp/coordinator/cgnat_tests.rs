use super::*;
use crate::nat::{
    InterfaceNatAllocators, NatHolder, NatLogKind, NatScopeCtx, SourceNatLookup,
    match_source_nat_result_for_tuple, parse_source_nat_rules, release_source_nat_allocation,
};
use crate::protocol::SourceNATRuleSnapshot;
use crate::session::SessionKey;
use std::collections::BTreeSet;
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
        standby
            .import_pba_leases(&[a1.clone(), a2.clone(), b1.clone()], true, true)
            .unwrap(),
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
    assert_eq!(
        standby
            .import_pba_leases(&[a2.clone()], true, false)
            .unwrap(),
        1
    );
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
    assert_eq!(standby.import_pba_leases(&[], false, true).unwrap(), 0);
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
    assert_eq!(coord.import_pba_leases(&leases, true, true).unwrap(), 2500);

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

#[test]
fn nat_audit_two_pass_reconciliation_symmetric_and_object_scoped_19844() {
    let make_pass2 = |violations: Vec<NatAuditViolation>| NatAuditPassSummary {
        pools_audited: 1,
        active_sessions: 4,
        allocated_ports: 8,
        active_pba_blocks: 2,
        quarantined_blocks: 0,
        pcp_pins: 0,
        violations,
    };
    let blk_v = |block_idx: usize, sub_last: u8| NatAuditViolation {
        check: "pba-grid-shard-mismatch".to_string(),
        pool_name: "pool-a".to_string(),
        object: NatAuditObjectKey::PbaSubscriberBlock {
            addr_index: 0,
            block_idx,
            subscriber_ip: IpAddr::V4(Ipv4Addr::new(100, 64, 0, sub_last)),
            routing_scope: 0,
        },
        detail: format!("block {block_idx} mismatch"),
    };

    // 1. Clean -> mismatch: second-only observation MUST be transient, not confirmed.
    let rep_clean_to_err = reconcile_nat_audit_passes(Vec::new(), make_pass2(vec![blk_v(0, 1)]));
    assert!(rep_clean_to_err.consistent);
    assert!(rep_clean_to_err.violations.is_empty());
    assert_eq!(rep_clean_to_err.transient_findings, 1);

    // 2. Mismatch -> clean: first-only observation MUST be transient, not confirmed.
    let rep_err_to_clean = reconcile_nat_audit_passes(vec![blk_v(0, 1)], make_pass2(Vec::new()));
    assert!(rep_err_to_clean.consistent);
    assert!(rep_err_to_clean.violations.is_empty());
    assert_eq!(rep_err_to_clean.transient_findings, 1);

    // 3. Repeated identical mismatch on the same block -> confirmed, 0 transient.
    let rep_persistent =
        reconcile_nat_audit_passes(vec![blk_v(0, 1)], make_pass2(vec![blk_v(0, 1)]));
    assert!(!rep_persistent.consistent);
    assert_eq!(rep_persistent.violations.len(), 1);
    assert_eq!(rep_persistent.violations[0].check, "pba-grid-shard-mismatch");
    assert_eq!(rep_persistent.violations[0].pool_name, "pool-a");
    assert_eq!(rep_persistent.transient_findings, 0);

    // 4. Same check + pool on two distinct blocks -> NEITHER confirmed, both transient.
    let rep_distinct_blocks =
        reconcile_nat_audit_passes(vec![blk_v(0, 1)], make_pass2(vec![blk_v(1, 2)]));
    assert!(rep_distinct_blocks.consistent);
    assert!(rep_distinct_blocks.violations.is_empty());
    assert_eq!(rep_distinct_blocks.transient_findings, 2);

    // 5. Clean coordinator audit end-to-end reports consistent with 0 transient.
    let coord = make_pba_coordinator("pool-a", "203.0.113.10", 1024, 1151, 64, 0, 0);
    let live_rep = coord.audit_nat_consistency();
    assert!(live_rep.consistent);
    assert_eq!(live_rep.pools_audited, 1);
    assert_eq!(live_rep.transient_findings, 0);
    assert!(live_rep.violations.is_empty());
}

#[test]
fn nat_test_logging_returns_synthetic_probe_without_draining_queued_events_19845() {
    let mut coord = make_pba_coordinator("pool-a", "203.0.113.10", 1024, 1151, 64, 0, 0);
    let t0 = 10_000_000_000u64;

    // Empty ring returns exactly one synthetic probe and leaves ring empty.
    let (empty_probe, empty_emitted, empty_dropped) = coord.emit_nat_test_log();
    assert_eq!(empty_probe.len(), 1);
    assert_eq!(empty_emitted, 1);
    assert_eq!(empty_dropped, 0);
    assert_eq!(empty_probe[0].0, "pool-a");
    assert_eq!(empty_probe[0].1.kind_enum(), Some(NatLogKind::BlockActive));
    assert_eq!(
        empty_probe[0].1.subscriber_ip(),
        IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))
    );
    let (after_empty, _, _) = coord.drain_nat_logs(128);
    assert!(after_empty.is_empty());

    // Preload 64 distinguishable real events into the SAME shard as the synthetic probe.
    for i in 0..64u16 {
        let real_ev = NatLogEvent::new(
            NatLogKind::BlockAlloc,
            IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
            0,
            2000 + i,
            2000 + i,
            0,
            t0 + u64::from(i),
        );
        coord.forwarding.source_nat_rules[0]
            .pool_allocator
            .emit_nat_log_event_for_test(real_ev);
    }

    // Test probe MUST return exactly the 1 synthetic probe without consuming real events.
    let (probe, _, _) = coord.emit_nat_test_log();
    assert_eq!(probe.len(), 1);
    assert_eq!(probe[0].0, "pool-a");
    assert_eq!(probe[0].1.kind_enum(), Some(NatLogKind::BlockActive));
    assert_eq!(probe[0].1.port_low, 1024);

    // Subsequent ordinary drain MUST yield all 64 real events in exact FIFO order.
    let (drained, _, _) = coord.drain_nat_logs(128);
    assert_eq!(drained.len(), 64);
    for (idx, (pool, ev)) in drained.iter().enumerate() {
        assert_eq!(pool, "pool-a");
        assert_eq!(ev.kind_enum(), Some(NatLogKind::BlockAlloc));
        assert_eq!(ev.port_low, 2000 + idx as u16);
    }
}

#[test]
fn pba_multipart_import_expiry_errors_without_pruning_and_recovers_on_fresh_import_19846() {
    let mut standby = make_pba_coordinator("pool-a", "203.0.113.10", 1024, 1215, 64, 0, 0);
    let iface_allocs = InterfaceNatAllocators::default();
    let scope = NatScopeCtx::default();
    let t0 = 100_000_000_000u64;

    let rec = |sub_d: u8, lo: u16, hi: u16, generation: u64| {
        (
            "pool-a".to_string(),
            PbaBlockSyncRecord {
                subscriber_ip: IpAddr::V4(Ipv4Addr::new(100, 64, 0, sub_d)),
                routing_scope: 0,
                external_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
                port_low: lo,
                port_high: hi,
                generation,
                remaining_active_ns: 0,
                remaining_hold_down_ns: 0,
                state: 1,
            },
        )
    };

    let b1 = rec(1, 1024, 1087, 1);
    let b2 = rec(2, 1088, 1151, 2);
    // Initial full snapshot installs b1 and b2.
    assert_eq!(
        standby
            .import_pba_leases_at(&[b1.clone(), b2.clone()], true, true, t0)
            .unwrap(),
        2
    );
    // Also create a locally active reservation (block 3: 1152..=1215) that MUST survive pruning.
    let mut counter = None;
    let SourceNatLookup::Matched(_) = match_source_nat_result_for_tuple(
        &iface_allocs,
        &standby.forwarding.source_nat_rules,
        &scope,
        "trust",
        "untrust",
        IpAddr::V4(Ipv4Addr::new(100, 64, 0, 99)),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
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
        panic!("expected local PBA allocation");
    };
    assert_eq!(
        standby.forwarding.source_nat_rules[0]
            .pool_allocator
            .pba_snapshot()
            .pba_active_blocks,
        3
    );

    // Begin multipart import keeping only b2, then advance past 30s TTL before final chunk.
    assert_eq!(
        standby
            .import_pba_leases_at(&[b2.clone()], true, false, t0 + 1_000_000_000)
            .unwrap(),
        1
    );
    let expired_t = t0 + 1_000_000_000 + PBA_IMPORT_SNAPSHOT_TTL_NS + 1;
    let err = standby
        .import_pba_leases_at(&[], false, true, expired_t)
        .expect_err("expired final chunk must fail");
    assert!(err.contains("expired"), "unexpected error: {err}");
    assert!(standby.pba_import_snapshot_seen.is_none());
    // Neither b1 nor local block 3 was pruned on expired failure.
    assert_eq!(
        standby.forwarding.source_nat_rules[0]
            .pool_allocator
            .pba_snapshot()
            .pba_active_blocks,
        3
    );

    // Missing transaction on final chunk also fails closed.
    let err_missing = standby
        .import_pba_leases_at(&[], false, true, expired_t + 1)
        .expect_err("missing transaction on final chunk must fail");
    assert!(
        err_missing.contains("missing") || err_missing.contains("expired"),
        "unexpected error: {err_missing}"
    );

    // Legacy standalone upsert (begin=false, end=false, no active transaction) still succeeds.
    assert_eq!(
        standby
            .import_pba_leases_at(&[b2.clone()], false, false, expired_t + 2)
            .unwrap(),
        1
    );

    // Fresh complete multipart import within TTL prunes vanished idle b1 while keeping b2 and active local block.
    let fresh_t = expired_t + 10_000_000_000;
    assert_eq!(
        standby
            .import_pba_leases_at(&[b2.clone()], true, false, fresh_t)
            .unwrap(),
        1
    );
    assert_eq!(
        standby
            .import_pba_leases_at(&[], false, true, fresh_t + 5_000_000_000)
            .unwrap(),
        0
    );
    assert_eq!(
        standby.forwarding.source_nat_rules[0]
            .pool_allocator
            .pba_snapshot()
            .pba_active_blocks,
        2,
        "vanished idle b1 must be pruned while b2 and active local reservation survive"
    );
}

#[test]
fn pba_import_indexes_first_eligible_pool_once_per_batch_19847() {
    let make_rule_set = || {
        let mut snaps = Vec::new();
        // Skipped ineligible rules (off / interface-mode / duplicate pool name).
        snaps.push(SourceNATRuleSnapshot {
            rule_set: "rs".into(),
            name: "r-off".into(),
            from_zone: "trust".into(),
            to_zone: "untrust".into(),
            off: true,
            ..Default::default()
        });
        snaps.push(SourceNATRuleSnapshot {
            rule_set: "rs".into(),
            name: "r-dup-first".into(),
            from_zone: "trust".into(),
            to_zone: "untrust".into(),
            pool_name: "dup-pool".into(),
            pool_addresses: vec!["203.0.113.1/32".into()],
            port_low: 1024,
            port_high: 1031,
            pba_block_size: 1,
            pba_max_blocks_per_host: 1,
            ..Default::default()
        });
        snaps.push(SourceNATRuleSnapshot {
            rule_set: "rs".into(),
            name: "r-dup-second".into(),
            from_zone: "trust".into(),
            to_zone: "untrust".into(),
            pool_name: "dup-pool".into(),
            pool_addresses: vec!["203.0.113.2/32".into()],
            port_low: 1024,
            port_high: 1031,
            pba_block_size: 1,
            pba_max_blocks_per_host: 1,
            ..Default::default()
        });
        for i in 0..8 {
            snaps.push(SourceNATRuleSnapshot {
                rule_set: "rs".into(),
                name: format!("r-mid-{i}"),
                from_zone: "trust".into(),
                to_zone: "untrust".into(),
                pool_name: format!("mid-pool-{i}"),
                pool_addresses: vec![format!("203.0.113.{}/32", 10 + i)],
                port_low: 1024,
                port_high: 1031,
                pba_block_size: 1,
                pba_max_blocks_per_host: 1,
                ..Default::default()
            });
        }
        // Last-position eligible pool holding 2048 1-port blocks.
        snaps.push(SourceNATRuleSnapshot {
            rule_set: "rs".into(),
            name: "r-last".into(),
            from_zone: "trust".into(),
            to_zone: "untrust".into(),
            pool_name: "last-pool".into(),
            pool_addresses: vec!["203.0.113.99/32".into()],
            port_low: 1024,
            port_high: 3071,
            pba_block_size: 1,
            pba_max_blocks_per_host: 1,
            ..Default::default()
        });
        parse_source_nat_rules(&snaps)
    };

    let mut batched = Coordinator::new();
    batched.forwarding.source_nat_rules = make_rule_set();
    let rule_count = batched.forwarding.source_nat_rules.len();

    let mut records = Vec::with_capacity(2049);
    records.push((
        "dup-pool".to_string(),
        PbaBlockSyncRecord {
            subscriber_ip: IpAddr::V4(Ipv4Addr::new(100, 64, 1, 1)),
            routing_scope: 0,
            external_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)),
            port_low: 1024,
            port_high: 1024,
            generation: 1,
            remaining_active_ns: 0,
            remaining_hold_down_ns: 0,
            state: 1,
        },
    ));
    for i in 0..2048u32 {
        records.push((
            "last-pool".to_string(),
            PbaBlockSyncRecord {
                subscriber_ip: IpAddr::V4(Ipv4Addr::new(
                    100,
                    64,
                    ((i >> 8) + 2) as u8,
                    (i & 0xff) as u8,
                )),
                routing_scope: 0,
                external_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99)),
                port_low: 1024 + i as u16,
                port_high: 1024 + i as u16,
                generation: (i + 1) as u64,
                remaining_active_ns: 0,
                remaining_hold_down_ns: 0,
                state: 1,
            },
        ));
    }

    let t0 = 50_000_000_000u64;
    let mut evals = 0usize;
    let batch_imported = batched
        .import_pba_leases_with_predicate_at(&records, true, true, t0, |r| {
            evals += 1;
            is_cgnat_pool_rule(r)
        })
        .unwrap();
    assert_eq!(batch_imported, 2049);
    // Exactly one pass over source_nat_rules for the whole 2049-record batch!
    assert_eq!(
        evals, rule_count,
        "expected single indexing pass ({rule_count} evals), got {evals}"
    );
    // Duplicate-name precedence: first eligible dup-pool rule received the block, second did not.
    assert_eq!(
        batched.forwarding.source_nat_rules[1]
            .pool_allocator
            .pba_snapshot()
            .pba_active_blocks,
        1
    );
    assert_eq!(
        batched.forwarding.source_nat_rules[2]
            .pool_allocator
            .pba_snapshot()
            .pba_active_blocks,
        0
    );
    assert_eq!(
        batched.forwarding.source_nat_rules[rule_count - 1]
            .pool_allocator
            .pba_snapshot()
            .pba_active_blocks,
        2048
    );

    // Compare against singleton imports for identical totals and target states.
    let mut singletons = Coordinator::new();
    singletons.forwarding.source_nat_rules = make_rule_set();
    let mut singleton_total = 0u64;
    for r in &records {
        singleton_total += singletons
            .import_pba_leases_at(std::slice::from_ref(r), false, false, t0)
            .unwrap();
    }
    assert_eq!(singleton_total, batch_imported);
    for idx in 0..rule_count {
        assert_eq!(
            batched.forwarding.source_nat_rules[idx]
                .pool_allocator
                .pba_snapshot()
                .pba_active_blocks,
            singletons.forwarding.source_nat_rules[idx]
                .pool_allocator
                .pba_snapshot()
                .pba_active_blocks
        );
    }
}

#[test]
fn nat_audit_reports_consistent_for_address_only_no_translation_pool_19843() {
    let mut coord = Coordinator::new();
    let snap = SourceNATRuleSnapshot {
        rule_set: "rs-notrans".into(),
        name: "r-notrans".into(),
        from_zone: "trust".into(),
        to_zone: "untrust".into(),
        pool_name: "notrans-pool".into(),
        pool_addresses: vec!["203.0.113.30/32".into()],
        port_low: 1024,
        port_high: 2047,
        pool_no_translation: true,
        ..Default::default()
    };
    coord.forwarding.source_nat_rules = parse_source_nat_rules(&[snap]);
    let iface_allocs = InterfaceNatAllocators::default();
    let scope = NatScopeCtx::default();
    let mut counter = None;
    let SourceNatLookup::Matched(nat) = match_source_nat_result_for_tuple(
        &iface_allocs,
        &coord.forwarding.source_nat_rules,
        &scope,
        "trust",
        "untrust",
        IpAddr::V4(Ipv4Addr::new(10, 0, 2, 10)),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
        Some(6),
        45000,
        443,
        None,
        None,
        1_000_000_000,
        false,
        false,
        NatHolder::Untracked,
        &mut counter,
    ) else {
        panic!("no-translation pool SNAT lookup failed");
    };
    assert_eq!(nat.rewrite_src, Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 30))));
    assert_eq!(nat.rewrite_src_port, None);

    let report = coord.audit_nat_consistency();
    assert!(
        report.consistent,
        "address-only no-translation pool must report consistent: {:?}",
        report.violations
    );
    assert_eq!(report.pools_audited, 1);
    assert_eq!(report.active_sessions, 1);
    assert_eq!(report.allocated_ports, 0);
    assert!(report.violations.is_empty());
}

#[test]
fn nat_ha_rg_activation_promotes_imported_pba_leases_only_when_all_rgs_active_20016() {
    let mut coord = Coordinator::new();
    let snap = SourceNATRuleSnapshot {
        rule_set: "rs-pba".into(),
        name: "r-pba".into(),
        from_zone: "trust".into(),
        to_zone: "untrust".into(),
        pool_name: "pba-pool".into(),
        pool_addresses: vec!["203.0.113.10/32".into()],
        port_low: 10000,
        port_high: 10255,
        pba_block_size: 64,
        pba_max_blocks_per_host: 2,
        pba_block_hold_down_secs: 60,
        ..Default::default()
    };
    coord.forwarding.source_nat_rules = parse_source_nat_rules(&[snap]);

    let now_ns = monotonic_nanos();
    let imported = (
        "pba-pool".to_string(),
        PbaBlockSyncRecord {
            subscriber_ip: IpAddr::V4(Ipv4Addr::new(100, 64, 0, 10)),
            routing_scope: 0,
            external_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
            port_low: 10000,
            port_high: 10063,
            generation: 5,
            remaining_active_ns: 0,
            remaining_hold_down_ns: 0,
            state: 1,
        },
    );
    assert_eq!(
        coord
            .import_pba_leases_at(&[imported], false, false, now_ns)
            .unwrap(),
        1
    );
    assert!(
        coord.export_pba_leases_paged(0, 100).0.is_empty(),
        "imported lease must stay non-authoritative while standby"
    );

    // Seed two inactive RGs.
    coord
        .update_ha_state(&[
            crate::HAGroupStatus {
                rg_id: 1,
                active: false,
                ..Default::default()
            },
            crate::HAGroupStatus {
                rg_id: 2,
                active: false,
                ..Default::default()
            },
        ])
        .unwrap();

    // Partial activation (only RG1 active): must NOT promote node-wide imported leases.
    let now_secs = monotonic_nanos() / 1_000_000_000;
    coord
        .update_ha_state(&[
            crate::HAGroupStatus {
                rg_id: 1,
                active: true,
                watchdog_timestamp: now_secs + 60,
                ..Default::default()
            },
            crate::HAGroupStatus {
                rg_id: 2,
                active: false,
                ..Default::default()
            },
        ])
        .unwrap();
    assert!(
        coord.export_pba_leases_paged(0, 100).0.is_empty(),
        "partial RG activation must not promote node-wide imported PBA leases"
    );

    // Full activation (all RGs active): MUST promote imported PBA leases so they re-export.
    coord
        .update_ha_state(&[
            crate::HAGroupStatus {
                rg_id: 1,
                active: true,
                watchdog_timestamp: now_secs + 60,
                ..Default::default()
            },
            crate::HAGroupStatus {
                rg_id: 2,
                active: true,
                watchdog_timestamp: now_secs + 60,
                ..Default::default()
            },
        ])
        .unwrap();
    let (exported, _, _) = coord.export_pba_leases_paged(0, 100);
    assert_eq!(
        exported.len(),
        1,
        "full RG activation must promote imported PBA leases for re-export"
    );
    assert_eq!(exported[0].0, "pba-pool");
    assert_eq!(exported[0].1.generation, 5);
    assert_eq!(exported[0].1.port_low, 10000);
}
