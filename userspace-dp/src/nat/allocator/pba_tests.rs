use super::natlog::{CacheAlignedAtomicU64, NatLogEvent, NatLogKind, NatLogRingShard};
use super::occupancy::AddressOccupancy;
use super::pba::*;
use super::pcp::PcpPinRequest;
use super::{
    AllocRequest, NatHolder, PoolAddressFamily, PortAllocator, RetirePortQuarantine,
    SourceNatFlowKey,
};
use rustc_hash::FxHashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

#[test]
fn pba_layout_cache_line_alignment_and_size_pins() {
    assert_eq!(std::mem::align_of::<PbaSubscriberShard>(), 64);
    assert_eq!(std::mem::align_of::<NatLogRingShard>(), 64);
    assert_eq!(std::mem::align_of::<PbaAddrGrid>(), 64);
    assert_eq!(std::mem::align_of::<CacheAlignedAtomicU64>(), 64);
    assert_eq!(std::mem::size_of::<NatLogEvent>(), 64);
    assert_eq!(std::mem::align_of::<NatLogEvent>(), 64);
}

#[test]
fn pba_multi_block_expansion_quota_and_hold_down_quarantine() {
    let cfg = PbaConfig {
        block_size: 4,
        max_blocks_per_host: 2,
        active_block_timeout_ns: 0,
        block_hold_down_ns: 60_000_000_000,
        port_overloading_factor: 1,
    };
    let pool_ips: Arc<[IpAddr]> = vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))].into();
    let occ = vec![AddressOccupancy::new(10000, 8)]; // exactly 2 blocks of 4
    let eng = PbaEngine::new(pool_ips, 10000, 10007, cfg);
    let sub1 = PbaSubscriberKey {
        ip: IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
        routing_scope: 0,
    };
    let sub2 = PbaSubscriberKey {
        ip: IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2)),
        routing_scope: 0,
    };
    let empty_rej = FxHashSet::default();

    let mut ports = Vec::new();
    for i in 0..8u64 {
        let remote = (
            6,
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, (i + 1) as u8)),
            443,
        );
        match eng.allocate_pba_port(
            sub1,
            0,
            1,
            &occ,
            false,
            None,
            remote,
            i + 1,
            1_000_000_000,
            &empty_rej,
        ) {
            PbaAllocOutcome::Allocated { port, .. } => ports.push((port, remote)),
            other => panic!("expected alloc #{i}, got {other:?}"),
        }
    }
    assert_eq!(ports.len(), 8);
    // 9th allocation hits max_blocks_per_host (2 * 4 = 8 ports).
    assert_eq!(
        eng.allocate_pba_port(
            sub1,
            0,
            1,
            &occ,
            false,
            None,
            (6, IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99)), 443),
            99,
            1_000_000_000,
            &empty_rej,
        ),
        PbaAllocOutcome::QuotaExceeded
    );
    let snap = eng.snapshot();
    assert_eq!(snap.pba_block_allocs_total, 2);
    assert_eq!(snap.pba_active_blocks, 2);
    assert_eq!(snap.subscriber_quota_hits_total, 1);

    // Release all 8 ports -> both blocks enter 60s hold-down quarantine.
    for &(p, remote) in &ports {
        assert!(eng.release_pba_port(sub1, 0, p, remote, 2_000_000_000, false));
        occ[0].free_no_recycle(p);
    }
    assert_eq!(eng.snapshot().pba_quarantined_blocks, 2);

    // Another subscriber CANNOT steal quarantined blocks before 62s, AND does
    // not leave an empty subscriber entry behind (C6 OOM guard!).
    assert_eq!(
        eng.allocate_pba_port(
            sub2,
            0,
            1,
            &occ,
            false,
            None,
            (6, IpAddr::V4(Ipv4Addr::new(198, 51, 100, 50)), 443),
            7,
            30_000_000_000,
            &empty_rej,
        ),
        PbaAllocOutcome::GridExhausted
    );
    assert_eq!(eng.snapshot().pba_subscribers, 1);

    // After hold-down expires (>= 62s), sub2 claims a block cleanly.
    match eng.allocate_pba_port(
        sub2,
        0,
        1,
        &occ,
        false,
        None,
        (6, IpAddr::V4(Ipv4Addr::new(198, 51, 100, 51)), 443),
        8,
        63_000_000_000,
        &empty_rej,
    ) {
        PbaAllocOutcome::Allocated { port, .. } => {
            assert!((10000..=10007).contains(&port));
        }
        other => panic!("expected sub2 alloc after hold-down, got {other:?}"),
    }
    assert!(eng.audit_consistency("cgnat").is_empty());

    let logs = eng.drain_logs(128);
    assert!(
        logs.iter()
            .any(|e| e.kind_enum() == Some(NatLogKind::BlockAlloc))
    );
    assert!(
        logs.iter()
            .any(|e| e.kind_enum() == Some(NatLogKind::BlockFree))
    );
    assert!(
        logs.iter()
            .any(|e| e.kind_enum() == Some(NatLogKind::QuotaExceeded))
    );
}

#[test]
fn pba_port_overloading_factor_and_pcp_coexistence() {
    // End-to-end PortAllocator test: C2 (5-tuple collision prevention on
    // overloading), C5 (bidirectional PCP <-> PBA coexistence).
    let cfg = PbaConfig {
        block_size: 4,
        max_blocks_per_host: 1,
        active_block_timeout_ns: 0,
        block_hold_down_ns: 60_000_000_000,
        port_overloading_factor: 2,
    };
    let v4_ips = vec![Ipv4Addr::new(203, 0, 113, 20)];
    let pool_ips: Arc<[IpAddr]> = vec![IpAddr::V4(v4_ips[0])].into();
    let alloc = PortAllocator::new_with_pba_ips(pool_ips.clone(), 20000, 20007, cfg);

    // 1. PCP pins port 20001 in block 0 [20000..20003].
    let pcp_sub = IpAddr::V4(Ipv4Addr::new(100, 64, 9, 9));
    let grant = alloc
        .pin_pcp_mapping(
            &pool_ips,
            &PcpPinRequest {
                protocol: 17,
                internal_ip: pcp_sub,
                internal_port: 5060,
                routing_scope: 0,
                remote: None,
                suggested_ip: Some(IpAddr::V4(v4_ips[0])),
                suggested_port: 20001,
                prefer_failure: true,
                lifetime_ns: 300_000_000_000,
                nonce: [7; 12],
                opcode: 1,
                filters: Vec::new(),
            },
            10_000_000_000,
        )
        .expect("PCP pin on 20001");
    assert_eq!(grant.translated_port, 20001);

    // 2. Outbound flow from PCP-pinned (UDP, pcp_sub, 5060) MUST reuse PCP pin (C5)!
    let pcp_flow = SourceNatFlowKey {
        protocol: 17,
        src_ip: pcp_sub,
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
        src_port: 5060,
        dst_port: 5060,
        routing_scope: 0,
    };
    let pcp_out = alloc
        .allocate(&AllocRequest {
            flow: pcp_flow,
            family_addresses: PoolAddressFamily::V4(&v4_ips),
            family_offset: 0,
            address_persistent: false,
            persistent: None,
            now_ns: 10_000_000_000,
            holder: NatHolder::Worker(0),
            egress_scope: 0,
            mint_from_zone: Some("trust"),
            pcp_scope: None,
            excluded: None,
        })
        .expect("PCP outbound reuse");
    assert_eq!(pcp_out.port, 20001);

    // 3. Another subscriber allocates under PBA -> MUST skip block 0 and take block 1 [20004..20007]!
    let sub = IpAddr::V4(Ipv4Addr::new(100, 64, 1, 5));
    let mut ports = Vec::new();
    for i in 0..8u16 {
        let flow = SourceNatFlowKey {
            protocol: 6,
            src_ip: sub,
            dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, (10 + i) as u8)),
            src_port: 30000 + i,
            dst_port: 443,
            routing_scope: 0,
        };
        let t = alloc
            .allocate(&AllocRequest {
                flow,
                family_addresses: PoolAddressFamily::V4(&v4_ips),
                family_offset: 0,
                address_persistent: false,
                persistent: None,
                now_ns: 10_000_000_000,
                holder: NatHolder::Worker(0),
                egress_scope: 0,
                mint_from_zone: Some("trust"),
                pcp_scope: None,
                excluded: None,
            })
            .expect("PBA alloc under overload factor 2");
        assert!(
            (20004..=20007).contains(&t.port),
            "PBA must skip PCP-pinned block 0; got port {}",
            t.port
        );
        ports.push((flow, t));
    }
    // 4. C5 REVERSE: A second PCP subscriber CANNOT pin inside sub's active PBA block 1!
    let pcp_invader = alloc.pin_pcp_mapping(
        &pool_ips,
        &PcpPinRequest {
            protocol: 17,
            internal_ip: IpAddr::V4(Ipv4Addr::new(100, 64, 8, 8)),
            internal_port: 9000,
            routing_scope: 0,
            remote: None,
            suggested_ip: Some(IpAddr::V4(v4_ips[0])),
            suggested_port: 20005,
            prefer_failure: true,
            lifetime_ns: 300_000_000_000,
            nonce: [8; 12],
            opcode: 1,
            filters: Vec::new(),
        },
        10_000_000_000,
    );
    assert!(
        pcp_invader.is_err(),
        "PCP must not invade another subscriber's PBA block"
    );

    // 5. C2: Release 4 flows so block 1 has 4 ports each with 1 flow to distinct remotes,
    //    then try to overload a flow to the SAME remote as port[0] -> must NEVER collide
    //    on that same port!
    let same_remote_flow0 = ports[0].0;
    let port0 = ports[0].1.port;
    let collide_attempt = SourceNatFlowKey {
        protocol: same_remote_flow0.protocol,
        src_ip: sub,
        dst_ip: same_remote_flow0.dst_ip,
        src_port: 49999,
        dst_port: same_remote_flow0.dst_port,
        routing_scope: 0,
    };
    // Release ports[4..8] so each of the 4 ports has 1 slot free.
    for &(f, t) in &ports[4..] {
        assert!(alloc.release_flow(f, t, 11_000_000_000, NatHolder::Worker(0)));
    }
    let t_distinct = alloc
        .allocate(&AllocRequest {
            flow: collide_attempt,
            family_addresses: PoolAddressFamily::V4(&v4_ips),
            family_offset: 0,
            address_persistent: false,
            persistent: None,
            now_ns: 11_000_000_000,
            holder: NatHolder::Worker(0),
            egress_scope: 0,
            mint_from_zone: Some("trust"),
            pcp_scope: None,
            excluded: None,
        })
        .expect("must pick a different port for same remote");
    assert_ne!(
        t_distinct.port, port0,
        "overloading must NEVER collide two flows to the same remote on the same external port"
    );
}

#[test]
fn pba_dual_stack_ipv6_active_timeout_reload_and_ha_failover() {
    // End-to-end PortAllocator test covering C3 (dual-stack IPv4+IPv6 absolute
    // addr_index), C7 (active-block-timeout, HA import displacement & synced
    // flow reconciliation, config reload reseed, generation teardown).
    let cfg = PbaConfig {
        block_size: 4,
        max_blocks_per_host: 2,
        active_block_timeout_ns: 30_000_000_000,
        block_hold_down_ns: 60_000_000_000,
        port_overloading_factor: 1,
    };
    let v4_ips = vec![Ipv4Addr::new(198, 51, 100, 1)];
    let v6_ips = vec![Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)];
    let pool_ips: Arc<[IpAddr]> = vec![IpAddr::V4(v4_ips[0]), IpAddr::V6(v6_ips[0])].into();
    let primary = PortAllocator::new_with_pba_ips(pool_ips.clone(), 1024, 1031, cfg);

    // Allocate 1 IPv4 flow (addr_index=0) and 1 IPv6 flow (addr_index=1)!
    let f4 = SourceNatFlowKey {
        protocol: 6,
        src_ip: IpAddr::V4(Ipv4Addr::new(100, 64, 10, 1)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)),
        src_port: 40001,
        dst_port: 443,
        routing_scope: 0,
    };
    let t4 = primary
        .allocate(&AllocRequest {
            flow: f4,
            family_addresses: PoolAddressFamily::V4(&v4_ips),
            family_offset: 0,
            address_persistent: false,
            persistent: None,
            now_ns: 5_000_000_000,
            holder: NatHolder::Worker(0),
            egress_scope: 0,
            mint_from_zone: Some("trust"),
            pcp_scope: None,
            excluded: None,
        })
        .expect("v4 PBA alloc");
    assert_eq!(t4.ip, IpAddr::V4(v4_ips[0]));

    let f6 = SourceNatFlowKey {
        protocol: 6,
        src_ip: IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)),
        dst_ip: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 9)),
        src_port: 40002,
        dst_port: 443,
        routing_scope: 0,
    };
    let t6 = primary
        .allocate(&AllocRequest {
            flow: f6,
            family_addresses: PoolAddressFamily::V6(&v6_ips),
            family_offset: 1,
            address_persistent: false,
            persistent: None,
            now_ns: 5_000_000_000,
            holder: NatHolder::Worker(0),
            egress_scope: 0,
            mint_from_zone: Some("trust"),
            pcp_scope: None,
            excluded: None,
        })
        .expect("v6 PBA alloc");
    assert_eq!(t6.ip, IpAddr::V6(v6_ips[0]));

    // Release v4 flow -> with active_block_timeout_ns=30s, block MUST stay
    // ACTIVE (not quarantined yet) until 30s elapse (C7)!
    assert!(primary.release_flow(f4, t4, 10_000_000_000, NatHolder::Worker(0)));
    assert_eq!(primary.pba_snapshot().pba_active_blocks, 2);
    assert_eq!(primary.pba_snapshot().pba_quarantined_blocks, 0);

    // At 41s (>= 10s + 30s), sweep transitions the idle v4 block to HoldDown.
    primary.sweep_pba_expired(41_000_000_000);
    assert_eq!(primary.pba_snapshot().pba_active_blocks, 1);
    assert_eq!(primary.pba_snapshot().pba_quarantined_blocks, 1);

    // Export leases and import onto standby node -> BOTH v4 (quarantined) and
    // v6 (active) blocks replicate cleanly across address families!
    let exported = primary.export_pba_leases(42_000_000_000);
    assert_eq!(exported.len(), 2);
    let standby = PortAllocator::new_with_pba_ips(pool_ips.clone(), 1024, 1031, cfg);
    assert_eq!(standby.import_pba_leases(&exported, 42_000_000_000), 2);
    assert!(
        standby
            .audit_consistency("dual-stack")
            .violations
            .is_empty()
    );
    // R2-3: standby MUST NOT echo HA-imported leases back to the peer!
    assert!(
        standby.export_pba_leases(42_500_000_000).is_empty(),
        "HA-imported PBA leases must not be echoed by export_pba_leases"
    );

    // Generation teardown (SkipForGenerationTeardown) must NOT quarantine active
    // blocks at now_ns=0!
    primary.retire_worker_with_policy(0, 0, RetirePortQuarantine::SkipForGenerationTeardown);
    assert_eq!(primary.pba_snapshot().pba_active_blocks, 1);

    // Re-seed across config reload preserves carried PBA blocks (C7/R2-4).
    let reloaded = PortAllocator::new_with_pba_ips(pool_ips, 1024, 1031, cfg);
    let mut index_map = rustc_hash::FxHashMap::default();
    index_map.insert(0usize, 0usize);
    index_map.insert(1usize, 1usize);
    reloaded.reseed_retained_from(&standby, &index_map, 43_000_000_000);
    assert_eq!(reloaded.pba_snapshot().pba_active_blocks, 1);
    assert_eq!(reloaded.pba_snapshot().pba_quarantined_blocks, 1);
    assert!(reloaded.audit_consistency("reloaded").violations.is_empty());

    // R2-1: re-entering an already-live flow must NOT leak a hairpin refcount;
    // releasing it once must remove the hairpin entry cleanly.
    let reenter = primary
        .allocate(&AllocRequest {
            flow: f6,
            family_addresses: PoolAddressFamily::V6(&v6_ips),
            family_offset: 1,
            address_persistent: false,
            persistent: None,
            now_ns: 44_000_000_000,
            holder: NatHolder::Worker(0),
            egress_scope: 0,
            mint_from_zone: Some("trust"),
            pcp_scope: None,
            excluded: None,
        })
        .expect("re-enter live v6 flow");
    assert_eq!(reenter, t6);
    assert!(primary.release_flow(f6, t6, 44_000_000_000, NatHolder::Worker(0)));
    assert!(
        primary
            .lookup_hairpin_target(
                6,
                t6.ip,
                t6.port,
                IpAddr::V6(Ipv6Addr::LOCALHOST),
                12345,
                0,
                44_000_000_000
            )
            .is_none(),
        "re-entry must not leak a hairpin reverse index entry after release"
    );
}

#[test]
fn pba_ha_lease_replication_preserves_ownership_hitlessly() {
    let cfg = PbaConfig {
        block_size: 64,
        max_blocks_per_host: 4,
        active_block_timeout_ns: 300_000_000_000,
        block_hold_down_ns: 120_000_000_000,
        port_overloading_factor: 1,
    };
    let pool_ips: Arc<[IpAddr]> = vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))].into();
    let occ_primary = vec![AddressOccupancy::new(1024, 128)]; // 2 blocks of 64
    let primary = PbaEngine::new(pool_ips.clone(), 1024, 1151, cfg);
    let sub1 = PbaSubscriberKey {
        ip: IpAddr::V4(Ipv4Addr::new(100, 64, 10, 1)),
        routing_scope: 0,
    };
    let sub2 = PbaSubscriberKey {
        ip: IpAddr::V4(Ipv4Addr::new(100, 64, 10, 2)),
        routing_scope: 0,
    };
    let empty_rej = FxHashSet::default();

    let p1 = match primary.allocate_pba_port(
        sub1,
        0,
        1,
        &occ_primary,
        false,
        None,
        (6, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)), 443),
        1,
        5_000_000_000,
        &empty_rej,
    ) {
        PbaAllocOutcome::Allocated { port, .. } => port,
        other => panic!("primary alloc failed: {other:?}"),
    };
    let exported = primary.export_leases(6_000_000_000);
    assert_eq!(exported.len(), 1);
    assert!(p1 >= exported[0].port_low && p1 <= exported[0].port_high);

    let occ_standby = vec![AddressOccupancy::new(1024, 128)];
    let standby = PbaEngine::new(pool_ips, 1024, 1151, cfg);
    assert_eq!(standby.import_leases(&exported, 6_000_000_000), 1);

    // Reassignment import with higher generation for sub2 on the same block
    // MUST prune sub1's stale shard entry (zero duplicate ownership, C7)!
    let mut reassigned = exported[0].clone();
    reassigned.subscriber_ip = sub2.ip;
    reassigned.generation += 1;
    assert_eq!(
        standby.import_leases(&[reassigned.clone()], 7_000_000_000),
        1
    );
    assert!(standby.audit_consistency("cgnat").is_empty());
    // Stale lower-generation replay for sub1 MUST be rejected!
    assert_eq!(standby.import_leases(&exported, 8_000_000_000), 0);
    assert!(standby.audit_consistency("cgnat").is_empty());

    // After failover, sub2 allocates inside its replicated block; sub1 gets the other block.
    let p2_after = match standby.allocate_pba_port(
        sub2,
        0,
        1,
        &occ_standby,
        false,
        None,
        (6, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2)), 443),
        2,
        9_000_000_000,
        &empty_rej,
    ) {
        PbaAllocOutcome::Allocated { port, .. } => port,
        other => panic!("standby sub2 alloc failed: {other:?}"),
    };
    assert!(p2_after >= reassigned.port_low && p2_after <= reassigned.port_high);

    let p1_after = match standby.allocate_pba_port(
        sub1,
        0,
        1,
        &occ_standby,
        false,
        None,
        (6, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 3)), 443),
        3,
        9_000_000_000,
        &empty_rej,
    ) {
        PbaAllocOutcome::Allocated { port, .. } => port,
        other => panic!("standby sub1 alloc failed: {other:?}"),
    };
    assert!(p1_after < reassigned.port_low || p1_after > reassigned.port_high);
    assert!(standby.audit_consistency("cgnat").is_empty());
}

#[test]
fn audit_consistency_excludes_address_only_flows_but_catches_missing_pat_bit_19843() {
    use std::sync::Arc;
    let v4_ip = Ipv4Addr::new(203, 0, 113, 20);
    let v4_ips = [v4_ip];
    let pool_ip = IpAddr::V4(v4_ip);
    let alloc = PortAllocator::new_with_pba_ips(
        Arc::from([pool_ip]),
        1024,
        2047,
        PbaConfig::default(),
    );

    // 1. Valid address-only (port no-translation) TCP flow: consumes no bitmap port.
    let addr_only_flow = SourceNatFlowKey {
        protocol: 6,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 1, 10)),
        src_port: 41000,
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
        dst_port: 443,
        routing_scope: 0,
    };
    let addr_only_tuple = alloc
        .reserve_address_only_roundrobin(
            addr_only_flow,
            PoolAddressFamily::V4(&v4_ips),
            0,
            0,
            false,
            NatHolder::Untracked,
        )
        .expect("address-only allocation succeeds");
    assert_eq!(addr_only_tuple.ip, pool_ip);
    assert_eq!(addr_only_tuple.port, 41000);

    let sum_addr_only = alloc.audit_consistency("addr-only-pool");
    assert_eq!(sum_addr_only.live_flows, 1);
    assert_eq!(sum_addr_only.allocated_ports, 0);
    assert!(
        sum_addr_only.violations.is_empty(),
        "valid address-only flow must not report audit drift: {:?}",
        sum_addr_only.violations
    );

    // 2. Add a normal bitmap-backed PAT flow alongside the address-only flow.
    let pat_flow = SourceNatFlowKey {
        protocol: 6,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 1, 11)),
        src_port: 41001,
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11)),
        dst_port: 443,
        routing_scope: 0,
    };
    let pat_tuple = alloc
        .allocate(&AllocRequest {
            flow: pat_flow,
            family_addresses: PoolAddressFamily::V4(&v4_ips),
            family_offset: 0,
            address_persistent: false,
            persistent: None,
            now_ns: 1_000_000_000,
            holder: NatHolder::Untracked,
            egress_scope: 0,
            mint_from_zone: Some("trust"),
            pcp_scope: None,
            excluded: None,
        })
        .expect("PAT allocation succeeds");
    let sum_mixed = alloc.audit_consistency("addr-only-pool");
    assert_eq!(sum_mixed.live_flows, 2);
    assert_eq!(sum_mixed.allocated_ports, 1);
    assert!(
        sum_mixed.violations.is_empty(),
        "mixed address-only + PAT pool must be consistent: {:?}",
        sum_mixed.violations
    );

    // 3. Corrupt the PAT flow's occupancy bit while both flows remain live:
    //    audit MUST still detect the missing bitmap-backed PAT occupancy.
    assert!(alloc.shared.occupancy[0].free_no_recycle(pat_tuple.port));
    let sum_corrupt = alloc.audit_consistency("addr-only-pool");
    assert_eq!(sum_corrupt.live_flows, 2);
    assert_eq!(sum_corrupt.allocated_ports, 0);
    assert_eq!(sum_corrupt.violations.len(), 1);
    assert_eq!(
        sum_corrupt.violations[0].check,
        "allocator-live-exceeds-occupied"
    );
    assert_eq!(sum_corrupt.violations[0].pool_name, "addr-only-pool");
    assert_eq!(
        sum_corrupt.violations[0].object,
        NatAuditObjectKey::PoolAggregate
    );
    assert!(
        sum_corrupt.violations[0]
            .detail
            .contains("bitmap_backed_flows=1"),
        "expected bitmap_backed_flows=1 in detail, got: {}",
        sum_corrupt.violations[0].detail
    );

    // Re-reserve the bit and release both flows cleanly -> counts return to 0.
    assert!(alloc.shared.occupancy[0].reserve(pat_tuple.port));
    assert!(alloc.release_flow(pat_flow, pat_tuple, 1_000_000_000, NatHolder::Untracked));
    assert!(alloc.release_flow(
        addr_only_flow,
        addr_only_tuple,
        1_000_000_000,
        NatHolder::Untracked
    ));
    assert_eq!(alloc.shared.flows.counts(), (0, 0));

    // 4. Verify in-place replacement flipping address_only keeps packed counts exact.
    let mut shard = alloc.shared.flows.get_mut_shard(&pat_flow);
    let mut rec = super::LiveAllocation {
        translated: pat_tuple,
        persistent_key: None,
        addr_index: 0,
        deterministic: false,
        address_only: false,
        promotion_timeout_ns: None,
        holders: 0,
        shared_held: false,
        origin_pcp_scope: super::pcp::PcpOriginTags::default(),
    };
    assert!(alloc.shared.flows.try_insert_in_shard(&mut shard, pat_flow, rec, 64));
    assert_eq!(alloc.shared.flows.counts(), (1, 1));
    rec.address_only = true;
    assert!(alloc.shared.flows.try_insert_in_shard(&mut shard, pat_flow, rec, 64));
    assert_eq!(alloc.shared.flows.counts(), (1, 0));
    rec.address_only = false;
    assert!(alloc.shared.flows.try_insert_in_shard(&mut shard, pat_flow, rec, 64));
    assert_eq!(alloc.shared.flows.counts(), (1, 1));
    assert!(alloc.shared.flows.remove_in_shard(&mut shard, &pat_flow).is_some());
    assert_eq!(alloc.shared.flows.counts(), (0, 0));
}

#[test]
fn pba_overloaded_port_ha_synced_reserve_admits_distinct_remotes_and_enforces_bounds_19964() {
    let v4_ips = [Ipv4Addr::new(203, 0, 113, 1)];
    let pool_ips: Arc<[IpAddr]> = vec![IpAddr::V4(v4_ips[0])].into();
    let cfg = PbaConfig {
        block_size: 4,
        max_blocks_per_host: 1,
        active_block_timeout_ns: 0,
        block_hold_down_ns: 120_000_000_000,
        port_overloading_factor: 2,
    };
    let active = PortAllocator::new_with_pba_ips(pool_ips.clone(), 10000, 10015, cfg);
    let standby = PortAllocator::new_with_pba_ips(pool_ips, 10000, 10015, cfg);
    let sub1 = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 10));
    let sub2 = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 20));
    let now_ns = 10_000_000_000;

    let mut active_flows = Vec::new();
    for i in 0..5u16 {
        let flow = SourceNatFlowKey {
            protocol: 6,
            src_ip: sub1,
            dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1 + i as u8)),
            src_port: 40000 + i,
            dst_port: 443,
            routing_scope: 0,
        };
        let tup = active
            .allocate(&AllocRequest {
                flow,
                family_addresses: PoolAddressFamily::V4(&v4_ips),
                family_offset: 0,
                address_persistent: false,
                persistent: None,
                now_ns,
                holder: NatHolder::Worker(0),
                egress_scope: 0,
                mint_from_zone: Some("trust"),
                pcp_scope: None,
                excluded: None,
            })
            .expect("active overloaded alloc must succeed");
        active_flows.push((flow, tup));
    }
    // Verify active actually shared a port (5 flows across 4 ports in 1 block).
    let distinct_ports: std::collections::HashSet<u16> =
        active_flows.iter().map(|(_, t)| t.port).collect();
    assert_eq!(distinct_ports.len(), 4);

    // Import PBA lease and all 5 flows onto fresh standby.
    let exported = active.export_pba_leases(now_ns);
    assert_eq!(standby.import_pba_leases(&exported, now_ns), 1);
    let mut accepted = 0usize;
    for &(flow, tup) in &active_flows {
        let mut prev = None;
        if standby.reserve_flow_maybe_persistent(
            flow,
            tup,
            0,
            false,
            now_ns,
            NatHolder::SharedAuthority,
            None,
            false,
            &mut prev,
        ) {
            accepted += 1;
        }
    }
    assert_eq!(accepted, 5, "all 5 overloaded flows must import on standby");
    assert_eq!(standby.shared.occupancy[0].occupied_count(), 4);
    assert!(standby.audit_consistency("overload-ha").violations.is_empty());

    // Find the shared port and the two flows sharing it.
    let shared_port = active_flows[4].1.port;
    let shared_tup = active_flows[4].1;
    let mut prev = None;
    // Duplicate 5-tuple (same remote) on shared port MUST be refused.
    let dup_remote_flow = SourceNatFlowKey {
        protocol: 6,
        src_ip: sub1,
        dst_ip: active_flows[4].0.dst_ip,
        src_port: 49999,
        dst_port: 443,
        routing_scope: 0,
    };
    assert!(
        !standby.reserve_flow_maybe_persistent(
            dup_remote_flow,
            shared_tup,
            0,
            false,
            now_ns,
            NatHolder::SharedAuthority,
            None,
            false,
            &mut prev,
        ),
        "duplicate remote on overloaded port must be refused"
    );
    // 3rd distinct remote exceeding factor=2 MUST be refused.
    let over_factor_flow = SourceNatFlowKey {
        protocol: 6,
        src_ip: sub1,
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99)),
        src_port: 49998,
        dst_port: 443,
        routing_scope: 0,
    };
    assert!(
        !standby.reserve_flow_maybe_persistent(
            over_factor_flow,
            shared_tup,
            0,
            false,
            now_ns,
            NatHolder::SharedAuthority,
            None,
            false,
            &mut prev,
        ),
        "exceeding port-overloading-factor must be refused"
    );
    // Foreign subscriber trying to share sub1's occupied port MUST be refused.
    let foreign_flow = SourceNatFlowKey {
        protocol: 6,
        src_ip: sub2,
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 88)),
        src_port: 49997,
        dst_port: 443,
        routing_scope: 0,
    };
    assert!(
        !standby.reserve_flow_maybe_persistent(
            foreign_flow,
            shared_tup,
            0,
            false,
            now_ns,
            NatHolder::SharedAuthority,
            None,
            false,
            &mut prev,
        ),
        "foreign subscriber must not share another subscriber's overloaded port"
    );

    // Release one of the two flows sharing `shared_port` -> bit must stay occupied.
    assert!(standby.release_flow(
        active_flows[4].0,
        shared_tup,
        now_ns + 1_000_000_000,
        NatHolder::SharedAuthority,
    ));
    let off = standby.shared.occupancy[0]
        .offset_of(shared_port)
        .expect("port offset");
    assert!(
        standby.shared.occupancy[0].is_occupied(off),
        "sibling overloaded flow must retain occupancy bit"
    );
    // Release the sibling sharing `shared_port` -> bit frees cleanly.
    let sibling = active_flows[..4]
        .iter()
        .find(|(_, t)| t.port == shared_port)
        .expect("sibling on shared port");
    assert!(standby.release_flow(
        sibling.0,
        sibling.1,
        now_ns + 2_000_000_000,
        NatHolder::SharedAuthority,
    ));
    assert!(
        !standby.shared.occupancy[0].is_occupied(off),
        "last overloaded flow closing must free occupancy bit"
    );
}

#[test]
fn pba_ha_synced_reserve_reconciles_pba_accounting_and_hairpin_index_20015() {
    let v4_ips = [Ipv4Addr::new(203, 0, 113, 2)];
    let pool_ips: Arc<[IpAddr]> = vec![IpAddr::V4(v4_ips[0])].into();
    let cfg = PbaConfig {
        block_size: 16,
        max_blocks_per_host: 2,
        active_block_timeout_ns: 0,
        block_hold_down_ns: 120_000_000_000,
        port_overloading_factor: 1,
    };
    let active = PortAllocator::new_with_pba_ips(pool_ips.clone(), 10000, 10031, cfg);
    let standby = PortAllocator::new_with_pba_ips(pool_ips, 10000, 10031, cfg);
    let sub = IpAddr::V4(Ipv4Addr::new(100, 64, 1, 10));
    let now_ns = 10_000_000_000;

    let mut flows = Vec::new();
    for i in 0..10u16 {
        let flow = SourceNatFlowKey {
            protocol: 6,
            src_ip: sub,
            dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10 + i as u8)),
            src_port: 41000 + i,
            dst_port: 443,
            routing_scope: 0,
        };
        let tup = active
            .allocate(&AllocRequest {
                flow,
                family_addresses: PoolAddressFamily::V4(&v4_ips),
                family_offset: 0,
                address_persistent: false,
                persistent: None,
                now_ns,
                holder: NatHolder::Worker(0),
                egress_scope: 0,
                mint_from_zone: Some("trust"),
                pcp_scope: None,
                excluded: None,
            })
            .expect("active alloc");
        flows.push((flow, tup));
    }

    let exported = active.export_pba_leases(now_ns);
    assert_eq!(standby.import_pba_leases(&exported, now_ns), 1);
    for &(flow, tup) in &flows {
        let mut prev = None;
        assert!(standby.reserve_flow_maybe_persistent(
            flow,
            tup,
            0,
            false,
            now_ns,
            NatHolder::SharedAuthority,
            None,
            false,
            &mut prev,
        ));
    }
    // Idempotent refresh must not double-count active_ports or hairpin refcount.
    let mut prev = None;
    assert!(standby.reserve_flow_maybe_persistent(
        flows[0].0,
        flows[0].1,
        0,
        false,
        now_ns,
        NatHolder::SharedAuthority,
        None,
        false,
        &mut prev,
    ));
    // All 10 imported flows must be hairpin-resolvable on standby.
    for &(flow, tup) in &flows {
        assert_eq!(
            standby.lookup_hairpin_target(
                flow.protocol,
                tup.ip,
                tup.port,
                IpAddr::V4(Ipv4Addr::new(100, 64, 1, 99)),
                55555,
                0,
                now_ns,
            ),
            Some((flow.src_ip, flow.src_port)),
            "imported flow must be indexed for hairpinning"
        );
    }
    // Releasing 1 flow with active_block_timeout_ns=0 MUST keep block ACTIVE (9 active_ports).
    assert!(standby.release_flow(
        flows[0].0,
        flows[0].1,
        now_ns + 1_000_000_000,
        NatHolder::SharedAuthority,
    ));
    let snap = standby.pba_snapshot();
    assert_eq!(snap.pba_active_blocks, 1, "block must remain ACTIVE with 9 live flows");
    assert_eq!(snap.pba_quarantined_blocks, 0, "block must not enter premature HoldDown");
    assert!(
        standby
            .lookup_hairpin_target(
                flows[0].0.protocol,
                flows[0].1.ip,
                flows[0].1.port,
                IpAddr::V4(Ipv4Addr::new(100, 64, 1, 99)),
                55555,
                0,
                now_ns + 1_000_000_000,
            )
            .is_none(),
        "released flow must leave hairpin index cleanly"
    );
    assert_eq!(
        standby.lookup_hairpin_target(
            flows[1].0.protocol,
            flows[1].1.ip,
            flows[1].1.port,
            IpAddr::V4(Ipv4Addr::new(100, 64, 1, 99)),
            55555,
            0,
            now_ns + 1_000_000_000,
        ),
        Some((flows[1].0.src_ip, flows[1].0.src_port)),
        "surviving flows must remain hairpin-resolvable"
    );
}

#[test]
fn pba_imported_leases_promote_on_activation_and_replicate_back_20016() {
    let v4_ips = [Ipv4Addr::new(203, 0, 113, 3)];
    let pool_ips: Arc<[IpAddr]> = vec![IpAddr::V4(v4_ips[0])].into();
    let cfg = PbaConfig {
        block_size: 4,
        max_blocks_per_host: 2,
        active_block_timeout_ns: 0,
        block_hold_down_ns: 120_000_000_000,
        port_overloading_factor: 1,
    };
    let node_a = PortAllocator::new_with_pba_ips(pool_ips.clone(), 10000, 10015, cfg);
    let node_b = PortAllocator::new_with_pba_ips(pool_ips.clone(), 10000, 10015, cfg);
    let node_a_restarted = PortAllocator::new_with_pba_ips(pool_ips, 10000, 10015, cfg);
    let now_ns = 10_000_000_000;

    let f_active = SourceNatFlowKey {
        protocol: 6,
        src_ip: IpAddr::V4(Ipv4Addr::new(100, 64, 2, 1)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
        src_port: 40001,
        dst_port: 443,
        routing_scope: 0,
    };
    let f_hd = SourceNatFlowKey {
        protocol: 6,
        src_ip: IpAddr::V4(Ipv4Addr::new(100, 64, 2, 2)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)),
        src_port: 40002,
        dst_port: 443,
        routing_scope: 0,
    };
    let _t_active = node_a
        .allocate(&AllocRequest {
            flow: f_active,
            family_addresses: PoolAddressFamily::V4(&v4_ips),
            family_offset: 0,
            address_persistent: false,
            persistent: None,
            now_ns,
            holder: NatHolder::Worker(0),
            egress_scope: 0,
            mint_from_zone: Some("trust"),
            pcp_scope: None,
            excluded: None,
        })
        .expect("active block alloc");
    let t_hd = node_a
        .allocate(&AllocRequest {
            flow: f_hd,
            family_addresses: PoolAddressFamily::V4(&v4_ips),
            family_offset: 0,
            address_persistent: false,
            persistent: None,
            now_ns,
            holder: NatHolder::Worker(0),
            egress_scope: 0,
            mint_from_zone: Some("trust"),
            pcp_scope: None,
            excluded: None,
        })
        .expect("hold-down block alloc");
    assert!(node_a.release_flow(f_hd, t_hd, now_ns + 1_000_000_000, NatHolder::Worker(0)));

    let a_export = node_a.export_pba_leases(now_ns + 2_000_000_000);
    assert_eq!(a_export.len(), 2);
    assert_eq!(node_b.import_pba_leases(&a_export, now_ns + 2_000_000_000), 2);

    // Pre-activation standby MUST NOT echo imported blocks.
    assert!(node_b.export_pba_leases(now_ns + 3_000_000_000).is_empty());

    // Full RG activation promotes all imported PBA blocks on B.
    assert_eq!(node_b.promote_imported_pba_leases(), 2);
    let b_export = node_b.export_pba_leases(now_ns + 4_000_000_000);
    assert_eq!(b_export.len(), 2, "promoted ACTIVE and HOLD_DOWN blocks must export");
    assert_eq!(
        node_a_restarted.import_pba_leases(&b_export, now_ns + 4_000_000_000),
        2
    );
    let snap = node_a_restarted.pba_snapshot();
    assert_eq!(snap.pba_active_blocks, 1);
    assert_eq!(snap.pba_quarantined_blocks, 1);
    assert!(node_a_restarted.audit_consistency("failback").violations.is_empty());
}

#[test]
fn pba_reclaim_hold_down_bumps_generation_and_beats_standby_expiry_20017() {
    let v4_ips = [Ipv4Addr::new(203, 0, 113, 4)];
    let pool_ips: Arc<[IpAddr]> = vec![IpAddr::V4(v4_ips[0])].into();
    let cfg = PbaConfig {
        block_size: 4,
        max_blocks_per_host: 1,
        active_block_timeout_ns: 0,
        block_hold_down_ns: 5_000_000_000,
        port_overloading_factor: 1,
    };
    let active = PortAllocator::new_with_pba_ips(pool_ips.clone(), 10000, 10007, cfg);
    let standby = PortAllocator::new_with_pba_ips(pool_ips, 10000, 10007, cfg);
    let sub1 = IpAddr::V4(Ipv4Addr::new(100, 64, 3, 1));
    let sub2 = IpAddr::V4(Ipv4Addr::new(100, 64, 3, 2));

    let f1 = SourceNatFlowKey {
        protocol: 6,
        src_ip: sub1,
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
        src_port: 40001,
        dst_port: 443,
        routing_scope: 0,
    };
    let f2 = SourceNatFlowKey {
        protocol: 6,
        src_ip: sub2,
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)),
        src_port: 40002,
        dst_port: 443,
        routing_scope: 0,
    };
    let t1 = active
        .allocate(&AllocRequest {
            flow: f1,
            family_addresses: PoolAddressFamily::V4(&v4_ips),
            family_offset: 0,
            address_persistent: false,
            persistent: None,
            now_ns: 1_000_000_000,
            holder: NatHolder::Worker(0),
            egress_scope: 0,
            mint_from_zone: Some("trust"),
            pcp_scope: None,
            excluded: None,
        })
        .expect("sub1 alloc");
    let t2 = active
        .allocate(&AllocRequest {
            flow: f2,
            family_addresses: PoolAddressFamily::V4(&v4_ips),
            family_offset: 0,
            address_persistent: false,
            persistent: None,
            now_ns: 1_000_000_000,
            holder: NatHolder::Worker(0),
            egress_scope: 0,
            mint_from_zone: Some("trust"),
            pcp_scope: None,
            excluded: None,
        })
        .expect("sub2 alloc");

    // Release both into 5s hold-down at t=10s (expires at t=15s).
    assert!(active.release_flow(f1, t1, 10_000_000_000, NatHolder::Worker(0)));
    assert!(active.release_flow(f2, t2, 10_000_000_000, NatHolder::Worker(0)));
    let hd_export = active.export_pba_leases(10_000_000_000);
    assert_eq!(hd_export.len(), 2);
    let sub1_hd_gen = hd_export
        .iter()
        .find(|r| r.subscriber_ip == sub1)
        .expect("sub1 hold-down")
        .generation;
    assert_eq!(standby.import_pba_leases(&hd_export, 10_000_000_000), 2);

    // At t=14s (before expiry), active reclaims sub1's hold-down block.
    let f1_reclaim = SourceNatFlowKey {
        src_port: 40010,
        ..f1
    };
    let _t1_reclaim = active
        .allocate(&AllocRequest {
            flow: f1_reclaim,
            family_addresses: PoolAddressFamily::V4(&v4_ips),
            family_offset: 0,
            address_persistent: false,
            persistent: None,
            now_ns: 14_000_000_000,
            holder: NatHolder::Worker(0),
            egress_scope: 0,
            mint_from_zone: Some("trust"),
            pcp_scope: None,
            excluded: None,
        })
        .expect("reclaim hold-down");
    let renewed = active.export_pba_leases(14_000_000_000);
    let sub1_renewed = renewed
        .iter()
        .find(|r| r.subscriber_ip == sub1)
        .expect("sub1 renewed")
        .clone();
    assert_eq!(sub1_renewed.state, PBA_STATE_ACTIVE);
    assert!(
        sub1_renewed.generation > sub1_hd_gen,
        "reclaim must strictly advance generation ({} > {})",
        sub1_renewed.generation,
        sub1_hd_gen
    );

    // At t=15s, standby sweeps BOTH imported hold-down blocks: must emit zero
    // false BlockFree logs and must not bump slot generation above peer.
    assert_eq!(standby.sweep_pba_expired(15_000_000_000), 2);
    assert!(
        standby.drain_nat_logs(32).is_empty(),
        "standby expiring imported hold-down must not emit false BlockFree"
    );

    // At t=20s, active's renewed ACTIVE record MUST be accepted by standby.
    assert_eq!(
        standby.import_pba_leases(&[sub1_renewed], 20_000_000_000),
        1,
        "standby must accept renewed ACTIVE block after local expiry"
    );
    assert_eq!(standby.pba_snapshot().pba_active_blocks, 1);
    assert!(standby.audit_consistency("reclaim-gen").violations.is_empty());
}

#[test]
fn pba_pool_edit_preserves_undrained_logs_and_quarantines_on_block_size_change_20018() {
    let v4_ips = [Ipv4Addr::new(203, 0, 113, 5)];
    let pool_ips: Arc<[IpAddr]> = vec![IpAddr::V4(v4_ips[0])].into();
    let cfg1 = PbaConfig {
        block_size: 4,
        max_blocks_per_host: 2,
        active_block_timeout_ns: 0,
        block_hold_down_ns: 120_000_000_000,
        port_overloading_factor: 1,
    };
    let prev = PortAllocator::new_with_pba_ips(pool_ips.clone(), 10000, 10015, cfg1);
    let sub1 = IpAddr::V4(Ipv4Addr::new(100, 64, 4, 1));
    let sub2 = IpAddr::V4(Ipv4Addr::new(100, 64, 4, 2));
    let f1 = SourceNatFlowKey {
        protocol: 6,
        src_ip: sub1,
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
        src_port: 40001,
        dst_port: 443,
        routing_scope: 0,
    };
    let t1 = prev
        .allocate(&AllocRequest {
            flow: f1,
            family_addresses: PoolAddressFamily::V4(&v4_ips),
            family_offset: 0,
            address_persistent: false,
            persistent: None,
            now_ns: 1_000_000_000,
            holder: NatHolder::Worker(0),
            egress_scope: 0,
            mint_from_zone: Some("trust"),
            pcp_scope: None,
            excluded: None,
        })
        .expect("prev alloc");

    // Edit max_blocks_per_host (same block_size) WITHOUT draining prev logs first.
    let cfg2 = PbaConfig {
        max_blocks_per_host: 4,
        ..cfg1
    };
    let same_geom = PortAllocator::new_with_pba_ips(pool_ips.clone(), 10000, 10015, cfg2);
    let mut index_map = rustc_hash::FxHashMap::default();
    index_map.insert(0usize, 0usize);
    same_geom.reseed_retained_from(&prev, &index_map, 2_000_000_000);
    let carried_logs = same_geom.drain_nat_logs(32);
    assert!(
        carried_logs
            .iter()
            .any(|ev| ev.kind_enum() == Some(NatLogKind::BlockAlloc)
                && ev.subscriber_ip() == sub1),
        "undrained BlockAlloc must survive PBA knob edit"
    );

    // Release f1 into HoldDown (expires at 123s), then change block_size 4 -> 8.
    assert!(same_geom.release_flow(f1, t1, 3_000_000_000, NatHolder::Worker(0)));
    assert_eq!(same_geom.pba_snapshot().pba_quarantined_blocks, 1);

    let cfg3 = PbaConfig {
        block_size: 8,
        ..cfg2
    };
    let resized = PortAllocator::new_with_pba_ips(pool_ips, 10000, 10015, cfg3);
    resized.reseed_retained_from(&same_geom, &index_map, 4_000_000_000);
    let resize_logs = resized.drain_nat_logs(32);
    assert!(
        resize_logs
            .iter()
            .any(|ev| ev.kind_enum() == Some(NatLogKind::BlockFree) && ev.subscriber_ip() == sub1),
        "block-size change must emit explicit BlockFree for abandoned old block"
    );
    assert_eq!(
        resized.pba_snapshot().pba_quarantined_blocks,
        1,
        "overlapping new-geometry block must preserve hold-down quarantine"
    );
    assert!(resized.audit_consistency("resized").violations.is_empty());

    // Another subscriber allocating before 123s MUST NOT get ports inside the
    // quarantined overlapping block [10000..10007].
    let f2 = SourceNatFlowKey {
        protocol: 6,
        src_ip: sub2,
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)),
        src_port: 40002,
        dst_port: 443,
        routing_scope: 0,
    };
    let t2 = resized
        .allocate(&AllocRequest {
            flow: f2,
            family_addresses: PoolAddressFamily::V4(&v4_ips),
            family_offset: 0,
            address_persistent: false,
            persistent: None,
            now_ns: 5_000_000_000,
            holder: NatHolder::Worker(0),
            egress_scope: 0,
            mint_from_zone: Some("trust"),
            pcp_scope: None,
            excluded: None,
        })
        .expect("sub2 should get second non-quarantined block");
    assert!(
        t2.port >= 10008,
        "sub2 must not reuse quarantined range [10000..10007], got {}",
        t2.port
    );
}

#[test]
fn pba_exhausted_grid_rejects_in_constant_time_and_reclaims_on_expiry_20162() {
    let v4_ips = [Ipv4Addr::new(203, 0, 113, 10), Ipv4Addr::new(203, 0, 113, 11)];
    let pool_ips: Arc<[IpAddr]> = v4_ips.iter().copied().map(IpAddr::V4).collect();
    let cfg = PbaConfig {
        block_size: 4,
        max_blocks_per_host: 1,
        active_block_timeout_ns: 0,
        block_hold_down_ns: 60_000_000_000,
        port_overloading_factor: 1,
    };
    // 2 addresses * 4 blocks/address = 8 total blocks.
    let alloc = PortAllocator::new_with_pba_ips(pool_ips, 10000, 10015, cfg);
    let now_ns = 10_000_000_000;
    let mut first_flow = None;
    for i in 0..8u8 {
        let flow = SourceNatFlowKey {
            protocol: 6,
            src_ip: IpAddr::V4(Ipv4Addr::new(100, 64, 5, 1 + i)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            src_port: 40000 + u16::from(i),
            dst_port: 443,
            routing_scope: 0,
        };
        let tup = alloc
            .allocate(&AllocRequest {
                flow,
                family_addresses: PoolAddressFamily::V4(&v4_ips),
                family_offset: 0,
                address_persistent: false,
                persistent: None,
                now_ns,
                holder: NatHolder::Worker(0),
                egress_scope: 0,
                mint_from_zone: Some("trust"),
                pcp_scope: None,
                excluded: None,
            })
            .expect("fill block");
        if first_flow.is_none() {
            first_flow = Some((flow, tup));
        }
    }
    let visits_after_fill = alloc.debug_pba_claim_slot_visits();

    // 50 failed allocations on a 100% Owned pool MUST do ZERO slot visits.
    for i in 0..50u16 {
        let flow = SourceNatFlowKey {
            protocol: 6,
            src_ip: IpAddr::V4(Ipv4Addr::new(100, 64, 6, (1 + (i % 200)) as u8)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)),
            src_port: 50000 + i,
            dst_port: 443,
            routing_scope: 0,
        };
        assert_eq!(
            alloc.allocate(&AllocRequest {
                flow,
                family_addresses: PoolAddressFamily::V4(&v4_ips),
                family_offset: 0,
                address_persistent: false,
                persistent: None,
                now_ns: now_ns + 1_000_000_000,
                holder: NatHolder::Worker(0),
                egress_scope: 0,
                mint_from_zone: Some("trust"),
                pcp_scope: None,
                excluded: None,
            }),
            Err(super::super::source::SourceNatFailureReason::AllocatorExhausted)
        );
    }
    assert_eq!(
        alloc.debug_pba_claim_slot_visits(),
        visits_after_fill,
        "fully-owned pool exhaustion must perform zero grid slot visits"
    );

    // Release 1 block into 60s HoldDown (expires at 72s): before expiry,
    // repeated unplaceable attempts must ALSO do zero slot visits.
    let (f0, t0) = first_flow.expect("first flow");
    assert!(alloc.release_flow(f0, t0, 12_000_000_000, NatHolder::Worker(0)));
    let visits_before_hd_fail = alloc.debug_pba_claim_slot_visits();
    for i in 0..20u16 {
        let flow = SourceNatFlowKey {
            protocol: 6,
            src_ip: IpAddr::V4(Ipv4Addr::new(100, 64, 7, (1 + i) as u8)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 3)),
            src_port: 51000 + i,
            dst_port: 443,
            routing_scope: 0,
        };
        assert_eq!(
            alloc.allocate(&AllocRequest {
                flow,
                family_addresses: PoolAddressFamily::V4(&v4_ips),
                family_offset: 0,
                address_persistent: false,
                persistent: None,
                now_ns: 50_000_000_000,
                holder: NatHolder::Worker(0),
                egress_scope: 0,
                mint_from_zone: Some("trust"),
                pcp_scope: None,
                excluded: None,
            }),
            Err(super::super::source::SourceNatFailureReason::AllocatorExhausted)
        );
    }
    assert_eq!(
        alloc.debug_pba_claim_slot_visits(),
        visits_before_hd_fail,
        "unexpired hold-down exhaustion must perform zero grid slot visits"
    );

    // After hold-down expiry (73s > 72s), a new subscriber immediately reclaims it.
    let f_after = SourceNatFlowKey {
        protocol: 6,
        src_ip: IpAddr::V4(Ipv4Addr::new(100, 64, 8, 1)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 4)),
        src_port: 52000,
        dst_port: 443,
        routing_scope: 0,
    };
    let reclaimed = alloc
        .allocate(&AllocRequest {
            flow: f_after,
            family_addresses: PoolAddressFamily::V4(&v4_ips),
            family_offset: 0,
            address_persistent: false,
            persistent: None,
            now_ns: 73_000_000_000,
            holder: NatHolder::Worker(0),
            egress_scope: 0,
            mint_from_zone: Some("trust"),
            pcp_scope: None,
            excluded: None,
        })
        .expect("expired hold-down block must be reclaimable after expiry");
    assert_eq!(reclaimed.ip, t0.ip);
}
