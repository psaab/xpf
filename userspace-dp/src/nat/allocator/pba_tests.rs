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
