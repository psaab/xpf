//! Regression tests for Wave 2 NAT/CGNAT lane (`#20066`, `#20067`, `#20068`,
//! `#20285`, `#20288`, `#20289`, `#20292`, `#20439`).

use super::*;
use crate::nat::allocator::{
    AllocRequest, NatHolder, PbaConfig, PersistentParams, PoolAddressFamily, PortAllocator,
    persistent_egress_scope_v2,
};
use crate::{
    InterfaceAddressSnapshot, InterfaceSnapshot, NAT64RuleSnapshot, Nptv6RuleSnapshot,
    SourceNATRuleSnapshot, StaticNATRuleSnapshot,
};
use rustc_hash::FxHashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

#[test]
fn reseed_carries_persistent_nat_inbound_grants_and_hairpin_fails_closed_20066() {
    let v4_ips = [Ipv4Addr::new(198, 51, 100, 20)];
    let pool_ips: Arc<[IpAddr]> = vec![IpAddr::V4(v4_ips[0])].into();
    let prev = PortAllocator::new_with_pba_ips(pool_ips.clone(), 10000, 10063, PbaConfig::default());
    let next = PortAllocator::new_with_pba_ips(pool_ips, 10000, 10063, PbaConfig::default());
    let t0 = 10_000_000_000u64;
    let client = IpAddr::V4(Ipv4Addr::new(10, 0, 1, 10));
    let remote_a = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
    let remote_b = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2));
    let remote_c = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 3));
    let remote_unauth = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99));
    let scope = persistent_egress_scope_v2("trust", "untrust", "", "", "", "", "trust", "untrust");
    let persist = Some(PersistentParams {
        permit: PersistentNatPermit::TargetHost,
        epoch: 1,
        timeout_ns: 300 * 1_000_000_000,
    });

    let f_a = SourceNatFlowKey {
        protocol: 17,
        src_ip: client,
        src_port: 45000,
        dst_ip: remote_a,
        dst_port: 5060,
        routing_scope: 0,
    };
    let f_b = SourceNatFlowKey {
        dst_ip: remote_b,
        ..f_a
    };
    let t_a = prev
        .allocate(&AllocRequest {
            flow: f_a,
            family_addresses: PoolAddressFamily::V4(&v4_ips),
            family_offset: 0,
            address_persistent: false,
            persistent: persist,
            now_ns: t0,
            holder: NatHolder::Worker(0),
            egress_scope: scope,
            mint_from_zone: Some("trust"),
            pcp_scope: None,
            excluded: None,
        })
        .expect("mint flow A");
    let t_b = prev
        .allocate(&AllocRequest {
            flow: f_b,
            family_addresses: PoolAddressFamily::V4(&v4_ips),
            family_offset: 0,
            address_persistent: false,
            persistent: persist,
            now_ns: t0 + 1,
            holder: NatHolder::Worker(0),
            egress_scope: scope,
            mint_from_zone: Some("trust"),
            pcp_scope: None,
            excluded: None,
        })
        .expect("mint flow B");
    assert_eq!(t_a, t_b);

    // Close outbound flow B BEFORE pool edit while flow A keeps the lease alive.
    assert!(prev.release_flow(f_b, t_b, t0 + 2, NatHolder::Worker(0)));

    let mut index_map = FxHashMap::default();
    index_map.insert(0usize, 0usize);
    let outcome = next.reseed_retained_from(&prev, &index_map, t0 + 3);
    assert_eq!(outcome.reseeded, 1);

    let check_rules = parse_source_nat_rules(&[SourceNATRuleSnapshot {
        name: "p-inbound".to_string(),
        from_zone: "trust".to_string(),
        to_zone: "untrust".to_string(),
        pool_name: "p".to_string(),
        pool_addresses: vec!["198.51.100.20/32".to_string()],
        persistent_nat: true,
        persistent_nat_permit: "target-host".to_string(),
        persistent_nat_inactivity_timeout: 300,
        ..Default::default()
    }]);
    let check_rule = &check_rules[0];
    let scope_ctx = NatScopeCtx::default();

    // BOTH previously admitted remotes (A still active, B whose outbound closed)
    // MUST remain Permitted on `next` without any intervening worker revalidation.
    for remote in [remote_a, remote_b] {
        assert_eq!(
            next.persistent_inbound_lookup_for_rule(
                17,
                t_a.ip,
                t_a.port,
                remote,
                9999,
                t0 + 4,
                check_rule,
                "untrust",
                "trust",
                "untrust",
                &scope_ctx,
            ),
            PersistentInbound::Permitted {
                internal_ip: client,
                internal_port: 45000,
                address_only: false,
                lease_key: Some(f_a.persistent_source_key(PersistentNatPermit::TargetHost)),
            },
            "carried lease must retain inbound grant for {remote}"
        );
    }
    // Unauthorized remote MUST be Denied (both inbound AND hairpin).
    assert_eq!(
        next.persistent_inbound_lookup_for_rule(
            17,
            t_a.ip,
            t_a.port,
            remote_unauth,
            9999,
            t0 + 4,
            check_rule,
            "untrust",
            "trust",
            "untrust",
            &scope_ctx,
        ),
        PersistentInbound::Denied
    );
    assert!(
        next.lookup_hairpin_target(17, t_a.ip, t_a.port, remote_unauth, 9999, 0, t0 + 4)
            .is_none(),
        "hairpin lookup must enforce target-host permissions"
    );

    // Live carry-window grant recorded on `prev` for remote_c propagates to `next`.
    let f_c = SourceNatFlowKey {
        dst_ip: remote_c,
        ..f_a
    };
    let _ = prev
        .allocate(&AllocRequest {
            flow: f_c,
            family_addresses: PoolAddressFamily::V4(&v4_ips),
            family_offset: 0,
            address_persistent: false,
            persistent: persist,
            now_ns: t0 + 5,
            holder: NatHolder::Worker(0),
            egress_scope: scope,
            mint_from_zone: Some("trust"),
            pcp_scope: None,
            excluded: None,
        })
        .expect("carry-window flow C");
    assert!(matches!(
        next.persistent_inbound_lookup_for_rule(
            17,
            t_a.ip,
            t_a.port,
            remote_c,
            9999,
            t0 + 6,
            check_rule,
            "untrust",
            "trust",
            "untrust",
            &scope_ctx,
        ),
        PersistentInbound::Permitted { .. }
    ));

    // Fresh persistent PAT lease minted on `prev` DURING the carry window (for a
    // brand-new subscriber not present at reseed time) MUST also propagate its
    // `persistent_permissions` grant to `next` (#20066).
    let client2 = IpAddr::V4(Ipv4Addr::new(10, 0, 1, 20));
    let remote_fresh = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 44));
    let f_fresh = SourceNatFlowKey {
        protocol: 17,
        src_ip: client2,
        src_port: 46000,
        dst_ip: remote_fresh,
        dst_port: 8443,
        routing_scope: 0,
    };
    let t_fresh = prev
        .allocate(&AllocRequest {
            flow: f_fresh,
            family_addresses: PoolAddressFamily::V4(&v4_ips),
            family_offset: 0,
            address_persistent: false,
            persistent: persist,
            now_ns: t0 + 7,
            holder: NatHolder::Worker(0),
            egress_scope: scope,
            mint_from_zone: Some("trust"),
            pcp_scope: None,
            excluded: None,
        })
        .expect("fresh carry-window persistent PAT mint");
    assert!(
        matches!(
            next.persistent_inbound_lookup_for_rule(
                17,
                t_fresh.ip,
                t_fresh.port,
                remote_fresh,
                9999,
                t0 + 8,
                check_rule,
                "untrust",
                "trust",
                "untrust",
                &scope_ctx,
            ),
            PersistentInbound::Permitted {
                internal_ip,
                internal_port: 46000,
                ..
            } if internal_ip == client2
        ),
        "fresh carry-window persistent PAT mint must propagate inbound grant to next"
    );
    assert_eq!(
        next.persistent_inbound_lookup_for_rule(
            17,
            t_fresh.ip,
            t_fresh.port,
            remote_unauth,
            9999,
            t0 + 8,
            check_rule,
            "untrust",
            "trust",
            "untrust",
            &scope_ctx,
        ),
        PersistentInbound::Denied
    );
}

#[test]
fn deterministic_v4_and_address_only_flows_populate_and_clean_hairpin_index_20067() {
    let v4_ips = [Ipv4Addr::new(203, 0, 113, 30)];
    let pool_ips: Arc<[IpAddr]> = vec![IpAddr::V4(v4_ips[0])].into();
    let alloc = PortAllocator::new_with_pba_ips(pool_ips, 10000, 10063, PbaConfig::default());
    let now_ns = 10_000_000_000u64;

    // 1. Fresh deterministic v4 allocation populates hairpin index immediately.
    let det = DeterministicV4 {
        host_base: u32::from(Ipv4Addr::new(100, 64, 0, 0)),
        host_count: 16,
        block_size: 4,
        blocks_per_ip: 16,
    };
    let sub_det = Ipv4Addr::new(100, 64, 0, 5);
    let f_det = SourceNatFlowKey {
        protocol: 6,
        src_ip: IpAddr::V4(sub_det),
        src_port: 40001,
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
        dst_port: 443,
        routing_scope: 0,
    };
    let t_det = alloc
        .allocate_deterministic_v4(f_det, &v4_ips, det, sub_det, NatHolder::Worker(0))
        .expect("deterministic v4 alloc");
    assert_eq!(
        alloc.lookup_hairpin_target(
            6,
            t_det.ip,
            t_det.port,
            IpAddr::V4(Ipv4Addr::new(100, 64, 0, 99)),
            55555,
            0,
            now_ns,
        ),
        Some((IpAddr::V4(sub_det), 40001)),
        "fresh deterministic allocation must resolve via hairpin index"
    );
    assert!(alloc.release_flow(f_det, t_det, now_ns + 1, NatHolder::Worker(0)));
    assert!(
        alloc
            .lookup_hairpin_target(
                6,
                t_det.ip,
                t_det.port,
                IpAddr::V4(Ipv4Addr::new(100, 64, 0, 99)),
                55555,
                0,
                now_ns + 2,
            )
            .is_none(),
        "released deterministic flow must leave hairpin index"
    );

    // 2. Fresh non-persistent address-only flow populates hairpin index,
    //    fails closed on ambiguity, and removes cleanly on teardown.
    let f_ao1 = SourceNatFlowKey {
        protocol: 17,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 2, 10)),
        src_port: 50000,
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
        dst_port: 53,
        routing_scope: 0,
    };
    let f_ao2 = SourceNatFlowKey {
        protocol: 17,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 2, 20)),
        src_port: 50000, // same preserved port, different subscriber + remote -> ambiguous!
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
        dst_port: 53,
        routing_scope: 0,
    };
    let t_ao1 = alloc
        .reserve_address_only_roundrobin(
            f_ao1,
            PoolAddressFamily::V4(&v4_ips),
            0,
            0,
            false,
            NatHolder::Worker(0),
        )
        .expect("address-only 1");
    assert_eq!(
        alloc.lookup_hairpin_target(
            17,
            t_ao1.ip,
            t_ao1.port,
            IpAddr::V4(Ipv4Addr::new(10, 0, 2, 99)),
            55555,
            0,
            now_ns,
        ),
        Some((f_ao1.src_ip, 50000)),
        "unique address-only flow must resolve via hairpin index"
    );
    let t_ao2 = alloc
        .reserve_address_only_roundrobin(
            f_ao2,
            PoolAddressFamily::V4(&v4_ips),
            0,
            0,
            false,
            NatHolder::Worker(0),
        )
        .expect("address-only 2");
    assert!(
        alloc
            .lookup_hairpin_target(
                17,
                t_ao1.ip,
                t_ao1.port,
                IpAddr::V4(Ipv4Addr::new(10, 0, 2, 99)),
                55555,
                0,
                now_ns,
            )
            .is_none(),
        "ambiguous shared address-only public tuple must fail closed"
    );
    assert!(alloc.release_flow(f_ao2, t_ao2, now_ns + 1, NatHolder::Worker(0)));
    assert_eq!(
        alloc.lookup_hairpin_target(
            17,
            t_ao1.ip,
            t_ao1.port,
            IpAddr::V4(Ipv4Addr::new(10, 0, 2, 99)),
            55555,
            0,
            now_ns + 2,
        ),
        Some((f_ao1.src_ip, 50000)),
        "closing ambiguous peer restores unique address-only hairpin target"
    );
    assert!(alloc.release_flow(f_ao1, t_ao1, now_ns + 3, NatHolder::Worker(0)));
    assert!(
        alloc
            .lookup_hairpin_target(
                17,
                t_ao1.ip,
                t_ao1.port,
                IpAddr::V4(Ipv4Addr::new(10, 0, 2, 99)),
                55555,
                0,
                now_ns + 4,
            )
            .is_none(),
        "teardown of last address-only flow must clear hairpin index"
    );
}

#[test]
fn address_only_admission_uses_o1_translated_index_zero_full_scans_20068() {
    let v4_ips = [Ipv4Addr::new(203, 0, 113, 40), Ipv4Addr::new(203, 0, 113, 41)];
    let pool_ips: Arc<[IpAddr]> = v4_ips.iter().copied().map(IpAddr::V4).collect();
    let alloc = PortAllocator::new_with_pba_ips(pool_ips, 10000, 10063, PbaConfig::default());
    let t0 = 10_000_000_000u64;

    // Populate 64 idle persistent address-only leases on distinct source ports.
    for i in 0..64u16 {
        let f = SourceNatFlowKey {
            protocol: 17,
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 3, (1 + (i % 200)) as u8)),
            src_port: 30000 + i,
            dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            dst_port: 53,
            routing_scope: 0,
        };
        let tup = alloc
            .reserve_address_only_persistent_with_zones(
                f,
                PoolAddressFamily::V4(&v4_ips),
                0,
                false,
                PersistentNatPermit::TargetHost,
                1,
                300 * 1_000_000_000,
                t0,
                NatHolder::Worker(0),
                0,
                Some("trust"),
            )
            .expect("seed persistent address-only lease");
        assert!(alloc.release_flow(f, tup, t0 + 1, NatHolder::Worker(0)));
    }

    let scans_before = alloc.debug_persistent_by_source_scans();
    // Admit a fresh non-conflicting address-only flow: MUST NOT scan persistent_by_source.
    let f_new = SourceNatFlowKey {
        protocol: 17,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 4, 1)),
        src_port: 49999,
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99)),
        dst_port: 53,
        routing_scope: 0,
    };
    let _ = alloc
        .reserve_address_only_roundrobin(
            f_new,
            PoolAddressFamily::V4(&v4_ips),
            0,
            0,
            false,
            NatHolder::Worker(0),
        )
        .expect("fresh address-only admission");
    assert_eq!(
        alloc.debug_persistent_by_source_scans(),
        scans_before,
        "address-only admission must not perform full persistent_by_source scans"
    );

    // Contention check MUST still detect an actual colliding idle lease on port 30000.
    let f_collide = SourceNatFlowKey {
        protocol: 17,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 9, 9)),
        src_port: 30000,
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
        dst_port: 53,
        routing_scope: 0,
    };
    let t_coll = alloc
        .reserve_address_only_roundrobin(
            f_collide,
            PoolAddressFamily::V4(&v4_ips),
            0,
            0,
            false,
            NatHolder::Worker(0),
        )
        .expect("colliding port 30000 on addr 0 rotates to addr 1");
    assert_eq!(
        t_coll.ip,
        IpAddr::V4(v4_ips[1]),
        "idle persistent address-only lease on addr 0 must still contend and rotate"
    );
    assert_eq!(alloc.debug_persistent_by_source_scans(), scans_before);
}

#[test]
fn refused_address_only_ha_import_leaves_no_orphan_and_preserves_incumbent_20285() {
    let mut rules = parse_source_nat_rules(&[SourceNATRuleSnapshot {
        name: "ao-pool".to_string(),
        from_zone: "trust".to_string(),
        to_zone: "untrust".to_string(),
        pool_name: "p-ao".to_string(),
        pool_addresses: vec!["203.0.113.50/32".to_string(), "203.0.113.51/32".to_string()],
        pool_no_translation: true,
        ..Default::default()
    }]);
    let static_table = StaticNatTable::from_snapshots(
        &[StaticNATRuleSnapshot {
            name: "s-conflict".to_string(),
            from_zone: "untrust".to_string(),
            external_ip: "203.0.113.51/32".to_string(),
            internal_ip: "10.0.50.1/32".to_string(),
            ..Default::default()
        }],
        &NatCounterStore::default(),
    );
    wire_static_overlap_peers(&mut rules, &mut [], static_table.external_identities_arc());
    let iface_allocs = InterfaceNatAllocators::default();
    let key = crate::session::SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: 17,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 5, 1)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
        src_port: 41000,
        dst_port: 53,
        routing_domain: 0,
        discriminator: Default::default(),
    };
    let flow = SourceNatFlowKey {
        protocol: 17,
        src_ip: key.src_ip,
        src_port: key.src_port,
        dst_ip: key.dst_ip,
        dst_port: key.dst_port,
        routing_scope: 0,
    };

    // 1. Fresh refused address-only import onto static-owned .51 MUST leave 0 live flows.
    let outcome = reserve_synced_source_nat_allocation_for_worker(
        &iface_allocs,
        &rules,
        &key,
        NatDecision {
            rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 51))),
            ..NatDecision::default()
        },
        false,
        Some(("trust", "untrust")),
        1_000_000_000,
        0,
        SyncedSourceNatDomains::default(),
    );
    assert!(!outcome);
    assert_eq!(
        rules[0].pool_allocator.live_flow_count(),
        0,
        "refused address-only import must leave zero orphaned reservations"
    );

    // 2. Reserve valid incumbent on .50, then attempt re-decision onto static-owned .51:
    //    MUST refuse AND preserve the incumbent on .50!
    let ok = reserve_synced_source_nat_allocation_for_worker(
        &iface_allocs,
        &rules,
        &key,
        NatDecision {
            rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 50))),
            ..NatDecision::default()
        },
        false,
        Some(("trust", "untrust")),
        2_000_000_000,
        0,
        SyncedSourceNatDomains::default(),
    );
    assert!(ok);
    assert_eq!(rules[0].pool_allocator.live_flow_count(), 1);

    let refused = reserve_synced_source_nat_allocation_for_worker(
        &iface_allocs,
        &rules,
        &key,
        NatDecision {
            rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 51))),
            ..NatDecision::default()
        },
        false,
        Some(("trust", "untrust")),
        3_000_000_000,
        0,
        SyncedSourceNatDomains::default(),
    );
    assert!(!refused);
    assert_eq!(
        rules[0].pool_allocator.live_flow_count(),
        1,
        "incumbent reservation must survive refused re-decision"
    );
    assert!(
        rules[0].pool_allocator.check_address_only_for_revalidation(
            flow,
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 50)),
            0,
            4_000_000_000,
            None,
        ),
        "incumbent on .50 must remain intact"
    );
}

#[test]
fn disjoint_zone_nptv6_pool_session_survives_revalidation_and_synced_import_20288() {
    let mut rules = parse_source_nat_rules(&[SourceNATRuleSnapshot {
        name: "v6-wan-a".to_string(),
        from_zone: "trust".to_string(),
        to_zone: "wan-a".to_string(),
        pool_name: "p-v6".to_string(),
        pool_addresses: vec!["2001:db8:cafe::1/128".to_string()],
        port_low: 10000,
        port_high: 10063,
        ..Default::default()
    }]);
    let nptv6 = crate::nptv6::Nptv6State::try_from_snapshots(&[Nptv6RuleSnapshot {
        name: "npt-wan-b".to_string(),
        from_zone: "wan-b".to_string(),
        internal_prefix: "fd00:1::/64".to_string(),
        external_prefix: "2001:db8:cafe::/64".to_string(),
        ..Default::default()
    }])
    .expect("nptv6");
    wire_nptv6_overlap_peers(&mut rules, &mut [], nptv6.externals());
    let iface_allocs = InterfaceNatAllocators::default();
    let src = IpAddr::V6("fd00:2::10".parse().unwrap());
    let dst = IpAddr::V6("2001:db8:9999::1".parse().unwrap());
    let mut counter = None;
    let minted = match_source_nat_result_for_tuple_with_icmp(
        &iface_allocs,
        &rules,
        &NatScopeCtx::default(),
        "trust",
        "wan-a",
        src,
        dst,
        Some(6),
        40000,
        443,
        None,
        None,
        1_000_000_000,
        false,
        false,
        None,
        NatHolder::Worker(0),
        &mut counter,
    );
    let SourceNatLookup::Matched(dec) = minted else {
        panic!("disjoint-zone v6 pool mint must succeed, got {minted:?}");
    };
    let ext_ip = dec.rewrite_src.expect("ext ip");
    let ext_port = dec.rewrite_src_port.expect("ext port");

    // CheckOnly and ReserveForWorker revalidation in `wan-a` MUST return Valid.
    assert_eq!(
        revalidate_and_reserve_source_nat_translation(
            &iface_allocs,
            &rules,
            &NatScopeCtx::default(),
            "trust",
            "wan-a",
            src,
            dst,
            6,
            40000,
            443,
            0,
            None,
            ext_ip,
            Some(ext_port),
            None,
            None,
            RevalidationReserveMode::CheckOnly,
            2_000_000_000,
        ),
        SourceNatRevalidationOutcome::Valid
    );
    assert_eq!(
        revalidate_and_reserve_source_nat_translation(
            &iface_allocs,
            &rules,
            &NatScopeCtx::default(),
            "trust",
            "wan-a",
            src,
            dst,
            6,
            40000,
            443,
            0,
            None,
            ext_ip,
            Some(ext_port),
            None,
            None,
            RevalidationReserveMode::ReserveForWorker(1),
            2_000_000_000,
        ),
        SourceNatRevalidationOutcome::Valid
    );

    // Standby synced import in `wan-a` MUST succeed.
    let mut standby_rules = parse_source_nat_rules(&[SourceNATRuleSnapshot {
        name: "v6-wan-a".to_string(),
        from_zone: "trust".to_string(),
        to_zone: "wan-a".to_string(),
        pool_name: "p-v6".to_string(),
        pool_addresses: vec!["2001:db8:cafe::1/128".to_string()],
        port_low: 10000,
        port_high: 10063,
        ..Default::default()
    }]);
    wire_nptv6_overlap_peers(&mut standby_rules, &mut [], nptv6.externals());
    let key = crate::session::SessionKey {
        addr_family: libc::AF_INET6 as u8,
        protocol: 6,
        src_ip: src,
        dst_ip: dst,
        src_port: 40000,
        dst_port: 443,
        routing_domain: 0,
        discriminator: Default::default(),
    };
    assert!(reserve_synced_source_nat_allocation_for_worker(
        &iface_allocs,
        &standby_rules,
        &key,
        NatDecision {
            rewrite_src: Some(ext_ip),
            rewrite_src_port: Some(ext_port),
            ..NatDecision::default()
        },
        false,
        Some(("trust", "wan-a")),
        3_000_000_000,
        0,
        SyncedSourceNatDomains::default(),
    ));
}

#[test]
fn hairpin_single_rule_matches_rotation_pinning_zoned_v6_and_hit_counter_20289() {
    let counters = NatCounterStore::default();
    let rules = parse_source_nat_rules_with_previous(
        &[
            SourceNATRuleSnapshot {
                name: "ao-rr".to_string(),
                from_zone: "trust".to_string(),
                to_zone: "untrust".to_string(),
                pool_name: "p-rr".to_string(),
                pool_addresses: vec!["203.0.113.60/32".to_string(), "203.0.113.61/32".to_string()],
                pool_no_translation: true,
                counter_id: 1,
                ..Default::default()
            },
            SourceNATRuleSnapshot {
                name: "ao-persist".to_string(),
                from_zone: "trust".to_string(),
                to_zone: "untrust".to_string(),
                pool_name: "p-persist".to_string(),
                pool_addresses: vec!["203.0.113.70/32".to_string(), "203.0.113.71/32".to_string()],
                pool_no_translation: true,
                persistent_nat: true,
                persistent_nat_permit: "any-remote-host".to_string(),
                persistent_nat_inactivity_timeout: 300,
                counter_id: 2,
                ..Default::default()
            },
        ],
        None,
        &counters,
        1_000_000_000,
    );
    let iface_allocs = InterfaceNatAllocators::default();

    // 1. Two-address no-translation pool: occupy first address's reverse identity,
    //    then hairpin-mint a colliding flow -> MUST rotate to second address and
    //    increment rule hit counter.
    let f1 = SourceNatFlowKey {
        protocol: 17,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 6, 1)),
        src_port: 44444,
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
        dst_port: 53,
        routing_scope: 0,
    };
    let mut c1 = None;
    let d1 = match_source_nat_for_single_rule(&iface_allocs, &rules[0], f1, 1_000_000_000, 0, &mut c1)
        .expect("first address-only hairpin mint");
    let f2 = SourceNatFlowKey {
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 6, 2)),
        ..f1 // same src_port & dst -> collides on first address
    };
    let mut c2 = None;
    let d2 = match_source_nat_for_single_rule(&iface_allocs, &rules[0], f2, 1_000_000_000, 0, &mut c2)
        .expect("second flow must rotate to sibling address instead of exhausting");
    assert_ne!(d1.rewrite_src, d2.rewrite_src);
    // Counter must NOT increment pre-commit (0 before caller commits packet bytes).
    assert_eq!(
        counters
            .snapshots()
            .iter()
            .find(|c| c.counter_id == 1)
            .map(|c| (c.packets, c.bytes)),
        Some((0, 0))
    );
    c1.expect("rule 0 counter").add(128);
    c2.expect("rule 0 counter").add(256);
    assert_eq!(
        counters
            .snapshots()
            .iter()
            .find(|c| c.counter_id == 1)
            .map(|c| (c.packets, c.bytes)),
        Some((2, 384))
    );

    // 2. Persistent no-translation pool: two flows from same client pin the SAME
    //    external address across round-robin siblings.
    let fp1 = SourceNatFlowKey {
        protocol: 17,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 7, 1)),
        src_port: 45555,
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
        dst_port: 53,
        routing_scope: 0,
    };
    let fp2 = SourceNatFlowKey {
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)),
        ..fp1
    };
    let mut cp1 = None;
    let dp1 = match_source_nat_for_single_rule(&iface_allocs, &rules[1], fp1, 1_000_000_000, 0, &mut cp1)
        .expect("persistent hairpin 1");
    let mut cp2 = None;
    let dp2 = match_source_nat_for_single_rule(&iface_allocs, &rules[1], fp2, 1_000_000_000, 0, &mut cp2)
        .expect("persistent hairpin 2");
    assert_eq!(
        dp1.rewrite_src, dp2.rewrite_src,
        "persistent no-translation hairpin must pin public address"
    );
    cp1.expect("rule 1 counter").add(64);
    cp2.expect("rule 1 counter").add(64);
    assert_eq!(
        counters
            .snapshots()
            .iter()
            .find(|c| c.counter_id == 2)
            .map(|c| (c.packets, c.bytes)),
        Some((2, 128))
    );
}

#[test]
fn nat64_mint_advances_past_peer_owned_port_via_exclusion_20292() {
    let mut snat_rules = parse_source_nat_rules(&[SourceNATRuleSnapshot {
        name: "snat-overlap".to_string(),
        from_zone: "trust".to_string(),
        to_zone: "untrust".to_string(),
        pool_name: "p-shared".to_string(),
        pool_addresses: vec!["203.0.113.80/32".to_string()],
        port_low: 10000,
        port_high: 10001,
        ..Default::default()
    }]);
    let mut nat64 = crate::nat64::Nat64State::from_snapshots_with_previous(
        &[NAT64RuleSnapshot {
            name: "n64".to_string(),
            prefix: "64:ff9b::/96".to_string(),
            pool_name: "p-n64".to_string(),
            pool_addresses: vec!["203.0.113.80/32".to_string()],
            port_low: 10000,
            port_high: 10001,
            ..Default::default()
        }],
        None,
        1,
        1_000_000_000,
    );
    wire_nat64_overlap_peers(&mut snat_rules, &mut nat64.prefixes);

    let dst_v4 = Ipv4Addr::new(198, 51, 100, 50);
    let src_v6: Ipv6Addr = "2001:db8:1::10".parse().unwrap();
    // Reserve port 10000 on the peer SNAT pool for the same remote (dst_v4, 443)
    // so NAT64 would collide if it picked 10000 without advancing.
    let peer_flow = SourceNatFlowKey {
        protocol: 6,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 8, 1)),
        src_port: 40000,
        dst_ip: IpAddr::V4(dst_v4),
        dst_port: 443,
        routing_scope: 0,
    };
    let mut prev = None;
    assert!(snat_rules[0].pool_allocator.reserve_flow_maybe_persistent(
        peer_flow,
        TranslatedTuple {
            ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 80)),
            port: 10000,
        },
        0,
        false,
        1_000_000_000,
        NatHolder::Worker(0),
        None,
        false,
        &mut prev,
    ));

    // Also probe what NAT64 picks when port 10000 is held by peer: it MUST
    // succeed by selecting port 10001 instead of refusing!
    let (_ip, chosen_port) = nat64
        .allocate_source(0, 6, src_v6, dst_v4, 51111, 443, 2_000_000_000)
        .expect("NAT64 must advance past peer-owned port 10000 to free port 10001");
    assert_eq!(chosen_port, 10001);

    // If BOTH ports (10000 and 10001) are peer-owned, a new NAT64 flow MUST
    // fail closed with PoolPeerAddressOverlap.
    let peer_flow2 = SourceNatFlowKey {
        src_port: 40001,
        ..peer_flow
    };
    assert!(snat_rules[0].pool_allocator.reserve_flow_maybe_persistent(
        peer_flow2,
        TranslatedTuple {
            ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 80)),
            port: 10001,
        },
        0,
        false,
        2_000_000_000,
        NatHolder::Worker(0),
        None,
        false,
        &mut prev,
    ));
    let err = nat64
        .allocate_source(
            0,
            6,
            "2001:db8:1::20".parse().unwrap(),
            dst_v4,
            52222,
            443,
            3_000_000_000,
        )
        .expect_err("fully peer-occupied NAT64 pool must fail closed");
    assert_eq!(err, SourceNatFailureReason::PoolPeerAddressOverlap);
}

#[test]
fn snat_pool_prunes_connected_subnet_edges_and_preserves_carved_blocks_20439() {
    let ifaces = vec![
        InterfaceSnapshot {
            name: "ge-0/0/0.0".to_string(),
            linux_name: "ge-0-0-0".to_string(),
            zone: "untrust".to_string(),
            egress_zone: "untrust".to_string(),
            addresses: vec![
                InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "203.0.113.1/24".to_string(),
                    scope: 0,
                    primary: true,
                },
                InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "198.51.100.0/31".to_string(),
                    scope: 0,
                    primary: false,
                },
            ],
            ..Default::default()
        },
    ];
    let rules = parse_source_nat_rules_with_previous_and_interfaces(
        &[
            // Top /30 on connected /24 -> .255 pruned, .252/.253/.254 kept.
            SourceNATRuleSnapshot {
                name: "top-30".to_string(),
                from_zone: "trust".to_string(),
                to_zone: "untrust".to_string(),
                pool_name: "p-top".to_string(),
                pool_addresses: vec!["203.0.113.252/30".to_string()],
                ..Default::default()
            },
            // Carved inner /26 on connected /24 -> .128 and .191 MUST be kept.
            SourceNATRuleSnapshot {
                name: "carved-26".to_string(),
                from_zone: "trust".to_string(),
                to_zone: "untrust".to_string(),
                pool_name: "p-carved".to_string(),
                pool_addresses: vec!["203.0.113.128/26".to_string()],
                ..Default::default()
            },
            // Connected /31 (RFC 3021) -> both .0 and .1 MUST be kept.
            SourceNATRuleSnapshot {
                name: "p2p-31".to_string(),
                from_zone: "trust".to_string(),
                to_zone: "untrust".to_string(),
                pool_name: "p-31".to_string(),
                pool_addresses: vec!["198.51.100.0/31".to_string()],
                ..Default::default()
            },
            // Pool containing ONLY connected broadcast .255 -> fails closed.
            SourceNATRuleSnapshot {
                name: "only-bcast".to_string(),
                from_zone: "trust".to_string(),
                to_zone: "untrust".to_string(),
                pool_name: "p-bcast".to_string(),
                pool_addresses: vec!["203.0.113.255/32".to_string()],
                ..Default::default()
            },
        ],
        None,
        &NatCounterStore::default(),
        1_000_000_000,
        &ifaces,
    );

    assert_eq!(
        rules[0].pool_addresses_v4,
        vec![
            Ipv4Addr::new(203, 0, 113, 252),
            Ipv4Addr::new(203, 0, 113, 253),
            Ipv4Addr::new(203, 0, 113, 254),
        ],
        "connected /24 broadcast .255 must be pruned from top /30 pool"
    );
    assert_eq!(
        rules[1].pool_addresses_v4.len(),
        64,
        "carved inner /26 edges (.128/.191) must be preserved"
    );
    assert_eq!(
        rules[2].pool_addresses_v4,
        vec![Ipv4Addr::new(198, 51, 100, 0), Ipv4Addr::new(198, 51, 100, 1)],
        "RFC 3021 /31 addresses must not be pruned"
    );
    assert!(rules[3].pool_addresses_v4.is_empty());
    assert_eq!(
        rules[3].pool_failure,
        Some(SourceNatFailureReason::MissingPool),
        "pool reduced to empty by connected-edge pruning must fail closed"
    );
}
