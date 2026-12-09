//! #18713: fail-on-revert tests for the four `#16035` small-pool PAT port
//! quarantine design gaps:
//! 1. HA standby-refusal window: standby synced imports (SNAT + NAT64) MUST be
//!    exempt from local quarantine holds (the primary already enforced its 60 s
//!    hold before minting, while standby delete-sync arrives later by `lag`),
//!    and must clear/supersede any stale local quarantine stamp on claim while
//!    still refusing genuine live-owner conflicts.
//! 2. Protocol: TCP (`PROTO_TCP`) needs no 60 s port hold (ISN/seq + TIME_WAIT
//!    prevent misdelivery), while UDP and ICMP non-persistent PAT frees MUST
//!    quarantine for 60 s.
//! 3. Per-remote scope: endpoint-dependent (non-persistent) UDP/ICMP holds are
//!    keyed by `(protocol, dst_ip, dst_port)` — same remote is held for 60 s,
//!    different remote IP or port is immediately reusable, and rolling back or
//!    TCP-churning on that port never wipes out an unexpired UDP remote hold.
//! 4. Threshold (`256` per-address port range): `256` ports held, `257` ports
//!    NOT held, and a multi-address pool with narrow per-address range (`<= 256`,
//!    even when total pool slots `> 256`) IS held per address.

use super::allocator::{
    PAT_PORT_QUARANTINE_NS_FOR_TEST, PoolAddressFamily, PortAllocator, RetirePortQuarantine,
    SMALL_POOL_QUARANTINE_MAX_RANGE_FOR_TEST, TranslatedTuple,
};
use super::idle_lease_sync_8121::{IdleLeaseImport, IdleLeaseRecord};
use super::source::{PersistentNatPermit, SourceNatFlowKey};
use super::*;
use crate::ip_proto::{PROTO_ICMP, PROTO_TCP, PROTO_UDP};
use crate::nat64::{
    Nat64Prefix, Nat64State, release_nat64_allocation_for_worker, reserve_synced_nat64_allocation,
    reserve_synced_nat64_allocation_for_worker,
};
use crate::session::{SessionKey, TunnelDiscriminator};
use rustc_hash::FxHashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const POOL_IP: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 10);
const T0: u64 = 1_000_000_000_000;
const SEC: u64 = 1_000_000_000;
const QUARANTINE_NS: u64 = PAT_PORT_QUARANTINE_NS_FOR_TEST;
const SMALL_MAX: u32 = SMALL_POOL_QUARANTINE_MAX_RANGE_FOR_TEST;

fn flow_to(
    protocol: u8,
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
) -> SourceNatFlowKey {
    SourceNatFlowKey {
        protocol,
        src_ip: IpAddr::V4(src_ip),
        dst_ip: IpAddr::V4(dst_ip),
        src_port,
        dst_port,
        routing_scope: 0,
    }
}

fn alloc_on(
    alloc: &PortAllocator,
    addrs: &[Ipv4Addr],
    f: SourceNatFlowKey,
    now_ns: u64,
    holder: NatHolder,
) -> Result<TranslatedTuple, SourceNatFailureReason> {
    alloc.allocate_translation(
        f,
        PoolAddressFamily::V4(addrs),
        0,
        false,
        false,
        PersistentNatPermit::TargetHostPort,
        0,
        0,
        now_ns,
        holder,
        0,
    )
}

fn snat_rule_for_small_pool(port_low: u16, port_high: u16) -> Vec<SourceNatRule> {
    parse_source_nat_rules(&[crate::SourceNATRuleSnapshot {
        name: "small-pat-18713".to_string(),
        from_zone: "lan".to_string(),
        to_zone: "wan".to_string(),
        source_addresses: vec!["0.0.0.0/0".to_string()],
        pool_name: "pool-18713".to_string(),
        pool_addresses: vec![format!("{POOL_IP}/32")],
        port_low,
        port_high,
        ..crate::SourceNATRuleSnapshot::default()
    }])
}

fn udp_session_key(src_ip: Ipv4Addr, src_port: u16, dst_ip: Ipv4Addr, dst_port: u16) -> SessionKey {
    SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_UDP,
        src_ip: IpAddr::V4(src_ip),
        dst_ip: IpAddr::V4(dst_ip),
        src_port,
        dst_port,
        routing_domain: 0,
        discriminator: TunnelDiscriminator::None,
    }
}

/// #18713 (Item 1 — HA standby-refusal window, SNAT + NAT64):
/// Standby stamps a freed port when it processes delete-sync (`T + lag`), which
/// is later than the primary's free (`T`). When the primary lawfully reuses
/// that port at `T + 60s + eps` (still inside standby's `T + lag + 60s` local
/// quarantine window), standby synced imports MUST accept (NOT `Refused`),
/// supersede the stale local quarantine stamp, and retain the session intact
/// across failover. Genuine live-owner conflicts MUST still be refused.
#[test]
fn ha_standby_synced_import_accepts_inside_delete_sync_lag_window_18713() {
    let primary_rules = snat_rule_for_small_pool(30_000, 30_000);
    let standby_rules = snat_rule_for_small_pool(30_000, 30_000);
    let standby_ifaces = InterfaceNatAllocators::default();
    let domains = SyncedSourceNatDomains {
        source_nat_static: Some(false),
        static_externals: None,
        nptv6_externals: None,
    };

    let dst = Ipv4Addr::new(8, 8, 8, 8);
    let key_a = udp_session_key(Ipv4Addr::new(10, 0, 1, 1), 40_000, dst, 53);
    let flow_a = flow_to(PROTO_UDP, Ipv4Addr::new(10, 0, 1, 1), 40_000, dst, 53);
    let addrs = [POOL_IP];

    // Primary allocates Flow A on port 30000 at T0, syncs to standby.
    let ta = alloc_on(
        &primary_rules[0].pool_allocator,
        &addrs,
        flow_a,
        T0,
        NatHolder::Worker(0),
    )
    .expect("primary flow A mint");
    assert_eq!(ta.port, 30_000);
    let nat_a = NatDecision {
        rewrite_src: Some(ta.ip),
        rewrite_src_port: Some(ta.port),
        ..NatDecision::default()
    };
    assert!(reserve_synced_source_nat_allocation_untracked(
        &standby_ifaces,
        &standby_rules,
        &key_a,
        nat_a,
        false,
        Some(("lan", "wan")),
        T0,
        domains,
    ));
    assert!(reserve_synced_source_nat_allocation_for_worker(
        &standby_ifaces,
        &standby_rules,
        &key_a,
        nat_a,
        false,
        Some(("lan", "wan")),
        T0,
        0,
        domains,
    ));

    // Primary frees Flow A at T_free = T0 + 1s; delete-sync reaches standby
    // 5 seconds later at T_standby_free = T_free + 5s.
    let t_primary_free = T0 + SEC;
    let lag = 5 * SEC;
    let t_standby_free = t_primary_free + lag;
    assert!(primary_rules[0].pool_allocator.release_flow(
        flow_a,
        ta,
        t_primary_free,
        NatHolder::Worker(0),
    ));
    release_source_nat_allocation_for_worker(
        &standby_ifaces,
        &standby_rules,
        &key_a,
        nat_a,
        false,
        t_standby_free,
        0,
    );
    assert!(
        !standby_rules[0]
            .pool_allocator
            .debug_is_port_occupied(0, 30_000),
        "standby freed port after delete-sync"
    );

    // At T_reuse = t_primary_free + 60s + 1ms, primary's hold has elapsed ->
    // primary lawfully reuses port 30000 for Flow B (SAME remote 8.8.8.8:53!).
    let t_reuse = t_primary_free + QUARANTINE_NS + 1_000_000;
    assert!(
        t_reuse < t_standby_free + QUARANTINE_NS,
        "fixture: t_reuse must still sit inside standby's local quarantine window"
    );
    let key_b = udp_session_key(Ipv4Addr::new(10, 0, 1, 2), 40_001, dst, 53);
    let flow_b = flow_to(PROTO_UDP, Ipv4Addr::new(10, 0, 1, 2), 40_001, dst, 53);
    let tb = alloc_on(
        &primary_rules[0].pool_allocator,
        &addrs,
        flow_b,
        t_reuse,
        NatHolder::Worker(0),
    )
    .expect("primary must reuse port after its own 60s quarantine elapses");
    assert_eq!(tb.port, 30_000);
    let nat_b = NatDecision {
        rewrite_src: Some(tb.ip),
        rewrite_src_port: Some(tb.port),
        ..NatDecision::default()
    };

    // Standby local mint at t_reuse would STILL be quarantined (control)...
    assert!(
        alloc_on(
            &standby_rules[0].pool_allocator,
            &addrs,
            flow_b,
            t_reuse,
            NatHolder::Worker(0),
        )
        .is_err(),
        "fixture control: standby's own local quarantine is still active at t_reuse"
    );

    // ...yet standby SYNCED IMPORT MUST ACCEPT Flow B (coordinator + worker)!
    assert!(
        reserve_synced_source_nat_allocation_untracked(
            &standby_ifaces,
            &standby_rules,
            &key_b,
            nat_b,
            false,
            Some(("lan", "wan")),
            t_reuse,
            domains,
        ),
        "#18713: standby coordinator synced import must NOT refuse a primary-admitted port during delete-sync lag"
    );
    assert!(
        reserve_synced_source_nat_allocation_for_worker(
            &standby_ifaces,
            &standby_rules,
            &key_b,
            nat_b,
            false,
            Some(("lan", "wan")),
            t_reuse,
            0,
            domains,
        ),
        "#18713: standby worker synced import must accept Flow B inside local quarantine window"
    );
    assert!(
        standby_rules[0]
            .pool_allocator
            .debug_is_port_occupied(0, 30_000)
            && standby_rules[0].pool_allocator.live_flow_count() == 1,
        "#18713: standby must hold Flow B intact for failover"
    );

    // Post-failover on promoted standby: a new local flow cannot steal Flow B's
    // port, and a conflicting synced import for a DIFFERENT flow D while Flow B
    // is live MUST still be refused.
    let flow_c = flow_to(PROTO_UDP, Ipv4Addr::new(10, 0, 1, 3), 40_002, dst, 53);
    assert!(
        alloc_on(
            &standby_rules[0].pool_allocator,
            &addrs,
            flow_c,
            t_reuse + QUARANTINE_NS + SEC,
            NatHolder::Worker(0),
        )
        .is_err(),
        "post-failover local allocation must not collide with imported Flow B"
    );
    let key_d = udp_session_key(Ipv4Addr::new(10, 0, 1, 4), 40_003, dst, 53);
    assert!(
        !reserve_synced_source_nat_allocation_untracked(
            &standby_ifaces,
            &standby_rules,
            &key_d,
            nat_b,
            false,
            Some(("lan", "wan")),
            t_reuse + SEC,
            domains,
        ),
        "live-owner conflict must still be refused on synced import"
    );

    // NAT64 twin: synced NAT64 import inside standby's local quarantine window
    // must also succeed (and live conflict must still refuse).
    let prefix_bytes: [u8; 12] = [0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0];
    let nat64_pool = Ipv4Addr::new(198, 51, 100, 77);
    let dst_v4 = Ipv4Addr::new(8, 8, 4, 4);
    let dst_v6 = Ipv6Addr::from([0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, 8, 8, 4, 4]);
    let mut standby_nat64 = Nat64State::default();
    standby_nat64.prefixes.push(Nat64Prefix::for_test(
        prefix_bytes,
        vec![nat64_pool],
        PortAllocator::new(1, 30_050, 30_050),
    ));
    // Seed a locally quarantined port 30050 on standby's NAT64 allocator at t_standby_free.
    let n64_alloc = &standby_nat64.prefixes[0].port_allocator;
    let seed_flow = SourceNatFlowKey {
        protocol: PROTO_UDP,
        src_ip: IpAddr::V6("2001:db8:1::1".parse().unwrap()),
        dst_ip: IpAddr::V4(dst_v4),
        src_port: 41_000,
        dst_port: 53,
        routing_scope: 0,
    };
    let seed_t = TranslatedTuple {
        ip: IpAddr::V4(nat64_pool),
        port: 30_050,
    };
    assert!(n64_alloc.reserve_flow(seed_flow, seed_t, 0, false, T0, NatHolder::Worker(0)));
    assert!(n64_alloc.release_flow(seed_flow, seed_t, t_standby_free, NatHolder::Worker(0)));
    assert!(!n64_alloc.debug_is_port_occupied(0, 30_050));

    let n64_addrs = [nat64_pool];
    let n64_local_probe = SourceNatFlowKey {
        protocol: PROTO_UDP,
        src_ip: IpAddr::V6("2001:db8:1::99".parse().unwrap()),
        dst_ip: IpAddr::V4(dst_v4),
        src_port: 41_099,
        dst_port: 53,
        routing_scope: 0,
    };
    assert!(
        alloc_on(n64_alloc, &n64_addrs, n64_local_probe, t_reuse, NatHolder::Worker(0)).is_err(),
        "fixture control: standby NAT64 local quarantine is still active at t_reuse"
    );

    let n64_key_b = SessionKey {
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_UDP,
        src_ip: IpAddr::V6("2001:db8:1::2".parse().unwrap()),
        dst_ip: IpAddr::V6(dst_v6),
        src_port: 41_001,
        dst_port: 53,
        routing_domain: 0,
        discriminator: TunnelDiscriminator::None,
    };
    let n64_nat_b = NatDecision {
        rewrite_src: Some(IpAddr::V4(nat64_pool)),
        rewrite_dst: Some(IpAddr::V4(dst_v4)),
        rewrite_src_port: Some(30_050),
        nat64: true,
        ..NatDecision::default()
    };
    assert!(
        reserve_synced_nat64_allocation(&standby_nat64, &n64_key_b, n64_nat_b, false, t_reuse),
        "#18713: standby NAT64 coordinator synced import must bypass local quarantine"
    );
    assert!(
        reserve_synced_nat64_allocation_for_worker(
            &standby_nat64,
            &n64_key_b,
            n64_nat_b,
            false,
            t_reuse,
            0,
        ),
        "#18713: standby NAT64 worker synced import must bypass local quarantine"
    );
    assert!(n64_alloc.debug_is_port_occupied(0, 30_050));
    let n64_key_d = SessionKey {
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_UDP,
        src_ip: IpAddr::V6("2001:db8:1::4".parse().unwrap()),
        dst_ip: IpAddr::V6(dst_v6),
        src_port: 41_003,
        dst_port: 53,
        routing_domain: 0,
        discriminator: TunnelDiscriminator::None,
    };
    assert!(
        !reserve_synced_nat64_allocation(&standby_nat64, &n64_key_d, n64_nat_b, false, t_reuse + SEC),
        "#18713: live-owner conflict must still be refused on NAT64 synced import"
    );
    release_nat64_allocation_for_worker(&standby_nat64, &n64_key_b, n64_nat_b, false, t_reuse, 0);
}

/// #18713 (Item 2 — Protocol: TCP vs UDP/ICMP):
/// Non-persistent TCP frees MUST NOT be quarantined (immediately reusable even
/// to the same remote), while non-persistent UDP and ICMP frees MUST sit out
/// the 60 s hold for the same remote.
#[test]
fn small_pool_tcp_not_quarantined_while_udp_and_icmp_are_held_18713() {
    let addrs = [POOL_IP];
    let dst = Ipv4Addr::new(8, 8, 8, 8);

    // 1. TCP: immediate reuse at T0 (0 ns after release) to the SAME remote.
    let tcp_alloc = PortAllocator::new(1, 30_100, 30_100);
    let tcp_a = flow_to(PROTO_TCP, Ipv4Addr::new(10, 0, 1, 1), 40_000, dst, 443);
    let ta = alloc_on(&tcp_alloc, &addrs, tcp_a, T0, NatHolder::Untracked).expect("tcp A");
    assert_eq!(ta.port, 30_100);
    assert!(tcp_alloc.release_flow(tcp_a, ta, T0, NatHolder::Untracked));
    let tcp_b = flow_to(PROTO_TCP, Ipv4Addr::new(10, 0, 1, 2), 40_001, dst, 443);
    let tb = alloc_on(&tcp_alloc, &addrs, tcp_b, T0, NatHolder::Untracked)
        .expect("#18713: non-persistent TCP port must be immediately reusable without 60s hold");
    assert_eq!(tb.port, 30_100);

    // 2. UDP: held for full 60 s for the same remote, reusable at T0 + 60 s.
    let udp_alloc = PortAllocator::new(1, 30_101, 30_101);
    let udp_a = flow_to(PROTO_UDP, Ipv4Addr::new(10, 0, 1, 1), 40_000, dst, 53);
    let ua = alloc_on(&udp_alloc, &addrs, udp_a, T0, NatHolder::Untracked).expect("udp A");
    assert!(udp_alloc.release_flow(udp_a, ua, T0, NatHolder::Untracked));
    let udp_b = flow_to(PROTO_UDP, Ipv4Addr::new(10, 0, 1, 2), 40_001, dst, 53);
    assert!(
        alloc_on(&udp_alloc, &addrs, udp_b, T0, NatHolder::Untracked).is_err(),
        "UDP same-remote must be quarantined at T0"
    );
    assert!(
        alloc_on(
            &udp_alloc,
            &addrs,
            udp_b,
            T0 + QUARANTINE_NS - 1,
            NatHolder::Untracked,
        )
        .is_err(),
        "UDP same-remote must stay quarantined at T0 + 60s - 1ns"
    );
    let ub = alloc_on(
        &udp_alloc,
        &addrs,
        udp_b,
        T0 + QUARANTINE_NS,
        NatHolder::Untracked,
    )
    .expect("UDP same-remote must become reusable at T0 + 60s");
    assert_eq!(ub.port, 30_101);

    // 3. ICMP: held for full 60 s for the same remote, reusable at T0 + 60 s.
    let icmp_alloc = PortAllocator::new(1, 30_102, 30_102);
    let icmp_a = flow_to(PROTO_ICMP, Ipv4Addr::new(10, 0, 1, 1), 100, dst, 0);
    let ia = alloc_on(&icmp_alloc, &addrs, icmp_a, T0, NatHolder::Untracked).expect("icmp A");
    assert!(icmp_alloc.release_flow(icmp_a, ia, T0, NatHolder::Untracked));
    let icmp_b = flow_to(PROTO_ICMP, Ipv4Addr::new(10, 0, 1, 2), 101, dst, 0);
    assert!(
        alloc_on(
            &icmp_alloc,
            &addrs,
            icmp_b,
            T0 + QUARANTINE_NS - 1,
            NatHolder::Untracked,
        )
        .is_err(),
        "ICMP same-remote must stay quarantined for 60s"
    );
    let ib = alloc_on(
        &icmp_alloc,
        &addrs,
        icmp_b,
        T0 + QUARANTINE_NS,
        NatHolder::Untracked,
    )
    .expect("ICMP same-remote must become reusable at T0 + 60s");
    assert_eq!(ib.port, 30_102);
}

/// #18713 (Item 3 — Per-remote scope for endpoint-dependent PAT):
/// A freed non-persistent UDP port is quarantined ONLY against the SAME
/// `(protocol, dst_ip, dst_port)` remote; a different remote IP or port is
/// immediately reusable. Unpublished rollback or TCP churn on that port MUST
/// NOT wipe out an unexpired UDP remote hold, and a second published UDP
/// release to a distinct remote inside the first hold widens safely so neither
/// remote can misdeliver.
#[test]
fn small_pool_udp_per_remote_quarantine_and_cross_remote_reuse_18713() {
    let addrs = [POOL_IP];
    let r1_ip = Ipv4Addr::new(8, 8, 8, 8);
    let r2_ip = Ipv4Addr::new(1, 1, 1, 1);

    // 1. Same remote held; different remote IP and different remote port immediately reusable.
    let alloc = PortAllocator::new(1, 30_200, 30_200);
    let f_r1 = flow_to(PROTO_UDP, Ipv4Addr::new(10, 0, 1, 1), 40_000, r1_ip, 53);
    let t1 = alloc_on(&alloc, &addrs, f_r1, T0, NatHolder::Untracked).expect("R1 mint");
    assert!(alloc.release_flow(f_r1, t1, T0, NatHolder::Untracked));

    let f_r1_again = flow_to(PROTO_UDP, Ipv4Addr::new(10, 0, 1, 2), 40_001, r1_ip, 53);
    assert!(
        alloc_on(&alloc, &addrs, f_r1_again, T0 + SEC, NatHolder::Untracked).is_err(),
        "same remote (8.8.8.8:53) must be held for 60s"
    );

    // Different remote IP (1.1.1.1:53) succeeds immediately!
    let f_r2_ip = flow_to(PROTO_UDP, Ipv4Addr::new(10, 0, 1, 3), 40_002, r2_ip, 53);
    let t_r2 = alloc_on(&alloc, &addrs, f_r2_ip, T0 + SEC, NatHolder::Untracked)
        .expect("#18713: UDP to different remote IP must reuse port immediately");
    assert_eq!(t_r2.port, 30_200);

    // Rolling back the unpublished R2 flow must NOT erase R1's unexpired hold!
    assert!(alloc.rollback_flow(f_r2_ip, t_r2, T0 + SEC, NatHolder::Untracked));
    assert!(
        alloc_on(
            &alloc,
            &addrs,
            f_r1_again,
            T0 + 2 * SEC,
            NatHolder::Untracked,
        )
        .is_err(),
        "rollback of cross-remote R2 must preserve R1's unexpired 60s hold"
    );

    // Different remote port (8.8.8.8:5353) succeeds immediately!
    let f_r1_diff_port = flow_to(PROTO_UDP, Ipv4Addr::new(10, 0, 1, 4), 40_003, r1_ip, 5353);
    let t_dp = alloc_on(
        &alloc,
        &addrs,
        f_r1_diff_port,
        T0 + 2 * SEC,
        NatHolder::Untracked,
    )
    .expect("#18713: UDP to different remote port must reuse port immediately");
    assert_eq!(t_dp.port, 30_200);

    // 2. TCP churn on the same port must NOT wipe out an unexpired UDP remote hold.
    let alloc_tcp = PortAllocator::new(1, 30_201, 30_201);
    let u1 = flow_to(PROTO_UDP, Ipv4Addr::new(10, 0, 2, 1), 41_000, r1_ip, 53);
    let tu1 = alloc_on(&alloc_tcp, &addrs, u1, T0, NatHolder::Untracked).expect("u1");
    assert!(alloc_tcp.release_flow(u1, tu1, T0, NatHolder::Untracked));
    let tcp_churn = flow_to(PROTO_TCP, Ipv4Addr::new(10, 0, 2, 2), 41_001, r1_ip, 53);
    let t_tcp = alloc_on(&alloc_tcp, &addrs, tcp_churn, T0 + SEC, NatHolder::Untracked)
        .expect("#18713: TCP flow must not be blocked by UDP quarantine");
    assert_eq!(t_tcp.port, 30_201);
    assert!(alloc_tcp.release_flow(tcp_churn, t_tcp, T0 + 2 * SEC, NatHolder::Untracked));
    let u1_retry = flow_to(PROTO_UDP, Ipv4Addr::new(10, 0, 2, 3), 41_002, r1_ip, 53);
    assert!(
        alloc_on(&alloc_tcp, &addrs, u1_retry, T0 + 3 * SEC, NatHolder::Untracked).is_err(),
        "TCP churn must not erase unexpired UDP R1 quarantine"
    );
    let u2 = flow_to(PROTO_UDP, Ipv4Addr::new(10, 0, 2, 4), 41_003, r2_ip, 53);
    assert_eq!(
        alloc_on(&alloc_tcp, &addrs, u2, T0 + 3 * SEC, NatHolder::Untracked)
            .expect("UDP to different remote R2 must still succeed after TCP churn")
            .port,
        30_201
    );

    // 3. Second published UDP release to a distinct remote inside R1's unexpired
    // window widens safely so NEITHER R1 nor R2 can misdeliver, and expires cleanly.
    let alloc_multi = PortAllocator::new(1, 30_202, 30_202);
    let m1 = flow_to(PROTO_UDP, Ipv4Addr::new(10, 0, 3, 1), 42_000, r1_ip, 53);
    let tm1 = alloc_on(&alloc_multi, &addrs, m1, T0, NatHolder::Untracked).expect("m1");
    assert!(alloc_multi.release_flow(m1, tm1, T0, NatHolder::Untracked));
    let m2 = flow_to(PROTO_UDP, Ipv4Addr::new(10, 0, 3, 2), 42_001, r2_ip, 53);
    let tm2 = alloc_on(&alloc_multi, &addrs, m2, T0 + SEC, NatHolder::Untracked).expect("m2");
    assert!(alloc_multi.release_flow(m2, tm2, T0 + 2 * SEC, NatHolder::Untracked));
    assert!(
        alloc_on(
            &alloc_multi,
            &addrs,
            flow_to(PROTO_UDP, Ipv4Addr::new(10, 0, 3, 3), 42_002, r1_ip, 53),
            T0 + 3 * SEC,
            NatHolder::Untracked,
        )
        .is_err(),
        "widened quarantine must still protect R1"
    );
    assert!(
        alloc_on(
            &alloc_multi,
            &addrs,
            flow_to(PROTO_UDP, Ipv4Addr::new(10, 0, 3, 4), 42_003, r2_ip, 53),
            T0 + 3 * SEC,
            NatHolder::Untracked,
        )
        .is_err(),
        "widened quarantine must also protect R2"
    );
    assert_eq!(
        alloc_on(
            &alloc_multi,
            &addrs,
            flow_to(PROTO_UDP, Ipv4Addr::new(10, 0, 3, 5), 42_004, r1_ip, 53),
            T0 + 2 * SEC + QUARANTINE_NS,
            NatHolder::Untracked,
        )
        .expect("widened quarantine must expire cleanly after 60s")
        .port,
        30_202
    );
}

/// #18713 (Item 4 — Threshold: 256 per-address port range):
/// - Exactly 256 ports IS held (same remote UDP refused for 60 s; different
///   remote UDP immediately allowed; same remote allowed at 60 s).
/// - 257 ports is NOT held (same remote UDP immediately reusable at T0 with
///   zero ring tokens, zero heap bytes, zero recycle locks).
/// - Multi-address pool with narrow per-address range (`<= 256` per address,
///   even though total slots = 4 * 100 = 400 > 256) IS held on every address!
#[test]
fn small_pool_threshold_256_held_257_not_held_and_multi_addr_narrow_range_18713() {
    let single = [POOL_IP];
    let r1 = Ipv4Addr::new(8, 8, 8, 8);
    let r2 = Ipv4Addr::new(1, 1, 1, 1);

    // 1. Exactly 256 ports: HELD for same remote, immediate for different remote.
    let high_256 = 1024 + SMALL_MAX as u16 - 1;
    let alloc_256 = PortAllocator::new(1, 1024, high_256);
    let mut live_256 = Vec::with_capacity(SMALL_MAX as usize);
    for i in 0..SMALL_MAX {
        let f = flow_to(
            PROTO_UDP,
            Ipv4Addr::new(10, 1, (i / 256) as u8, (i % 256) as u8),
            40_000 + i as u16,
            r1,
            53,
        );
        let t = alloc_on(&alloc_256, &single, f, T0, NatHolder::Untracked).expect("fill 256");
        live_256.push((f, t));
    }
    for (f, t) in live_256.drain(..) {
        assert!(alloc_256.release_flow(f, t, T0, NatHolder::Untracked));
    }
    let probe_r1 = flow_to(PROTO_UDP, Ipv4Addr::new(10, 1, 9, 1), 50_000, r1, 53);
    assert!(
        alloc_on(
            &alloc_256,
            &single,
            probe_r1,
            T0 + QUARANTINE_NS - 1,
            NatHolder::Untracked,
        )
        .is_err(),
        "#18713: 256-port range must hold same-remote UDP for 60s"
    );
    let probe_r2 = flow_to(PROTO_UDP, Ipv4Addr::new(10, 1, 9, 2), 50_001, r2, 53);
    assert!(
        alloc_on(&alloc_256, &single, probe_r2, T0 + 1, NatHolder::Untracked).is_ok(),
        "#18713: 256-port range must allow different-remote UDP immediately"
    );
    assert!(
        alloc_on(
            &alloc_256,
            &single,
            probe_r1,
            T0 + QUARANTINE_NS,
            NatHolder::Untracked,
        )
        .is_ok(),
        "#18713: 256-port range must release same-remote UDP at T0 + 60s"
    );

    // 2. 257 ports: NOT held (immediate reuse for same remote, zero ring overhead).
    let count_257 = SMALL_MAX + 1;
    let high_257 = 1024 + count_257 as u16 - 1;
    let alloc_257 = PortAllocator::new(1, 1024, high_257);
    let mut live_257 = Vec::with_capacity(count_257 as usize);
    for i in 0..count_257 {
        let f = flow_to(
            PROTO_UDP,
            Ipv4Addr::new(10, 2, (i / 256) as u8, (i % 256) as u8),
            40_000 + i as u16,
            r1,
            53,
        );
        let t = alloc_on(&alloc_257, &single, f, T0, NatHolder::Untracked).expect("fill 257");
        live_257.push((f, t));
    }
    for (f, t) in live_257.drain(..) {
        assert!(alloc_257.release_flow(f, t, T0, NatHolder::Untracked));
    }
    assert_eq!(alloc_257.debug_recycle_ring_len(0), 0);
    assert_eq!(alloc_257.debug_recycle_ring_heap_bytes(0), 0);
    assert_eq!(alloc_257.debug_recycle_lock_acquisitions(0), 0);
    let immediate = alloc_on(
        &alloc_257,
        &single,
        flow_to(PROTO_UDP, Ipv4Addr::new(10, 2, 9, 1), 50_000, r1, 53),
        T0,
        NatHolder::Untracked,
    )
    .expect("#18713: 257-port range must NOT quarantine same-remote UDP");
    assert!((1024..=high_257).contains(&immediate.port));

    // 3. Multi-address pool with narrow per-address range: 4 addresses x 100 ports
    //    = 400 total slots (> 256), but per-address range = 100 <= 256 -> HELD!
    let multi_addrs = [
        Ipv4Addr::new(203, 0, 113, 21),
        Ipv4Addr::new(203, 0, 113, 22),
        Ipv4Addr::new(203, 0, 113, 23),
        Ipv4Addr::new(203, 0, 113, 24),
    ];
    let per_addr = 100u32;
    let total_slots = multi_addrs.len() as u32 * per_addr;
    assert!(total_slots > SMALL_MAX, "fixture: total slots > 256");
    let multi_alloc = PortAllocator::new(multi_addrs.len(), 2000, 2000 + per_addr as u16 - 1);
    let mut multi_live = Vec::with_capacity(total_slots as usize);
    for i in 0..total_slots {
        let f = flow_to(
            PROTO_UDP,
            Ipv4Addr::new(10, 3, (i / 256) as u8, (i % 256) as u8),
            40_000 + i as u16,
            r1,
            53,
        );
        let t = alloc_on(&multi_alloc, &multi_addrs, f, T0, NatHolder::Untracked)
            .expect("fill 4x100 multi-address pool");
        multi_live.push((f, t));
    }
    for (f, t) in multi_live.drain(..) {
        assert!(multi_alloc.release_flow(f, t, T0, NatHolder::Untracked));
    }
    let multi_probe_r1 = flow_to(PROTO_UDP, Ipv4Addr::new(10, 3, 9, 1), 50_000, r1, 53);
    assert!(
        alloc_on(
            &multi_alloc,
            &multi_addrs,
            multi_probe_r1,
            T0 + QUARANTINE_NS - 1,
            NatHolder::Untracked,
        )
        .is_err(),
        "#18713: multi-address pool with per-address range 100 (<= 256) must hold all 4 addresses for 60s"
    );
    let multi_probe_r2 = flow_to(PROTO_UDP, Ipv4Addr::new(10, 3, 9, 2), 50_001, r2, 53);
    assert!(
        alloc_on(
            &multi_alloc,
            &multi_addrs,
            multi_probe_r2,
            T0 + 1,
            NatHolder::Untracked,
        )
        .is_ok(),
        "#18713: multi-address narrow-range pool must allow different-remote UDP immediately"
    );
    assert!(
        alloc_on(
            &multi_alloc,
            &multi_addrs,
            multi_probe_r1,
            T0 + QUARANTINE_NS,
            NatHolder::Untracked,
        )
        .is_ok(),
        "#18713: multi-address narrow-range pool must release same-remote UDP at T0 + 60s"
    );
}

/// #18713 Fold Cycle 1 (UDP + ICMP cross-protocol widening):
/// Releasing UDP then reusing & releasing ICMP on the same small-pool port
/// widens the stored tag to `QUARANTINE_TAG_ANY (0)`. Both UDP and ICMP MUST
/// remain held for 60 s, while TCP allocations AND `#19313` TCP revalidation
/// MUST stay unblocked (and TCP release must not wipe the widened hold).
#[test]
fn small_pool_udp_icmp_widening_keeps_tcp_unblocked_18713() {
    let addrs = [POOL_IP];
    let r1 = Ipv4Addr::new(8, 8, 8, 8);
    let r2 = Ipv4Addr::new(1, 1, 1, 1);
    let alloc = PortAllocator::new(1, 30_300, 30_300);

    // 1. UDP release at T0 stamps UDP-R1.
    let udp_a = flow_to(PROTO_UDP, Ipv4Addr::new(10, 10, 0, 1), 40_000, r1, 53);
    let tu = alloc_on(&alloc, &addrs, udp_a, T0, NatHolder::Worker(0)).expect("udp A");
    assert_eq!(tu.port, 30_300);
    assert!(alloc.release_flow(udp_a, tu, T0, NatHolder::Worker(0)));

    // 2. ICMP reuse at T0 + 1s (different protocol -> allowed) and release at
    //    T0 + 2s widens the stored tag to QUARANTINE_TAG_ANY (0).
    let icmp_a = flow_to(PROTO_ICMP, Ipv4Addr::new(10, 10, 0, 2), 100, r1, 0);
    let ti = alloc_on(&alloc, &addrs, icmp_a, T0 + SEC, NatHolder::Worker(0))
        .expect("ICMP must reuse port immediately across protocol");
    assert_eq!(ti.port, 30_300);
    assert!(alloc.release_flow(icmp_a, ti, T0 + 2 * SEC, NatHolder::Worker(0)));

    // 3. Widened hold MUST block UDP (both r1 and r2) AND ICMP (both r1 and r2).
    let udp_r1 = flow_to(PROTO_UDP, Ipv4Addr::new(10, 10, 0, 3), 40_001, r1, 53);
    let udp_r2 = flow_to(PROTO_UDP, Ipv4Addr::new(10, 10, 0, 4), 40_002, r2, 53);
    let icmp_r1 = flow_to(PROTO_ICMP, Ipv4Addr::new(10, 10, 0, 5), 101, r1, 0);
    let icmp_r2 = flow_to(PROTO_ICMP, Ipv4Addr::new(10, 10, 0, 6), 102, r2, 0);
    for (label, f) in [
        ("udp r1", udp_r1),
        ("udp r2", udp_r2),
        ("icmp r1", icmp_r1),
        ("icmp r2", icmp_r2),
    ] {
        assert!(
            alloc_on(&alloc, &addrs, f, T0 + 3 * SEC, NatHolder::Worker(0)).is_err(),
            "widened QUARANTINE_TAG_ANY hold must block {label}"
        );
        assert!(
            !alloc
                .reserve_flow_for_revalidation(
                    f,
                    tu,
                    0,
                    false,
                    T0 + 3 * SEC,
                    NatHolder::Worker(0),
                    None,
                )
                .is_ok(),
            "widened QUARANTINE_TAG_ANY hold must block #19313 revalidation for {label}"
        );
    }

    // 4. TCP MUST stay 100% unblocked for both fresh allocation and #19313
    //    revalidation despite stored QUARANTINE_TAG_ANY (0) (fail-on-revert!).
    let tcp_a = flow_to(PROTO_TCP, Ipv4Addr::new(10, 10, 0, 7), 40_010, r1, 443);
    let tt = alloc_on(&alloc, &addrs, tcp_a, T0 + 3 * SEC, NatHolder::Worker(0))
        .expect("#18713: TCP allocation must bypass widened QUARANTINE_TAG_ANY");
    assert_eq!(tt.port, 30_300);
    assert!(alloc.release_flow(tcp_a, tt, T0 + 4 * SEC, NatHolder::Worker(0)));

    let tcp_reval = flow_to(PROTO_TCP, Ipv4Addr::new(10, 10, 0, 8), 40_011, r1, 443);
    assert!(
        alloc.check_flow_for_revalidation(tcp_reval, tt, 0, T0 + 4 * SEC, None),
        "#18713: TCP check_flow_for_revalidation must bypass widened QUARANTINE_TAG_ANY"
    );
    assert!(
        alloc
            .reserve_flow_for_revalidation(
                tcp_reval,
                tt,
                0,
                false,
                T0 + 4 * SEC,
                NatHolder::Worker(0),
                None,
            )
            .is_ok(),
        "#18713: TCP #19313 revalidation must bypass widened QUARANTINE_TAG_ANY"
    );
    assert!(alloc.release_flow(tcp_reval, tt, T0 + 5 * SEC, NatHolder::Worker(0)));

    // 5. TCP churn must NOT wipe the widened UDP/ICMP hold; expires at T0 + 2s + 60s.
    assert!(
        alloc_on(
            &alloc,
            &addrs,
            udp_r1,
            T0 + 2 * SEC + QUARANTINE_NS - 1,
            NatHolder::Worker(0),
        )
        .is_err(),
        "TCP churn must preserve widened UDP/ICMP hold until 60s elapses"
    );
    assert!(
        alloc_on(
            &alloc,
            &addrs,
            udp_r1,
            T0 + 2 * SEC + QUARANTINE_NS,
            NatHolder::Worker(0),
        )
        .is_ok(),
        "widened hold must expire cleanly at T0 + 2s + 60s"
    );
}

/// #18713 Fold Cycle 1 (Persistent-NAT `AnyRemote` stamping/querying + `#8121`
/// idle-lease import & rollback quarantine hygiene):
/// 1. Clearing/expiring a UDP persistent lease holds ALL UDP remotes (`r1` and
///    distinct `r2`) for 60 s while allowing TCP immediately; clearing/expiring
///    a TCP persistent lease allows immediate reuse.
/// 2. A new persistent UDP allocation targeting distinct `r2` is blocked by an
///    unexpired non-persistent UDP-to-`r1` hold until 60 s elapses.
/// 3. `#8121` TCP idle-lease import + rollback preserves an unexpired local
///    UDP-R1 hold; `#8121` UDP idle-lease import clears a matching local UDP-R1
///    hold (and its rollback leaves zero lingering quarantine).
#[test]
fn small_pool_persistent_nat_any_remote_and_idle_import_quarantine_18713() {
    let addrs = [POOL_IP];
    let r1 = Ipv4Addr::new(8, 8, 8, 8);
    let r2 = Ipv4Addr::new(1, 1, 1, 1);
    let lease_timeout = 10 * SEC;

    // 1a. Clearing an idle UDP persistent lease stamps UDP AnyRemote (blocks both r1 and r2, allows TCP).
    let alloc_p_udp = PortAllocator::new(1, 30_310, 30_310);
    let pu_flow = flow_to(PROTO_UDP, Ipv4Addr::new(10, 11, 0, 1), 41_000, r1, 53);
    let t_pu = alloc_p_udp
        .allocate_translation(
            pu_flow,
            PoolAddressFamily::V4(&addrs),
            0,
            false,
            true,
            PersistentNatPermit::AnyRemoteHost,
            lease_timeout,
            0,
            T0,
            NatHolder::Worker(0),
            0,
        )
        .expect("persistent UDP mint");
    assert_eq!(t_pu.port, 30_310);
    assert!(alloc_p_udp.release_flow(pu_flow, t_pu, T0 + SEC, NatHolder::Worker(0)));
    assert_eq!(alloc_p_udp.clear_persistent_leases(T0 + 2 * SEC), 1);

    let probe_udp_r1 = flow_to(PROTO_UDP, Ipv4Addr::new(10, 11, 0, 2), 41_001, r1, 53);
    let probe_udp_r2 = flow_to(PROTO_UDP, Ipv4Addr::new(10, 11, 0, 3), 41_002, r2, 53);
    assert!(
        alloc_on(&alloc_p_udp, &addrs, probe_udp_r1, T0 + 3 * SEC, NatHolder::Worker(0)).is_err(),
        "cleared UDP persistent lease must quarantine UDP to r1"
    );
    assert!(
        alloc_on(&alloc_p_udp, &addrs, probe_udp_r2, T0 + 3 * SEC, NatHolder::Worker(0)).is_err(),
        "cleared UDP persistent lease must quarantine UDP to distinct r2 (AnyRemote)"
    );
    let probe_tcp = flow_to(PROTO_TCP, Ipv4Addr::new(10, 11, 0, 4), 41_003, r1, 443);
    let t_tcp = alloc_on(&alloc_p_udp, &addrs, probe_tcp, T0 + 3 * SEC, NatHolder::Worker(0))
        .expect("cleared UDP persistent lease must allow TCP immediately");
    assert!(alloc_p_udp.release_flow(probe_tcp, t_tcp, T0 + 4 * SEC, NatHolder::Worker(0)));
    assert!(
        alloc_on(&alloc_p_udp, &addrs, probe_udp_r2, T0 + 5 * SEC, NatHolder::Worker(0)).is_err(),
        "TCP churn must preserve cleared UDP persistent lease AnyRemote hold"
    );
    assert!(
        alloc_on(
            &alloc_p_udp,
            &addrs,
            probe_udp_r2,
            T0 + 2 * SEC + QUARANTINE_NS,
            NatHolder::Worker(0),
        )
        .is_ok(),
        "UDP persistent lease AnyRemote hold must expire at clear + 60s"
    );

    // 1b. Clearing a TCP persistent lease stamps NO 60s quarantine.
    let alloc_p_tcp = PortAllocator::new(1, 30_311, 30_311);
    let pt_flow = flow_to(PROTO_TCP, Ipv4Addr::new(10, 11, 1, 1), 41_100, r1, 443);
    let t_pt = alloc_p_tcp
        .allocate_translation(
            pt_flow,
            PoolAddressFamily::V4(&addrs),
            0,
            false,
            true,
            PersistentNatPermit::AnyRemoteHost,
            lease_timeout,
            0,
            T0,
            NatHolder::Worker(0),
            0,
        )
        .expect("persistent TCP mint");
    assert!(alloc_p_tcp.release_flow(pt_flow, t_pt, T0 + SEC, NatHolder::Worker(0)));
    assert_eq!(alloc_p_tcp.clear_persistent_leases(T0 + 2 * SEC), 1);
    assert!(
        alloc_on(
            &alloc_p_tcp,
            &addrs,
            flow_to(PROTO_UDP, Ipv4Addr::new(10, 11, 1, 2), 41_101, r1, 53),
            T0 + 2 * SEC,
            NatHolder::Worker(0),
        )
        .is_ok(),
        "cleared TCP persistent lease must allow immediate reuse without 60s hold"
    );

    // 2. New persistent UDP allocation targeting distinct r2 MUST be blocked by
    //    an unexpired non-persistent UDP-to-r1 hold (persistent queries AnyRemote).
    let alloc_q = PortAllocator::new(1, 30_312, 30_312);
    let np_r1 = flow_to(PROTO_UDP, Ipv4Addr::new(10, 11, 2, 1), 41_200, r1, 53);
    let t_np = alloc_on(&alloc_q, &addrs, np_r1, T0, NatHolder::Worker(0)).expect("np r1");
    assert!(alloc_q.release_flow(np_r1, t_np, T0, NatHolder::Worker(0)));

    let pers_r2 = flow_to(PROTO_UDP, Ipv4Addr::new(10, 11, 2, 2), 41_201, r2, 53);
    assert!(
        alloc_q
            .allocate_translation(
                pers_r2,
                PoolAddressFamily::V4(&addrs),
                0,
                false,
                true,
                PersistentNatPermit::AnyRemoteHost,
                lease_timeout,
                0,
                T0 + QUARANTINE_NS - 1,
                NatHolder::Worker(0),
                0,
            )
            .is_err(),
        "#18713: persistent UDP allocation to distinct r2 must be blocked by unexpired UDP-to-r1 hold"
    );
    assert!(
        alloc_q
            .allocate_translation(
                pers_r2,
                PoolAddressFamily::V4(&addrs),
                0,
                false,
                true,
                PersistentNatPermit::AnyRemoteHost,
                lease_timeout,
                0,
                T0 + QUARANTINE_NS,
                NatHolder::Worker(0),
                0,
            )
            .is_ok(),
        "persistent UDP allocation to r2 must succeed once UDP-to-r1 60s hold expires"
    );

    // 3. #8121 idle-lease import & rollback quarantine hygiene.
    let alloc_idle = PortAllocator::new(1, 30_313, 30_313);
    let u_r1 = flow_to(PROTO_UDP, Ipv4Addr::new(10, 11, 3, 1), 41_300, r1, 53);
    let t_u = alloc_on(&alloc_idle, &addrs, u_r1, T0, NatHolder::Worker(0)).expect("u_r1");
    assert!(alloc_idle.release_flow(u_r1, t_u, T0, NatHolder::Worker(0)));

    let tcp_idle_rec = IdleLeaseRecord {
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 11, 3, 2)),
        src_port: 41_301,
        routing_scope: 0,
        egress_scope: 0,
        mint_from_zone: None,
        remote: None,
        permit_any_remote: true,
        permitted_remotes: Vec::new(),
        translated_ip: IpAddr::V4(POOL_IP),
        translated_port: 30_313,
        address_only: false,
        deterministic: false,
        deterministic_identity: None,
        remaining_ns: lease_timeout,
        timeout_ns: lease_timeout,
    };
    assert_eq!(
        alloc_idle.import_idle_lease_with_permit(&tcp_idle_rec, Some(0), lease_timeout, T0 + SEC, true),
        IdleLeaseImport::Installed
    );
    assert!(alloc_idle.rollback_idle_lease_import_at(&tcp_idle_rec, T0 + 2 * SEC));
    assert!(
        alloc_on(
            &alloc_idle,
            &addrs,
            flow_to(PROTO_UDP, Ipv4Addr::new(10, 11, 3, 3), 41_302, r1, 53),
            T0 + 3 * SEC,
            NatHolder::Worker(0),
        )
        .is_err(),
        "#18713: #8121 TCP idle-lease import + rollback must preserve unexpired UDP-R1 hold"
    );

    let udp_idle_rec = IdleLeaseRecord {
        protocol: PROTO_UDP,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 11, 3, 4)),
        src_port: 41_303,
        ..tcp_idle_rec
    };
    assert_eq!(
        alloc_idle.import_idle_lease_with_permit(
            &udp_idle_rec,
            Some(0),
            lease_timeout,
            T0 + 3 * SEC,
            true,
        ),
        IdleLeaseImport::Installed
    );
    assert!(alloc_idle.rollback_idle_lease_import_at(&udp_idle_rec, T0 + 4 * SEC));
    assert!(
        alloc_on(
            &alloc_idle,
            &addrs,
            flow_to(PROTO_UDP, Ipv4Addr::new(10, 11, 3, 5), 41_304, r1, 53),
            T0 + 4 * SEC,
            NatHolder::Worker(0),
        )
        .is_ok(),
        "#18713: matching UDP #8121 idle-lease import clears superseded UDP-R1 stamp"
    );
}

/// #18713 Fold Cycle 1 (Standby `ExemptSynced` scope-aware clear & non-matching
/// preservation — all three arms fail-on-revert):
/// 1. Matching synced UDP-R1 import clears the superseded local UDP-R1 stamp
///    (proved by unstamped retirement + local UDP-R1 alloc/revalidation inside
///    `t_standby_free + 60s`).
/// 2. Non-matching synced TCP import + close preserves an unexpired local
///    UDP-R1 hold across failover.
/// 3. Non-matching synced UDP-R2 import + close widens on R2 close to protect
///    BOTH R1 and R2 across failover.
#[test]
fn ha_standby_synced_import_scope_aware_quarantine_clear_and_preservation_18713() {
    let addrs = [POOL_IP];
    let r1 = Ipv4Addr::new(8, 8, 8, 8);
    let r2 = Ipv4Addr::new(1, 1, 1, 1);

    // 1. Matching synced UDP-R1 import clears superseded local UDP-R1 stamp.
    let alloc_clear = PortAllocator::new(1, 30_400, 30_400);
    let t_port = TranslatedTuple {
        ip: IpAddr::V4(POOL_IP),
        port: 30_400,
    };
    let u_r1_old = flow_to(PROTO_UDP, Ipv4Addr::new(10, 12, 0, 1), 42_000, r1, 53);
    let t_standby_free = T0 + 5 * SEC;
    assert!(alloc_clear.reserve_flow(u_r1_old, t_port, 0, false, T0, NatHolder::Worker(0)));
    assert!(alloc_clear.release_flow(u_r1_old, t_port, t_standby_free, NatHolder::Worker(0)));

    let t_reuse = T0 + QUARANTINE_NS + 1_000_000;
    assert!(t_reuse < t_standby_free + QUARANTINE_NS);
    let u_r1_synced = flow_to(PROTO_UDP, Ipv4Addr::new(10, 12, 0, 2), 42_001, r1, 53);
    assert!(alloc_clear.reserve_flow(
        u_r1_synced,
        t_port,
        0,
        false,
        t_reuse,
        NatHolder::Worker(0),
    ));
    // Retire unstamped (simulating rollback / generation teardown before release):
    // if the matching synced import cleared the superseded stamp, local Enforce
    // revalidation & allocation MUST succeed immediately inside `t_standby_free + 60s`.
    assert_eq!(
        alloc_clear.retire_worker_with_policy(
            0,
            t_reuse + 1_000_000,
            RetirePortQuarantine::SkipForGenerationTeardown,
        ),
        1
    );
    let u_r1_local = flow_to(PROTO_UDP, Ipv4Addr::new(10, 12, 0, 3), 42_002, r1, 53);
    assert!(
        alloc_clear
            .reserve_flow_for_revalidation(
                u_r1_local,
                t_port,
                0,
                false,
                t_reuse + 2_000_000,
                NatHolder::Worker(0),
                None,
            )
            .is_ok(),
        "#18713: matching synced UDP-R1 import must clear superseded local UDP-R1 stamp"
    );
    assert!(alloc_clear.rollback_flow(
        u_r1_local,
        t_port,
        t_reuse + 3_000_000,
        NatHolder::Worker(0),
    ));
    assert!(
        alloc_on(
            &alloc_clear,
            &addrs,
            u_r1_local,
            t_reuse + 4_000_000,
            NatHolder::Worker(0),
        )
        .is_ok(),
        "#18713: local allocation must succeed after matching synced import cleared superseded stamp"
    );

    // 2. Non-matching synced TCP import + close preserves unexpired local UDP-R1 hold.
    let alloc_tcp = PortAllocator::new(1, 30_401, 30_401);
    let t_port_tcp = TranslatedTuple {
        ip: IpAddr::V4(POOL_IP),
        port: 30_401,
    };
    let u_r1_seed = flow_to(PROTO_UDP, Ipv4Addr::new(10, 12, 1, 1), 42_100, r1, 53);
    assert!(alloc_tcp.reserve_flow(u_r1_seed, t_port_tcp, 0, false, T0, NatHolder::Worker(0)));
    assert!(alloc_tcp.release_flow(u_r1_seed, t_port_tcp, T0, NatHolder::Worker(0)));

    let synced_tcp = flow_to(PROTO_TCP, Ipv4Addr::new(10, 12, 1, 2), 42_101, r1, 443);
    assert!(alloc_tcp.reserve_flow(
        synced_tcp,
        t_port_tcp,
        0,
        false,
        T0 + SEC,
        NatHolder::Worker(0),
    ));
    assert!(alloc_tcp.release_flow(synced_tcp, t_port_tcp, T0 + 2 * SEC, NatHolder::Worker(0)));

    // Failover at T0 + 3s: local UDP-R1 MUST still be quarantined until T0 + 60s!
    let failover_r1 = flow_to(PROTO_UDP, Ipv4Addr::new(10, 12, 1, 3), 42_102, r1, 53);
    assert!(
        alloc_on(
            &alloc_tcp,
            &addrs,
            failover_r1,
            T0 + QUARANTINE_NS - 1,
            NatHolder::Worker(0),
        )
        .is_err(),
        "#18713: synced TCP import + close must preserve unexpired local UDP-R1 hold across failover"
    );
    assert!(
        alloc_on(
            &alloc_tcp,
            &addrs,
            failover_r1,
            T0 + QUARANTINE_NS,
            NatHolder::Worker(0),
        )
        .is_ok(),
        "preserved UDP-R1 hold must expire at T0 + 60s"
    );

    // 3. Non-matching synced UDP-R2 import + close widens on R2 close to protect BOTH R1 and R2.
    let alloc_widen = PortAllocator::new(1, 30_402, 30_402);
    let t_port_w = TranslatedTuple {
        ip: IpAddr::V4(POOL_IP),
        port: 30_402,
    };
    let seed_r1 = flow_to(PROTO_UDP, Ipv4Addr::new(10, 12, 2, 1), 42_200, r1, 53);
    assert!(alloc_widen.reserve_flow(seed_r1, t_port_w, 0, false, T0, NatHolder::Worker(0)));
    assert!(alloc_widen.release_flow(seed_r1, t_port_w, T0, NatHolder::Worker(0)));

    let synced_r2 = flow_to(PROTO_UDP, Ipv4Addr::new(10, 12, 2, 2), 42_201, r2, 53);
    assert!(alloc_widen.reserve_flow(
        synced_r2,
        t_port_w,
        0,
        false,
        T0 + SEC,
        NatHolder::Worker(0),
    ));
    assert!(alloc_widen.release_flow(synced_r2, t_port_w, T0 + 2 * SEC, NatHolder::Worker(0)));

    // Failover at T0 + 3s: BOTH R1 and R2 must be quarantined (widened to UDP AnyRemote),
    // while TCP remains immediately reusable!
    let post_r1 = flow_to(PROTO_UDP, Ipv4Addr::new(10, 12, 2, 3), 42_202, r1, 53);
    let post_r2 = flow_to(PROTO_UDP, Ipv4Addr::new(10, 12, 2, 4), 42_203, r2, 53);
    assert!(
        alloc_on(&alloc_widen, &addrs, post_r1, T0 + 3 * SEC, NatHolder::Worker(0)).is_err(),
        "#18713: synced UDP-R2 import + close must preserve R1 via widening across failover"
    );
    assert!(
        alloc_on(&alloc_widen, &addrs, post_r2, T0 + 3 * SEC, NatHolder::Worker(0)).is_err(),
        "#18713: synced UDP-R2 import + close must also protect R2 across failover"
    );
    let post_tcp = flow_to(PROTO_TCP, Ipv4Addr::new(10, 12, 2, 5), 42_204, r1, 443);
    let t_post_tcp = alloc_on(&alloc_widen, &addrs, post_tcp, T0 + 3 * SEC, NatHolder::Worker(0))
        .expect("TCP must stay unblocked after widened UDP failover hold");
    assert!(alloc_widen.release_flow(post_tcp, t_post_tcp, T0 + 4 * SEC, NatHolder::Worker(0)));
    assert!(
        alloc_on(
            &alloc_widen,
            &addrs,
            post_r1,
            T0 + 2 * SEC + QUARANTINE_NS,
            NatHolder::Worker(0),
        )
        .is_ok(),
        "widened failover hold must expire cleanly at R2 close + 60s"
    );
}

/// #18713 Fold Cycle 1 (Carry-link quarantine policy split):
/// Pin that:
/// 1. `#19314` `Strict` (`Enforce`) carry mint on `gen1` fails closed when
///    `gen2` has an unexpired same-remote UDP quarantine on the port (while TCP
///    succeeds without wiping `gen2`'s hold).
/// 2. `#19313` revalidation `(Enforce, BestEffort)` on `gen1` explicitly
///    forwards `ReserveQuarantinePolicy::Enforce` to `gen2`, so `gen2` refuses
///    the quarantined port instead of leaking `ExemptSynced` via `BestEffort`.
/// 3. Synced `BestEffort` (`ExemptSynced`) carry on `gen1` bypasses `gen2`'s
///    local quarantine and installs on both `gen1` and `gen2`.
#[test]
fn carry_link_quarantine_policy_split_strict_revalidation_and_best_effort_18713() {
    let addrs = [POOL_IP];
    let r1 = Ipv4Addr::new(8, 8, 8, 8);
    let mut index_map = FxHashMap::default();
    index_map.insert(0usize, 0usize);

    let gen1 = PortAllocator::new(1, 30_500, 30_500);
    let gen2 = PortAllocator::new(1, 30_500, 30_500);
    let _ = gen2.reseed_retained_from(&gen1, &index_map, T0);

    // Seed an unexpired local UDP-R1 hold ONLY on `gen2` at T0 + 1s.
    let seed_g2 = flow_to(PROTO_UDP, Ipv4Addr::new(10, 13, 0, 1), 43_000, r1, 53);
    let t_port = alloc_on(&gen2, &addrs, seed_g2, T0 + SEC, NatHolder::Worker(1)).expect("seed g2");
    assert_eq!(t_port.port, 30_500);
    assert!(gen2.release_flow(seed_g2, t_port, T0 + SEC, NatHolder::Worker(1)));

    // 1. Strict carry mint (`Enforce`) on `gen1` MUST fail closed because `gen2`
    //    holds UDP-R1 in quarantine.
    let mint_u = flow_to(PROTO_UDP, Ipv4Addr::new(10, 13, 0, 2), 43_001, r1, 53);
    assert!(
        alloc_on(&gen1, &addrs, mint_u, T0 + 2 * SEC, NatHolder::Worker(0)).is_err(),
        "#19314/#18713: Strict carry mint on gen1 must respect gen2's unexpired UDP-R1 hold"
    );
    assert!(!gen1.debug_is_port_occupied(0, 30_500));
    assert!(!gen2.debug_is_port_occupied(0, 30_500));

    // Contrast: TCP strict carry mint on `gen1` succeeds immediately and does
    // NOT wipe `gen2`'s UDP-R1 hold on release!
    let mint_tcp = flow_to(PROTO_TCP, Ipv4Addr::new(10, 13, 0, 3), 43_002, r1, 443);
    let t_tcp = alloc_on(&gen1, &addrs, mint_tcp, T0 + 2 * SEC, NatHolder::Worker(0))
        .expect("#18713: TCP strict carry mint must bypass gen2's UDP-R1 hold");
    assert!(gen2.debug_is_port_occupied(0, 30_500));
    assert!(gen1.release_flow(mint_tcp, t_tcp, T0 + 2 * SEC, NatHolder::Worker(0)));
    assert!(!gen2.debug_is_port_occupied(0, 30_500));

    // 2. #19313 revalidation `(Enforce, BestEffort)` on `gen1` MUST forward
    //    `Enforce` to `gen2` (fail-on-revert: deriving `ExemptSynced` from
    //    `BestEffort` would wrongly reserve `gen2` here!).
    let reval_u = flow_to(PROTO_UDP, Ipv4Addr::new(10, 13, 0, 4), 43_003, r1, 53);
    assert!(
        gen1.reserve_flow_for_revalidation(
            reval_u,
            t_port,
            0,
            false,
            T0 + 3 * SEC,
            NatHolder::Worker(0),
            None,
        )
        .is_ok(),
        "gen1 itself has no local hold, so gen1 accepts revalidation"
    );
    assert!(
        !gen2.debug_is_port_occupied(0, 30_500),
        "#18713: #19313 revalidation (Enforce, BestEffort) must NOT leak ExemptSynced into gen2"
    );
    assert!(gen1.rollback_flow(reval_u, t_port, T0 + 3 * SEC, NatHolder::Worker(0)));

    // 3. Synced import (`ExemptSynced`, `BestEffort`) on `gen1` MUST bypass
    //    `gen2`'s local quarantine and install on BOTH `gen1` and `gen2`.
    let synced_u = flow_to(PROTO_UDP, Ipv4Addr::new(10, 13, 0, 5), 43_004, r1, 53);
    assert!(
        gen1.reserve_flow(synced_u, t_port, 0, false, T0 + 4 * SEC, NatHolder::Worker(0)),
        "synced reserve on gen1 succeeds"
    );
    assert!(
        gen2.debug_is_port_occupied(0, 30_500)
            && gen2.debug_live_flow_translated(&synced_u) == Some(t_port),
        "#18713: synced (ExemptSynced, BestEffort) carry must bypass gen2's local quarantine"
    );
}
