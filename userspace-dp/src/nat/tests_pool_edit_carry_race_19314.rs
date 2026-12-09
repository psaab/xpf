//! #19314: live pool-edit carry race between `reseed_retained_from` (and its
//! rename / NAT64 / deterministic v6 twins) and asynchronous per-worker
//! `ForwardingState` adoption.
//!
//! Before the fix, `reseed_retained_from` / `reseed_retained_deterministic_v6_from`
//! snapshotted `prev.shared.flows.entries()` at one instant and dropped
//! `prev.lock_live()`, leaving workers on the previous `ForwardingState`
//! mutating the old `PortAllocator` `Arc` with no propagation to the new
//! allocator:
//!   - A window release on `prev` cleared that worker's holder bit ONLY in
//!     `prev`, permanently stranding a phantom holder bit and occupied port
//!     in `next`.
//!   - A window mint on `prev` landed ONLY in `prev`, leaving the surviving
//!     session unowned in `next` so a third flow on `next` could double-allocate
//!     the same `(pool_addr, port)`.
//!
//! FAIL-ON-REVERT: disabling live carry-target registration in
//! `reseed_retained_from` / `reseed_retained_deterministic_v6_from` (or
//! restoring the `prev.live_flow_count() == 0` skip in
//! `carry_renamed_pool_reservations`) reds every test below.

use super::allocator::{
    DeterministicV6, NatHolder, PoolAddressFamily, PortAllocator, TranslatedTuple,
};
use super::source::{
    PersistentNatPermit, SourceNatFailureReason, SourceNatFlowKey, SourceNatLookup,
};
use super::*;
use crate::ip_proto::{PROTO_GRE, PROTO_TCP, PROTO_UDP};
use crate::nat64::{
    release_nat64_allocation_for_worker, reserve_synced_nat64_allocation_for_worker, Nat64State,
};
use crate::session::SessionKey;
use crate::{NAT64RuleSnapshot, SourceNATRuleSnapshot};
use rustc_hash::{FxHashMap, FxHashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{mpsc, Arc, Barrier};
use std::time::Duration;

const A1: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 10);
const A2: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 11);
const A3: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 12);
const TIMEOUT_NS: u64 = 300 * 1_000_000_000;
const WATCHDOG_TIMEOUT: Duration = Duration::from_secs(10);

fn tcp_flow(src: &str, src_port: u16, dst: &str, dst_port: u16) -> SourceNatFlowKey {
    SourceNatFlowKey {
        protocol: PROTO_TCP,
        src_ip: src.parse().expect("src ip"),
        dst_ip: dst.parse().expect("dst ip"),
        src_port,
        dst_port,
        routing_scope: 0,
    }
}

fn gre_flow(src: &str, dst: &str) -> SourceNatFlowKey {
    SourceNatFlowKey {
        protocol: PROTO_GRE,
        src_ip: src.parse().expect("src ip"),
        dst_ip: dst.parse().expect("dst ip"),
        src_port: 0,
        dst_port: 0,
        routing_scope: 0,
    }
}

fn idx_map(pairs: &[(usize, usize)]) -> FxHashMap<usize, usize> {
    pairs.iter().copied().collect()
}

fn expect_matched(lookup: SourceNatLookup) -> NatDecision {
    match lookup {
        SourceNatLookup::Matched(d) => d,
        other => panic!("expected SourceNatLookup::Matched, got {other:?}"),
    }
}

fn pat_pool_snapshot(
    rule_name: &str,
    pool_name: &str,
    addrs: &[&str],
    port_low: u16,
    port_high: u16,
) -> SourceNATRuleSnapshot {
    SourceNATRuleSnapshot {
        name: rule_name.to_string(),
        from_zone: "lan".to_string(),
        to_zone: "wan".to_string(),
        source_addresses: vec!["10.0.0.0/16".to_string()],
        pool_name: pool_name.to_string(),
        pool_addresses: addrs.iter().map(|a| format!("{a}/32")).collect(),
        port_low,
        port_high,
        ..SourceNATRuleSnapshot::default()
    }
}

fn session_key_v4(src: &str, src_port: u16, dst: &str, dst_port: u16) -> SessionKey {
    SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: src.parse().expect("src ip"),
        dst_ip: dst.parse().expect("dst ip"),
        src_port,
        dst_port,
        routing_domain: 0,
        discriminator: Default::default(),
    }
}

fn session_key_v6(src: Ipv6Addr, src_port: u16, dst_v6: Ipv6Addr, dst_port: u16) -> SessionKey {
    SessionKey {
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V6(src),
        dst_ip: IpAddr::V6(dst_v6),
        src_port,
        dst_port,
        routing_domain: 0,
        discriminator: Default::default(),
    }
}

fn det_v6_params(host_count: u32) -> DeterministicV6 {
    DeterministicV6 {
        block_size: 32,
        blocks_per_ip: 2016,
        host_prefix_len: 32,
        host_base: "2001:db8::".parse::<Ipv6Addr>().unwrap().octets(),
        host_count,
    }
}

fn det_v6_flow(src: Ipv6Addr, src_port: u16, dst: Ipv4Addr) -> SourceNatFlowKey {
    SourceNatFlowKey {
        protocol: PROTO_TCP,
        src_ip: IpAddr::V6(src),
        dst_ip: IpAddr::V4(dst),
        src_port,
        dst_port: 443,
        routing_scope: 0,
    }
}

fn run_with_watchdog<F, T>(label: &str, f: F) -> T
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    let (tx, rx) = mpsc::channel();
    let handle = std::thread::spawn(move || {
        let out = f();
        let _ = tx.send(out);
    });
    match rx.recv_timeout(WATCHDOG_TIMEOUT) {
        Ok(val) => {
            handle.join().expect("worker thread must exit cleanly");
            val
        }
        Err(mpsc::RecvTimeoutError::Timeout) => {
            panic!("#19314 watchdog expired after {WATCHDOG_TIMEOUT:?} in {label}");
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            panic!("worker thread panicked in {label}");
        }
    }
}

/// Primary direct-allocator acceptance test (#19314):
/// `reseed_retained_from` gen-1 -> gen-2, then BEFORE switching to gen-2:
///   1. release carried flow F1 for Worker(0) on gen-1,
///   2. mint new flow F2 for Worker(0) on gen-1.
/// Then on gen-2:
///   - release F1 for Worker(1) -> assert F1 is completely freed (zero phantom
///     holder bit, port bit clear, port re-allocatable);
///   - assert F2 is fully owned in gen-2 (F3 on gen-2 cannot steal F2's port);
///   - release F2 for Worker(0) on gen-2 -> assert gen-2 drains to 0/0.
#[test]
fn reseed_retained_window_release_and_mint_zero_phantom_and_full_ownership_19314() {
    // 2-port single-address pool so any double-allocation or phantom leak is
    // immediately observable.
    let gen1 = PortAllocator::new(1, 20000, 20001);
    let pool1 = [A1];
    let f1 = tcp_flow("10.0.1.1", 41001, "8.8.8.8", 443);
    let t1 = gen1
        .allocate_translation(
            f1,
            PoolAddressFamily::V4(&pool1),
            0,
            false,
            false,
            PersistentNatPermit::AnyRemoteHost,
            0,
            0,
            1_000,
            NatHolder::Worker(0),
            0,
        )
        .expect("F1 mint on gen1");
    assert!(
        gen1.reserve_flow(f1, t1, 0, false, 1_000, NatHolder::Worker(1)),
        "Worker(1) replica joins F1 on gen1"
    );
    assert_eq!(gen1.holder_mask_for_flow(&f1), Some((1 << 0) | (1 << 1)));

    // Pool edit: expand [A1] -> [A1, A2] while Worker(0) is still on gen1.
    let gen2 = PortAllocator::new(2, 20000, 20001);
    let out = gen2.reseed_retained_from(&gen1, &idx_map(&[(0, 0)]), 2_000);
    assert_eq!(out.reseeded, 1);
    assert_eq!(gen2.holder_mask_for_flow(&f1), Some((1 << 0) | (1 << 1)));

    // --- WINDOW MUTATIONS ON GEN-1 (before Worker(0) adopts gen-2) ---
    // 1) Window release: Worker(0) closes F1 on gen-1.
    assert!(
        !gen1.release_flow(f1, t1, 3_000, NatHolder::Worker(0)),
        "Worker(1) still holds F1 on gen1"
    );
    // 2) Window mint: Worker(0) mints new flow F2 on gen-1.
    let f2 = tcp_flow("10.0.1.2", 41002, "8.8.8.8", 443);
    let t2 = gen1
        .allocate_translation(
            f2,
            PoolAddressFamily::V4(&pool1),
            0,
            false,
            false,
            PersistentNatPermit::AnyRemoteHost,
            0,
            0,
            3_500,
            NatHolder::Worker(0),
            0,
        )
        .expect("F2 window mint on gen1");
    assert_ne!(t2, t1, "F2 must get the other port in [20000..=20001]");

    // --- GEN-2 ADOPTION & VERIFICATION ---
    // Release F1's remaining holder (Worker(1)) on gen-2.
    assert!(
        gen2.release_flow(f1, t1, 4_000, NatHolder::Worker(1)),
        "#19314: Worker(0) already released F1 in the window, so Worker(1) \
         release on gen-2 must be the FINAL release (no phantom Worker(0) bit)"
    );
    assert_eq!(
        gen2.holder_mask_for_flow(&f1),
        None,
        "F1 must have zero phantom reservation in gen-2"
    );
    assert!(
        !gen2.debug_is_port_occupied(0, t1.port),
        "F1's port bit must be clear in gen-2"
    );

    // F2 minted during the window must be fully owned in gen-2.
    assert_eq!(
        gen2.debug_live_flow_translated(&f2),
        Some(t2),
        "#19314: window-minted F2 must be owned in gen-2"
    );
    assert_eq!(gen2.holder_mask_for_flow(&f2), Some(1 << 0));
    assert!(gen2.debug_is_port_occupied(0, t2.port));

    // A third flow F3 on gen-2's retained A1 must NOT steal F2's port — and
    // past quarantine (70s) it cleanly reclaims F1's freed port t1.port!
    let f3 = tcp_flow("10.0.1.3", 41003, "8.8.8.8", 443);
    let t3 = gen2
        .allocate_translation(
            f3,
            PoolAddressFamily::V4(&pool1),
            0,
            false,
            false,
            PersistentNatPermit::AnyRemoteHost,
            0,
            0,
            70_000_000_000,
            NatHolder::Worker(1),
            0,
        )
        .expect("F3 must reclaim F1's freed port without colliding with F2");
    assert_eq!(
        t3, t1,
        "F1's freed port must be re-allocatable and F2's port must stay protected"
    );
    assert_ne!(t3, t2, "F3 must never double-allocate F2's window-minted port");

    // Releasing F2 and F3 on gen-2 drains gen-2 completely to 0.
    assert!(gen2.release_flow(f2, t2, 71_000_000_000, NatHolder::Worker(0)));
    assert!(gen2.release_flow(f3, t3, 71_000_000_000, NatHolder::Worker(1)));
    assert_eq!(gen2.live_flow_count(), 0);
    assert_eq!(gen2.debug_occupied_count(), 0);
}

/// Rule-level SNAT pool edit test (`parse_source_nat_rules_with_previous`):
/// gen-1 -> gen-2 pool address edit with window release and window mint on
/// gen-1 rules before switching to gen-2 rules.
#[test]
fn snat_pool_edit_rules_window_release_and_mint_19314() {
    let iface_allocs = InterfaceNatAllocators::default();
    let scope = NatScopeCtx::default();
    let snap1 = pat_pool_snapshot("snat-r1", "p1", &["203.0.113.10"], 20000, 20001);
    let rules1 = parse_source_nat_rules(&[snap1]);

    // Mint F1 on gen-1 for Worker(0) and replicate to Worker(1).
    let mut counter = None;
    let d1 = expect_matched(match_source_nat_result_for_tuple(
        &iface_allocs,
        &rules1,
        &scope,
        "lan",
        "wan",
        "10.0.1.10".parse().unwrap(),
        "8.8.8.8".parse().unwrap(),
        Some(PROTO_TCP),
        42001,
        443,
        None,
        None,
        1_000,
        false,
        false,
        NatHolder::Worker(0),
        &mut counter,
    ));
    let k1 = session_key_v4("10.0.1.10", 42001, "8.8.8.8", 443);
    assert!(reserve_synced_source_nat_allocation_for_worker(
        &iface_allocs,
        &rules1,
        &k1,
        d1,
        false,
        Some(("lan", "wan")),
        1_000,
        1,
        SyncedSourceNatDomains::default(),
    ));

    // Edit pool [A1] -> [A1, A2] via `parse_source_nat_rules_with_previous`.
    let snap2 = pat_pool_snapshot(
        "snat-r1",
        "p1",
        &["203.0.113.10", "203.0.113.11"],
        20000,
        20001,
    );
    let nat_counters = NatCounterStore::default();
    let rules2 = parse_source_nat_rules_with_previous(&[snap2], Some(&rules1), &nat_counters, 2_000);
    assert!(!rules1[0].pool_allocator.same_allocator(&rules2[0].pool_allocator));

    // Window mutations on gen-1 rules: Worker(0) releases F1 and mints F2.
    release_source_nat_allocation_for_worker(&iface_allocs, &rules1, &k1, d1, false, 3_000, 0);
    let d2 = expect_matched(match_source_nat_result_for_tuple(
        &iface_allocs,
        &rules1,
        &scope,
        "lan",
        "wan",
        "10.0.1.20".parse().unwrap(),
        "8.8.8.8".parse().unwrap(),
        Some(PROTO_TCP),
        42002,
        443,
        None,
        None,
        3_500,
        false,
        false,
        NatHolder::Worker(0),
        &mut counter,
    ));
    let k2 = session_key_v4("10.0.1.20", 42002, "8.8.8.8", 443);
    assert_eq!(d2.rewrite_src, Some(IpAddr::V4(A1)));
    assert_ne!(d2.rewrite_src_port, d1.rewrite_src_port);

    // Switch to gen-2 rules: Worker(1) releases F1.
    release_source_nat_allocation_for_worker(&iface_allocs, &rules2, &k1, d1, false, 4_000, 1);
    assert_eq!(
        rules2[0].pool_allocator.live_flow_count(),
        1,
        "only window-minted F2 must remain in gen-2 (zero phantom F1)"
    );
    assert!(!rules2[0]
        .pool_allocator
        .debug_is_port_occupied(0, d1.rewrite_src_port.unwrap()));
    assert!(rules2[0]
        .pool_allocator
        .debug_is_port_occupied(0, d2.rewrite_src_port.unwrap()));

    // Allocate 3 more flows on gen-2 ([A1, A2] x 2 ports = 4 total ports, 1 held by F2)
    // past quarantine; none may ever receive F2's (A1, port2).
    let mut extra = Vec::new();
    for i in 0..3u16 {
        let src = format!("10.0.2.{}", i + 1);
        let d = expect_matched(match_source_nat_result_for_tuple(
            &iface_allocs,
            &rules2,
            &scope,
            "lan",
            "wan",
            src.parse().unwrap(),
            "8.8.8.8".parse().unwrap(),
            Some(PROTO_TCP),
            43000 + i,
            443,
            None,
            None,
            70_000_000_000,
            false,
            false,
            NatHolder::Worker(1),
            &mut counter,
        ));
        assert_ne!(
            (d.rewrite_src, d.rewrite_src_port),
            (d2.rewrite_src, d2.rewrite_src_port),
            "gen-2 must never double-allocate window-minted F2's tuple"
        );
        extra.push((session_key_v4(&src, 43000 + i, "8.8.8.8", 443), d));
    }

    // Release F2 and extras on gen-2 -> completely empty.
    release_source_nat_allocation_for_worker(&iface_allocs, &rules2, &k2, d2, false, 71_000_000_000, 0);
    for (k, d) in extra {
        release_source_nat_allocation_for_worker(
            &iface_allocs,
            &rules2,
            &k,
            d,
            false,
            71_000_000_000,
            1,
        );
    }
    assert_eq!(rules2[0].pool_allocator.live_flow_count(), 0);
    assert_eq!(rules2[0].pool_allocator.debug_occupied_count(), 0);
}

/// Pool rename (`carry_renamed_pool_reservations`):
///   (a) Rename of a pool holding carried F1: window release + window mint on
///       gen-1 propagate into the renamed gen-2 pool.
///   (b) Rename of an INITIALLY EMPTY pool (`prev.live_flow_count() == 0` at
///       rename time): window mint on gen-1 still propagates into gen-2.
#[test]
fn pool_rename_window_release_and_mint_including_initially_empty_19314() {
    let iface_allocs = InterfaceNatAllocators::default();
    let scope = NatScopeCtx::default();
    let mut counter = None;

    // (a) Non-empty rename: pool "old-pool" -> "new-pool".
    let rules1 = parse_source_nat_rules(&[pat_pool_snapshot(
        "r1",
        "old-pool",
        &["203.0.113.10"],
        20000,
        20001,
    )]);
    let d1 = expect_matched(match_source_nat_result_for_tuple(
        &iface_allocs,
        &rules1,
        &scope,
        "lan",
        "wan",
        "10.0.3.1".parse().unwrap(),
        "8.8.8.8".parse().unwrap(),
        Some(PROTO_TCP),
        44001,
        443,
        None,
        None,
        1_000,
        false,
        false,
        NatHolder::Worker(0),
        &mut counter,
    ));
    let k1 = session_key_v4("10.0.3.1", 44001, "8.8.8.8", 443);
    assert!(reserve_synced_source_nat_allocation_for_worker(
        &iface_allocs,
        &rules1,
        &k1,
        d1,
        false,
        Some(("lan", "wan")),
        1_000,
        1,
        SyncedSourceNatDomains::default(),
    ));

    let nat_counters = NatCounterStore::default();
    let rules2 = parse_source_nat_rules_with_previous(
        &[pat_pool_snapshot(
            "r1",
            "new-pool",
            &["203.0.113.10"],
            20000,
            20001,
        )],
        Some(&rules1),
        &nat_counters,
        2_000,
    );
    // Window release of F1 (Worker(0)) + window mint of F2 (Worker(0)) on gen-1.
    release_source_nat_allocation_for_worker(&iface_allocs, &rules1, &k1, d1, false, 3_000, 0);
    let d2 = expect_matched(match_source_nat_result_for_tuple(
        &iface_allocs,
        &rules1,
        &scope,
        "lan",
        "wan",
        "10.0.3.2".parse().unwrap(),
        "8.8.8.8".parse().unwrap(),
        Some(PROTO_TCP),
        44002,
        443,
        None,
        None,
        3_500,
        false,
        false,
        NatHolder::Worker(0),
        &mut counter,
    ));
    let k2 = session_key_v4("10.0.3.2", 44002, "8.8.8.8", 443);

    // Switch to gen-2: Worker(1) releases F1 -> F1 gone, F2 owned.
    release_source_nat_allocation_for_worker(&iface_allocs, &rules2, &k1, d1, false, 4_000, 1);
    assert_eq!(rules2[0].pool_allocator.live_flow_count(), 1);
    assert!(!rules2[0]
        .pool_allocator
        .debug_is_port_occupied(0, d1.rewrite_src_port.unwrap()));
    assert!(rules2[0]
        .pool_allocator
        .debug_is_port_occupied(0, d2.rewrite_src_port.unwrap()));

    release_source_nat_allocation_for_worker(&iface_allocs, &rules2, &k2, d2, false, 5_000, 0);
    assert_eq!(rules2[0].pool_allocator.live_flow_count(), 0);
    assert_eq!(rules2[0].pool_allocator.debug_occupied_count(), 0);

    // (b) Initially-empty rename: "empty-old" (0 live flows) -> "empty-new".
    let empty1 = parse_source_nat_rules(&[pat_pool_snapshot(
        "r2",
        "empty-old",
        &["203.0.113.11"],
        21000,
        21000, // 1-port pool: any missed carry immediately double-allocates!
    )]);
    assert_eq!(empty1[0].pool_allocator.live_flow_count(), 0);
    let empty2 = parse_source_nat_rules_with_previous(
        &[pat_pool_snapshot(
            "r2",
            "empty-new",
            &["203.0.113.11"],
            21000,
            21000,
        )],
        Some(&empty1),
        &nat_counters,
        6_000,
    );
    // Window mint on empty1 BEFORE Worker(0) adopts empty2.
    let d_win = expect_matched(match_source_nat_result_for_tuple(
        &iface_allocs,
        &empty1,
        &scope,
        "lan",
        "wan",
        "10.0.4.1".parse().unwrap(),
        "8.8.8.8".parse().unwrap(),
        Some(PROTO_TCP),
        45001,
        443,
        None,
        None,
        6_500,
        false,
        false,
        NatHolder::Worker(0),
        &mut counter,
    ));
    let k_win = session_key_v4("10.0.4.1", 45001, "8.8.8.8", 443);
    assert_eq!(
        empty2[0].pool_allocator.live_flow_count(),
        1,
        "#19314: window mint on an initially-empty renamed pool must propagate"
    );
    // Single-port pool: a second flow on empty2 must be refused, never double-allocated.
    let second = match_source_nat_result_for_tuple(
        &iface_allocs,
        &empty2,
        &scope,
        "lan",
        "wan",
        "10.0.4.2".parse().unwrap(),
        "8.8.8.8".parse().unwrap(),
        Some(PROTO_TCP),
        45002,
        443,
        None,
        None,
        7_000,
        false,
        false,
        NatHolder::Worker(1),
        &mut counter,
    );
    assert!(
        matches!(
            second,
            SourceNatLookup::Unavailable(ref f) if f.reason == SourceNatFailureReason::AllocatorExhausted
        ),
        "single-port renamed pool must not double-allocate window mint, got {second:?}"
    );
    release_source_nat_allocation_for_worker(&iface_allocs, &empty2, &k_win, d_win, false, 8_000, 0);
    assert_eq!(empty2[0].pool_allocator.live_flow_count(), 0);
    assert_eq!(empty2[0].pool_allocator.debug_occupied_count(), 0);
}

/// Deterministic v6 (`reseed_retained_deterministic_v6_from`) window release,
/// window mint, and window EIM BIB join across pool-length expansion.
#[test]
fn deterministic_v6_reseed_window_release_and_mint_19314() {
    let sub: Ipv6Addr = "2001:db8:0:5::".parse().unwrap();
    let dst1 = Ipv4Addr::new(8, 8, 8, 8);
    let dst2 = Ipv4Addr::new(9, 9, 9, 9);
    let p1 = det_v6_params(2016);
    let p2 = det_v6_params(4032);

    let gen1 = PortAllocator::new(1, 1024, 65535);
    let f1 = det_v6_flow(sub, 40001, dst1);
    let t1 = gen1
        .allocate_deterministic_v6_at(f1, &[A1], p1, sub, 1_000, NatHolder::Worker(0))
        .expect("F1 det v6 mint");
    let bib1 = f1.persistent_source_key(PersistentNatPermit::AnyRemoteHost);
    let mut snap = None;
    assert!(gen1.reserve_flow_maybe_persistent_with_identity(
        f1,
        t1,
        0,
        true,
        Some(DeterministicPortedIdentity::V6(p1)),
        1_000,
        NatHolder::Worker(1),
        Some((bib1, super::allocator::DETERMINISTIC_NAT64_BIB_TIMEOUT_NS)),
        false,
        &mut snap,
    ));

    // Expand [A1] -> [A1, A2].
    let gen2 = PortAllocator::new(2, 1024, 65535);
    let out = gen2.reseed_retained_deterministic_v6_from(
        &gen1,
        &idx_map(&[(0, 0)]),
        &[A1, A2],
        p2,
        2_000,
    );
    assert_eq!(out.reseeded, 1);
    assert_eq!(out.reseeded_deterministic, 1);

    // Window mutations on gen-1:
    // 1) Worker(0) releases F1 on gen-1.
    assert!(!gen1.release_flow(f1, t1, 3_000, NatHolder::Worker(0)));
    // 2) Worker(0) mints new deterministic v6 flow F2 on gen-1.
    let f2 = det_v6_flow(sub, 40002, dst1);
    let t2 = gen1
        .allocate_deterministic_v6_at(f2, &[A1], p1, sub, 3_500, NatHolder::Worker(0))
        .expect("F2 window det v6 mint");
    assert_ne!(t2, t1);
    // 3) Same-socket flow F2_eim to dst2 joins F2's BIB in the window!
    let f2_eim = det_v6_flow(sub, 40002, dst2);
    let t2_eim = gen1
        .allocate_deterministic_v6_at(f2_eim, &[A1], p1, sub, 3_600, NatHolder::Worker(0))
        .expect("F2 EIM window BIB join");
    assert_eq!(t2_eim, t2);

    // Switch to gen-2: Worker(1) releases F1.
    assert!(
        gen2.release_flow(f1, t1, 4_000, NatHolder::Worker(1)),
        "#19314: F1 must finalize on gen-2 with no phantom Worker(0) bit"
    );
    assert_eq!(gen2.holder_mask_for_flow(&f1), None);

    // Verify F2 + F2_eim are both owned in gen-2 with NEW identity p2 and active_flows == 2.
    assert_eq!(gen2.debug_live_flow_translated(&f2), Some(t2));
    assert_eq!(gen2.debug_live_flow_translated(&f2_eim), Some(t2));
    let lease2 = gen2
        .debug_persistent_lease_for_flow(&f2, PersistentNatPermit::AnyRemoteHost)
        .expect("carried window BIB lease in gen-2");
    assert_eq!(lease2.active_flows, 2);
    assert_eq!(
        lease2.deterministic_identity,
        Some(DeterministicPortedIdentity::V6(p2))
    );

    // New flow F3 on gen-2 must NOT steal F2's port.
    let f3 = det_v6_flow(sub, 40003, dst1);
    let t3 = gen2
        .allocate_deterministic_v6_at(f3, &[A1, A2], p2, sub, 4_500, NatHolder::Worker(1))
        .expect("F3 on gen-2");
    assert_ne!(t3, t2);

    // Clean teardown on gen-2.
    assert!(gen2.release_flow(f2, t2, 5_000, NatHolder::Worker(0)));
    assert!(gen2.release_flow(f2_eim, t2, 5_000, NatHolder::Worker(0)));
    assert!(gen2.release_flow(f3, t3, 5_000, NatHolder::Worker(1)));
    assert_eq!(gen2.live_flow_count(), 0);
}

/// NAT64 (`Nat64State::from_snapshots_with_previous`) window release and mint
/// for both round-robin and deterministic v6 NAT64 pool edits.
#[test]
fn nat64_pool_edit_window_release_and_mint_19314() {
    let dst_v4 = Ipv4Addr::new(8, 8, 8, 8);
    let dst_v6: Ipv6Addr = "64:ff9b::8.8.8.8".parse().unwrap();
    let c1: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let c2: Ipv6Addr = "2001:db8::2".parse().unwrap();
    let c3: Ipv6Addr = "2001:db8::3".parse().unwrap();

    let snap1 = NAT64RuleSnapshot {
        name: "nat64-rr".to_string(),
        prefix: "64:ff9b::/96".to_string(),
        pool_addresses: vec!["203.0.113.10".to_string()],
        port_low: 22000,
        port_high: 22001,
        ..Default::default()
    };
    let state1 = Nat64State::from_snapshots(&[snap1.clone()]);
    let k1 = session_key_v6(c1, 50001, dst_v6, 443);
    let (ip1, p1) = state1
        .allocate_source_for_worker(0, &k1, dst_v4, 1_000, 0, &[], None)
        .expect("F1 on nat64 gen1");
    let nat1 = NatDecision {
        rewrite_src: Some(IpAddr::V4(ip1)),
        rewrite_src_port: Some(p1),
        rewrite_dst: Some(IpAddr::V4(dst_v4)),
        nat64: true,
        ..NatDecision::default()
    };
    assert!(reserve_synced_nat64_allocation_for_worker(
        &state1, &k1, nat1, false, 1_000, 1
    ));

    // Pool edit: expand [A1] -> [A1, A2].
    let mut snap2 = snap1;
    snap2.pool_addresses = vec!["203.0.113.10".to_string(), "203.0.113.11".to_string()];
    let state2 = Nat64State::from_snapshots_with_previous(&[snap2], Some(&state1), 2, 2_000);
    assert!(
        !state1.prefixes[0]
            .port_allocator
            .same_allocator(&state2.prefixes[0].port_allocator)
    );

    // Window mutations on state1: Worker(0) releases F1 and mints F2.
    release_nat64_allocation_for_worker(&state1, &k1, nat1, false, 3_000, 0);
    let k2 = session_key_v6(c2, 50002, dst_v6, 443);
    let (ip2, p2) = state1
        .allocate_source_for_worker(0, &k2, dst_v4, 3_500, 0, &[], None)
        .expect("F2 window mint on nat64 gen1");
    let nat2 = NatDecision {
        rewrite_src: Some(IpAddr::V4(ip2)),
        rewrite_src_port: Some(p2),
        rewrite_dst: Some(IpAddr::V4(dst_v4)),
        nat64: true,
        ..NatDecision::default()
    };

    // Switch to state2: Worker(1) releases F1.
    // NAT64 round-robin allocations use RFC 6146 persistent BIB leases (300s idle
    // timeout), so finalizing F1 drops `live_flow_count` to 1 (only F2) and lets
    // idle-lease GC reclaim p1 past TIMEOUT_NS. A phantom Worker(0) bit would
    // strand F1 as active forever so GC could never reclaim p1!
    release_nat64_allocation_for_worker(&state2, &k1, nat1, false, 4_000, 1);
    assert_eq!(state2.prefixes[0].port_allocator.live_flow_count(), 1);
    let _ = state2.prefixes[0]
        .port_allocator
        .debug_gc_expired_chunked(4_000 + TIMEOUT_NS + 1, 64);
    assert!(!state2.prefixes[0].port_allocator.debug_is_port_occupied(0, p1));
    assert!(state2.prefixes[0].port_allocator.debug_is_port_occupied(0, p2));

    // Mint F3 on state2 -> must not steal F2's (ip2, p2).
    let t_f3 = 4_000 + TIMEOUT_NS + 70_000_000_000;
    let k3 = session_key_v6(c3, 50003, dst_v6, 443);
    let (ip3, p3) = state2
        .allocate_source_for_worker(0, &k3, dst_v4, t_f3, 1, &[], None)
        .expect("F3 on nat64 gen2");
    assert_ne!((ip3, p3), (ip2, p2));
    let nat3 = NatDecision {
        rewrite_src: Some(IpAddr::V4(ip3)),
        rewrite_src_port: Some(p3),
        rewrite_dst: Some(IpAddr::V4(dst_v4)),
        nat64: true,
        ..NatDecision::default()
    };

    // Clean teardown on state2 + idle BIB expiry GC drains to 0/0.
    let t_rel = t_f3 + 1_000;
    release_nat64_allocation_for_worker(&state2, &k2, nat2, false, t_rel, 0);
    release_nat64_allocation_for_worker(&state2, &k3, nat3, false, t_rel, 1);
    assert_eq!(state2.prefixes[0].port_allocator.live_flow_count(), 0);
    let _ = state2.prefixes[0]
        .port_allocator
        .debug_gc_expired_chunked(t_rel + TIMEOUT_NS + 1, 64);
    assert_eq!(state2.prefixes[0].port_allocator.debug_occupied_count(), 0);

    // --- (b) Deterministic v6 NAT64 pool edit ---
    let sub1: Ipv6Addr = "2001:db8:100::1".parse().unwrap();
    let det_snap1 = NAT64RuleSnapshot {
        name: "nat64-det-v6".to_string(),
        prefix: "64:ff9b::/96".to_string(),
        pool_addresses: vec!["203.0.113.10".to_string()],
        port_low: 22000,
        port_high: 22007,
        deterministic_host_base_v6: "2001:db8:100::".to_string(),
        deterministic_host_prefix_len: 64,
        deterministic_block_size: 4,
        deterministic_blocks_per_ip: 2,
        ..Default::default()
    };
    let det_state1 = Nat64State::from_snapshots(&[det_snap1.clone()]);
    assert!(det_state1.prefixes[0].deterministic_v6.is_some());
    let dk1 = session_key_v6(sub1, 51001, dst_v6, 443);
    let (dip1, dp1) = det_state1
        .allocate_source_for_worker(0, &dk1, dst_v4, 1_000, 0, &[], None)
        .expect("det F1 on nat64 gen1");
    let dnat1 = NatDecision {
        rewrite_src: Some(IpAddr::V4(dip1)),
        rewrite_src_port: Some(dp1),
        rewrite_dst: Some(IpAddr::V4(dst_v4)),
        nat64: true,
        ..NatDecision::default()
    };
    assert!(reserve_synced_nat64_allocation_for_worker(
        &det_state1,
        &dk1,
        dnat1,
        false,
        1_000,
        1
    ));

    // Pool edit: expand [A1] -> [A1, A2].
    let mut det_snap2 = det_snap1;
    det_snap2.pool_addresses = vec!["203.0.113.10".to_string(), "203.0.113.11".to_string()];
    let det_state2 =
        Nat64State::from_snapshots_with_previous(&[det_snap2], Some(&det_state1), 2, 2_000);
    assert!(
        !det_state1.prefixes[0]
            .port_allocator
            .same_allocator(&det_state2.prefixes[0].port_allocator)
    );

    // Window mutations on det_state1: Worker(0) releases F1 and mints F2.
    release_nat64_allocation_for_worker(&det_state1, &dk1, dnat1, false, 3_000, 0);
    let dk2 = session_key_v6(sub1, 51002, dst_v6, 443);
    let (dip2, dp2) = det_state1
        .allocate_source_for_worker(0, &dk2, dst_v4, 3_500, 0, &[], None)
        .expect("det F2 window mint on nat64 gen1");
    let dnat2 = NatDecision {
        rewrite_src: Some(IpAddr::V4(dip2)),
        rewrite_src_port: Some(dp2),
        rewrite_dst: Some(IpAddr::V4(dst_v4)),
        nat64: true,
        ..NatDecision::default()
    };

    // Switch to det_state2: Worker(1) releases F1 -> zero phantom holder bit,
    // F1's idle BIB expires on GC while F2 remains owned and unstealable by F3.
    release_nat64_allocation_for_worker(&det_state2, &dk1, dnat1, false, 4_000, 1);
    assert_eq!(det_state2.prefixes[0].port_allocator.live_flow_count(), 1);
    let _ = det_state2.prefixes[0]
        .port_allocator
        .debug_gc_expired_chunked(4_000 + TIMEOUT_NS + 1, 64);
    assert!(!det_state2.prefixes[0].port_allocator.debug_is_port_occupied(0, dp1));
    assert!(det_state2.prefixes[0].port_allocator.debug_is_port_occupied(0, dp2));

    let dt_f3 = 4_000 + TIMEOUT_NS + 70_000_000_000;
    let dk3 = session_key_v6(sub1, 51003, dst_v6, 443);
    let (dip3, dp3) = det_state2
        .allocate_source_for_worker(0, &dk3, dst_v4, dt_f3, 1, &[], None)
        .expect("det F3 on nat64 gen2");
    assert_ne!((dip3, dp3), (dip2, dp2));
    let dnat3 = NatDecision {
        rewrite_src: Some(IpAddr::V4(dip3)),
        rewrite_src_port: Some(dp3),
        rewrite_dst: Some(IpAddr::V4(dst_v4)),
        nat64: true,
        ..NatDecision::default()
    };

    let dt_rel = dt_f3 + 1_000;
    release_nat64_allocation_for_worker(&det_state2, &dk2, dnat2, false, dt_rel, 0);
    release_nat64_allocation_for_worker(&det_state2, &dk3, dnat3, false, dt_rel, 1);
    assert_eq!(det_state2.prefixes[0].port_allocator.live_flow_count(), 0);
    let _ = det_state2.prefixes[0]
        .port_allocator
        .debug_gc_expired_chunked(dt_rel + TIMEOUT_NS + 1, 64);
    assert_eq!(det_state2.prefixes[0].port_allocator.debug_occupied_count(), 0);
}

/// Address-only (`port no-translation`), persistent PAT, and address-only
/// persistent window release + window mint across pool edits.
#[test]
fn address_only_and_persistent_nat_window_release_and_mint_19314() {
    // --- (a) Address-only (port no-translation / GRE) ---
    let ao1 = PortAllocator::new(1, 0, 0);
    let f1 = gre_flow("10.0.10.1", "8.8.8.8");
    let f2 = gre_flow("10.0.10.2", "9.9.9.9");
    let f2_collider = gre_flow("10.0.10.99", "9.9.9.9");
    let t1 = ao1
        .reserve_address_only_roundrobin(
            f1,
            PoolAddressFamily::V4(&[A1]),
            0,
            0,
            false,
            NatHolder::Worker(0),
        )
        .expect("ao F1");
    assert!(ao1
        .reserve_address_only(f1, t1.ip, 0, NatHolder::Worker(1))
        .is_ok());

    let ao2 = PortAllocator::new(2, 0, 0);
    let out = ao2.reseed_retained_from(&ao1, &idx_map(&[(0, 0)]), 2_000);
    assert_eq!(out.reseeded, 1);

    // Window release of F1 (Worker(0)) and window mint of F2 (Worker(0)) on ao1.
    assert!(!ao1.release_flow(f1, t1, 3_000, NatHolder::Worker(0)));
    let t2 = ao1
        .reserve_address_only_roundrobin(
            f2,
            PoolAddressFamily::V4(&[A1]),
            0,
            0,
            false,
            NatHolder::Worker(0),
        )
        .expect("ao F2 window mint");

    // On ao2: Worker(1) releases F1 -> F1 token completely cleared!
    assert!(ao2.release_flow(f1, t1, 4_000, NatHolder::Worker(1)));
    // F2's #5269 reverse-identity guard must be live in ao2, refusing collider on A1.
    assert!(
        ao2.reserve_address_only(f2_collider, IpAddr::V4(A1), 0, NatHolder::Worker(1))
            .is_err(),
        "#19314: window-minted address-only flow F2 must guard its reverse identity in gen-2"
    );
    // And F1's freed reverse identity is re-usable on A1 in ao2.
    let f1_repl = gre_flow("10.0.10.50", "8.8.8.8");
    assert!(ao2
        .reserve_address_only(f1_repl, IpAddr::V4(A1), 0, NatHolder::Worker(1))
        .is_ok());
    assert!(ao2.release_flow(f2, t2, 5_000, NatHolder::Worker(0)));
    assert!(ao2.release_flow(
        f1_repl,
        TranslatedTuple {
            ip: IpAddr::V4(A1),
            port: 0,
        },
        5_000,
        NatHolder::Worker(1)
    ));
    assert_eq!(ao2.live_flow_count(), 0);
    assert!(ao2.debug_address_only_owners().is_empty());

    // --- (b) Persistent PAT: carried lease + window sibling join + window release ---
    let p1 = PortAllocator::new(1, 23000, 23005);
    let pf1 = tcp_flow("10.0.20.1", 51001, "8.8.8.8", 443);
    let pf2 = tcp_flow("10.0.20.1", 51001, "9.9.9.9", 53); // same source -> joins lease
    let pt1 = p1
        .allocate_translation(
            pf1,
            PoolAddressFamily::V4(&[A1]),
            0,
            false,
            true,
            PersistentNatPermit::AnyRemoteHost,
            0,
            TIMEOUT_NS,
            1_000,
            NatHolder::Worker(0),
            0,
        )
        .expect("persistent pf1");
    let pkey = pf1.persistent_source_key(PersistentNatPermit::AnyRemoteHost);
    let mut prev_snap = None;
    assert!(p1.reserve_flow_maybe_persistent(
        pf1,
        pt1,
        0,
        false,
        1_000,
        NatHolder::Worker(1),
        Some((pkey, TIMEOUT_NS)),
        false,
        &mut prev_snap,
    ));

    let p2 = PortAllocator::new(2, 23000, 23005);
    let pout = p2.reseed_retained_from(&p1, &idx_map(&[(0, 0)]), 2_000);
    assert_eq!(pout.reseeded, 1);

    // Window on p1: Worker(0) releases pf1, and Worker(0) mints persistent sibling pf2!
    assert!(!p1.release_flow(pf1, pt1, 3_000, NatHolder::Worker(0)));
    let pt2 = p1
        .allocate_translation(
            pf2,
            PoolAddressFamily::V4(&[A1]),
            0,
            false,
            true,
            PersistentNatPermit::AnyRemoteHost,
            0,
            TIMEOUT_NS,
            3_500,
            NatHolder::Worker(0),
            0,
        )
        .expect("persistent sibling pf2 window mint");
    assert_eq!(pt2, pt1, "persistent sibling must share lease tuple");

    // On p2: Worker(1) releases pf1 -> pf1 is gone, pf2 still holds lease (active_flows == 1)!
    assert!(p2.release_flow(pf1, pt1, 4_000, NatHolder::Worker(1)));
    assert_eq!(p2.live_flow_count(), 1);
    assert_eq!(p2.debug_live().persistent_by_source[&pkey].active_flows, 1);
    // Release pf2 on p2 -> active_flows drops to 0 and GC reclaims past timeout!
    assert!(p2.release_flow(pf2, pt2, 5_000, NatHolder::Worker(0)));
    assert_eq!(p2.live_flow_count(), 0);
    assert_eq!(p2.debug_live().persistent_by_source[&pkey].active_flows, 0);
    let _ = p2.debug_gc_expired_chunked(5_000 + TIMEOUT_NS + 1, 64);
    assert_eq!(p2.debug_occupied_count(), 0);
    assert!(p2.debug_live().persistent_by_source.is_empty());

    // --- (c) Address-only persistent lease carry + window release & mint ---
    let aop1 = PortAllocator::new(1, 0, 0);
    let af1 = gre_flow("10.0.30.1", "8.8.8.8");
    let af2 = gre_flow("10.0.30.1", "9.9.9.9");
    let at1 = aop1
        .reserve_address_only_persistent(
            af1,
            PoolAddressFamily::V4(&[A1]),
            0,
            false,
            PersistentNatPermit::AnyRemoteHost,
            0,
            TIMEOUT_NS,
            1_000,
            NatHolder::Worker(0),
            0,
        )
        .expect("aop af1");
    let akey = af1.persistent_source_key(PersistentNatPermit::AnyRemoteHost);
    let aop2 = PortAllocator::new(2, 0, 0);
    let aout = aop2.reseed_retained_from(&aop1, &idx_map(&[(0, 0)]), 2_000);
    assert_eq!(aout.reseeded, 1);
    assert_eq!(aop2.debug_live().persistent_by_source[&akey].active_flows, 1);
    let at2 = aop1
        .reserve_address_only_persistent(
            af2,
            PoolAddressFamily::V4(&[A1]),
            0,
            false,
            PersistentNatPermit::AnyRemoteHost,
            0,
            TIMEOUT_NS,
            3_000,
            NatHolder::Worker(0),
            0,
        )
        .expect("aop af2 window sibling");
    assert_eq!(at2.ip, at1.ip);
    assert_eq!(aop2.debug_live().persistent_by_source[&akey].active_flows, 2);
    assert!(aop1.release_flow(af1, at1, 4_000, NatHolder::Worker(0)));
    assert_eq!(aop2.debug_live().persistent_by_source[&akey].active_flows, 1);
    assert!(aop2.release_flow(af2, at2, 5_000, NatHolder::Worker(0)));
    assert_eq!(aop2.live_flow_count(), 0);
    assert_eq!(aop2.debug_live().persistent_by_source[&akey].active_flows, 0);
}

/// Chained pool edits (`Gen-1 -> Gen-2 -> Gen-3`) with index remapping while a
/// worker is still on `Gen-1`, plus Weak-target cleanup when `Gen-2`/`Gen-3` drop.
#[test]
fn chained_pool_edits_gen1_to_gen2_to_gen3_window_race_19314() {
    // Gen-1: [A1, A2] -> Gen-2: [A1, A2, A3] -> Gen-3: [A2, A3].
    // A2 moves: index 1 (gen1) -> index 1 (gen2) -> index 0 (gen3).
    let gen1 = PortAllocator::new(2, 24000, 24001);
    let f1 = tcp_flow("10.0.40.1", 52001, "8.8.8.8", 443);
    // Reserve F1 specifically on A2 (index 1) for Worker(0) and Worker(1).
    let t1 = TranslatedTuple {
        ip: IpAddr::V4(A2),
        port: 24000,
    };
    assert!(gen1.reserve_flow(f1, t1, 1, false, 1_000, NatHolder::Worker(0)));
    assert!(gen1.reserve_flow(f1, t1, 1, false, 1_000, NatHolder::Worker(1)));

    let gen2 = PortAllocator::new(3, 24000, 24001);
    assert_eq!(
        gen2.reseed_retained_from(&gen1, &idx_map(&[(0, 0), (1, 1)]), 2_000)
            .reseeded,
        1
    );
    let gen3 = PortAllocator::new(2, 24000, 24001);
    assert_eq!(
        gen3.reseed_retained_from(&gen2, &idx_map(&[(1, 0), (2, 1)]), 3_000)
            .reseeded,
        1
    );
    assert_eq!(gen3.debug_live_flow_addr_index(&f1), Some(0));

    // Worker(0) STILL on Gen-1: releases F1 and mints F2 on A2 (index 1 in Gen-1).
    assert!(!gen1.release_flow(f1, t1, 4_000, NatHolder::Worker(0)));
    let f2 = tcp_flow("10.0.40.2", 52002, "8.8.8.8", 443);
    let t2 = gen1
        .allocate_translation(
            f2,
            PoolAddressFamily::V4(&[A2]),
            1, // family_offset = 1 -> abs index 1 (A2) in gen1
            false,
            false,
            PersistentNatPermit::AnyRemoteHost,
            0,
            0,
            4_500,
            NatHolder::Worker(0),
            0,
        )
        .expect("F2 window mint on gen1 index 1");
    assert_eq!(t2, TranslatedTuple { ip: IpAddr::V4(A2), port: 24001 });

    // Verify propagation ALL the way to Gen-3 with remapped index 0!
    assert_eq!(gen3.debug_live_flow_addr_index(&f2), Some(0));
    assert_eq!(gen3.debug_live_flow_translated(&f2), Some(t2));
    assert!(gen3.debug_is_port_occupied(0, t2.port));

    // Worker(1) releases F1 on Gen-3 -> F1 fully freed on Gen-3!
    assert!(gen3.release_flow(f1, t1, 5_000, NatHolder::Worker(1)));
    assert_eq!(gen3.holder_mask_for_flow(&f1), None);
    assert!(!gen3.debug_is_port_occupied(0, t1.port));
    assert_eq!(gen3.live_flow_count(), 1);

    // Dropping gen2 breaks the gen1 -> gen2 -> gen3 Weak chain cleanly without panic,
    // while gen3 keeps its already-propagated state intact!
    drop(gen2);
    assert_eq!(gen3.debug_live_flow_translated(&f2), Some(t2));
    // Releasing F2 on gen3 drains gen3 cleanly.
    assert!(gen3.release_flow(f2, t2, 6_000, NatHolder::Worker(0)));
    assert_eq!(gen3.live_flow_count(), 0);
    assert_eq!(gen3.debug_occupied_count(), 0);
    drop(gen3);
    // Touching gen1 after gen2/gen3 dropped lazily prunes dead Weak targets cleanly.
    assert!(gen1.release_flow(f2, t2, 7_000, NatHolder::Worker(0)));
    assert_eq!(gen1.live_flow_count(), 1); // F1 still has Worker(1) on dead gen1
}

/// Narrowed pool edit: window mint on Gen-1 allocating an address REMOVED from
/// Gen-2 or a port OUTSIDE Gen-2's narrowed range must NOT corrupt Gen-2 or
/// panic, and releasing on Gen-1 must cleanly free Gen-1 without disturbing Gen-2.
#[test]
fn narrowed_pool_edit_out_of_range_window_mint_graceful_19314() {
    // Gen-1: [A1, A2], ports 25000..=25009.
    // Gen-2: [A1],     ports 25000..=25001 (removes A2 AND narrows ports!).
    let gen1 = PortAllocator::new(2, 25000, 25009);
    let gen2 = PortAllocator::new(1, 25000, 25001);
    let out = gen2.reseed_retained_from(&gen1, &idx_map(&[(0, 0)]), 1_000);
    assert_eq!(out.reseeded, 0);

    // Window mint 1: port 25005 on retained A1 (OUTSIDE gen2's 25000..=25001).
    let f_out_port = tcp_flow("10.0.50.1", 53001, "8.8.8.8", 443);
    let t_out_port = TranslatedTuple {
        ip: IpAddr::V4(A1),
        port: 25005,
    };
    assert!(gen1.reserve_flow(f_out_port, t_out_port, 0, false, 2_000, NatHolder::Worker(0)));

    // Window mint 2: on removed A2 (index 1, absent from index_map).
    let f_removed_addr = tcp_flow("10.0.50.2", 53002, "8.8.8.8", 443);
    let t_removed_addr = gen1
        .allocate_translation(
            f_removed_addr,
            PoolAddressFamily::V4(&[A2]),
            1,
            false,
            false,
            PersistentNatPermit::AnyRemoteHost,
            0,
            0,
            2_500,
            NatHolder::Worker(0),
            0,
        )
        .expect("mint on removed A2 in gen1");

    // Window mint 3: port 25000 on retained A1 (INSIDE gen2's range).
    let f_in_range = tcp_flow("10.0.50.3", 53003, "8.8.8.8", 443);
    let t_in_range = TranslatedTuple {
        ip: IpAddr::V4(A1),
        port: 25000,
    };
    assert!(gen1.reserve_flow(f_in_range, t_in_range, 0, false, 3_000, NatHolder::Worker(0)));

    // Gen-2 must own ONLY f_in_range, uncorrupted by out-of-range/removed mints.
    assert_eq!(gen2.live_flow_count(), 1);
    assert_eq!(gen2.debug_occupied_count(), 1);
    assert_eq!(gen2.debug_live_flow_translated(&f_in_range), Some(t_in_range));
    assert_eq!(gen2.debug_live_flow_translated(&f_out_port), None);
    assert_eq!(gen2.debug_live_flow_translated(&f_removed_addr), None);

    // Releasing out-of-range and removed-address flows on gen-1 frees gen-1
    // cleanly without touching gen-2.
    assert!(gen1.release_flow(f_out_port, t_out_port, 4_000, NatHolder::Worker(0)));
    assert!(gen1.release_flow(f_removed_addr, t_removed_addr, 4_000, NatHolder::Worker(0)));
    assert_eq!(gen1.live_flow_count(), 1);
    assert_eq!(gen2.live_flow_count(), 1);

    // Releasing in-range flow on gen-1 frees both gen-1 and gen-2 cleanly.
    assert!(gen1.release_flow(f_in_range, t_in_range, 5_000, NatHolder::Worker(0)));
    assert_eq!(gen1.live_flow_count(), 0);
    assert_eq!(gen1.debug_occupied_count(), 0);
    assert_eq!(gen2.live_flow_count(), 0);
    assert_eq!(gen2.debug_occupied_count(), 0);
}

/// Mixed-generation concurrent mints: Worker(1) ALREADY adopted Gen-2 and
/// claimed a port on Gen-2; Worker(0) still on Gen-1 mints a new flow and
/// must skip the port already owned by Worker(1) in Gen-2 (zero duplicates!).
#[test]
fn mixed_generation_concurrent_mints_prevent_duplicate_port_19314() {
    let gen1 = PortAllocator::new(1, 26000, 26001);
    let gen2 = PortAllocator::new(1, 26000, 26001);
    let _ = gen2.reseed_retained_from(&gen1, &idx_map(&[(0, 0)]), 1_000);

    // Worker(1) already on Gen-2 mints F3 on Gen-2.
    let f3 = tcp_flow("10.0.60.3", 54003, "8.8.8.8", 443);
    let t3 = gen2
        .allocate_translation(
            f3,
            PoolAddressFamily::V4(&[A1]),
            0,
            false,
            false,
            PersistentNatPermit::AnyRemoteHost,
            0,
            0,
            2_000,
            NatHolder::Worker(1),
            0,
        )
        .expect("F3 mint on gen2");

    // Worker(0) STILL on Gen-1 mints F2 on Gen-1: even if Gen-1's RFC 6056
    // probe starts on t3.port, strict carry propagation rejects t3.port and
    // assigns the other port so both live flows have distinct tuples!
    let f2 = tcp_flow("10.0.60.2", 54002, "8.8.8.8", 443);
    let t2 = gen1
        .allocate_translation(
            f2,
            PoolAddressFamily::V4(&[A1]),
            0,
            false,
            false,
            PersistentNatPermit::AnyRemoteHost,
            0,
            0,
            2_500,
            NatHolder::Worker(0),
            0,
        )
        .expect("F2 mint on gen1 must take the remaining free port");
    assert_ne!(
        t2, t3,
        "#19314: mixed-generation mint on gen1 must never duplicate a port already \
         allocated on gen2"
    );
    assert_eq!(gen2.live_flow_count(), 2);
    assert_eq!(gen2.debug_occupied_count(), 2);

    // Both ports are now occupied in gen2; a third flow on gen1 must fail closed.
    let f4 = tcp_flow("10.0.60.4", 54004, "8.8.8.8", 443);
    assert_eq!(
        gen1.allocate_translation(
            f4,
            PoolAddressFamily::V4(&[A1]),
            0,
            false,
            false,
            PersistentNatPermit::AnyRemoteHost,
            0,
            0,
            3_000,
            NatHolder::Worker(0),
            0,
        ),
        Err(SourceNatFailureReason::AllocatorExhausted)
    );

    assert!(gen2.release_flow(f2, t2, 4_000, NatHolder::Worker(0)));
    assert!(gen2.release_flow(f3, t3, 4_000, NatHolder::Worker(1)));
    assert_eq!(gen2.live_flow_count(), 0);
    assert_eq!(gen2.debug_occupied_count(), 0);
}

/// Multi-threaded concurrency & ordering stress test with watchdog:
///   - Thread A (on Gen-1) rapidly mints + releases/rolls back flows AND
///     releases carried shared flows for Worker(0).
///   - Thread B (on Gen-2) concurrently mints + releases flows AND releases
///     carried shared flows for Worker(1).
///   - Thread C performs a chained `Gen-2 -> Gen-3` reseed mid-flight!
/// Asserts zero deadlocks, zero duplicate ports, and zero phantom leaks on Gen-3.
#[test]
fn concurrent_window_mint_release_stress_no_deadlock_no_leaks_19314() {
    run_with_watchdog("concurrent_window_mint_release_stress_19314", || {
        let gen1 = Arc::new(PortAllocator::new(1, 30000, 31000));
        let gen2 = Arc::new(PortAllocator::new(2, 30000, 31000));
        let gen3 = Arc::new(PortAllocator::new(2, 30000, 31000));

        // Seed 64 shared flows held by {Worker(0), Worker(1)} on gen1 before carry.
        let mut carried_flows = Vec::with_capacity(64);
        for i in 0..64u16 {
            let f = tcp_flow("10.1.0.1", 10000 + i, "8.8.8.8", 443);
            let t = gen1
                .allocate_translation(
                    f,
                    PoolAddressFamily::V4(&[A1]),
                    0,
                    false,
                    false,
                    PersistentNatPermit::AnyRemoteHost,
                    0,
                    0,
                    1_000,
                    NatHolder::Worker(0),
                    0,
                )
                .expect("seed carried flow");
            assert!(gen1.reserve_flow(f, t, 0, false, 1_000, NatHolder::Worker(1)));
            carried_flows.push((f, t));
        }

        let out12 = gen2.reseed_retained_from(&gen1, &idx_map(&[(0, 0)]), 2_000);
        assert_eq!(out12.reseeded, 64);

        let carried_for_a = carried_flows.clone();
        let carried_for_b = carried_flows;
        let barrier = Arc::new(Barrier::new(3));

        // Thread A (Worker 0 on Gen-1): release carried flows + rapid mint/release + mint/rollback.
        let g1 = Arc::clone(&gen1);
        let b_a = Arc::clone(&barrier);
        let h_a = std::thread::spawn(move || {
            b_a.wait();
            for (idx, (f, t)) in carried_for_a.into_iter().enumerate() {
                let _ = g1.release_flow(f, t, 10_000 + idx as u64, NatHolder::Worker(0));
            }
            for i in 0..200u16 {
                let f = tcp_flow("10.2.0.1", 20000 + i, "1.1.1.1", 443);
                let t = g1
                    .allocate_translation(
                        f,
                        PoolAddressFamily::V4(&[A1]),
                        0,
                        false,
                        false,
                        PersistentNatPermit::AnyRemoteHost,
                        0,
                        0,
                        20_000 + i as u64,
                        NatHolder::Worker(0),
                        0,
                    )
                    .expect("gen1 window mint");
                if i % 3 == 0 {
                    assert!(g1.rollback_flow(f, t, 20_500 + i as u64, NatHolder::Worker(0)));
                } else {
                    assert!(g1.release_flow(f, t, 20_500 + i as u64, NatHolder::Worker(0)));
                }
            }
            // Leave 16 window-minted flows alive for post-adoption verification!
            let mut surviving = Vec::with_capacity(16);
            for i in 0..16u16 {
                let f = tcp_flow("10.3.0.1", 25000 + i, "1.1.1.1", 443);
                let t = g1
                    .allocate_translation(
                        f,
                        PoolAddressFamily::V4(&[A1]),
                        0,
                        false,
                        false,
                        PersistentNatPermit::AnyRemoteHost,
                        0,
                        0,
                        30_000 + i as u64,
                        NatHolder::Worker(0),
                        0,
                    )
                    .expect("gen1 surviving window mint");
                surviving.push((f, t));
            }
            surviving
        });

        // Thread B (Worker 1 on Gen-2): release carried flows + concurrent mints/releases.
        let g2_b = Arc::clone(&gen2);
        let b_b = Arc::clone(&barrier);
        let h_b = std::thread::spawn(move || {
            b_b.wait();
            for (idx, (f, t)) in carried_for_b.into_iter().enumerate() {
                let _ = g2_b.release_flow(f, t, 10_000 + idx as u64, NatHolder::Worker(1));
            }
            let mut surviving = Vec::with_capacity(16);
            for i in 0..16u16 {
                let f = tcp_flow("10.4.0.1", 26000 + i, "1.1.1.1", 443);
                let t = g2_b
                    .allocate_translation(
                        f,
                        PoolAddressFamily::V4(&[A1]),
                        0,
                        false,
                        false,
                        PersistentNatPermit::AnyRemoteHost,
                        0,
                        0,
                        30_000 + i as u64,
                        NatHolder::Worker(1),
                        0,
                    )
                    .expect("gen2 concurrent mint");
                surviving.push((f, t));
            }
            surviving
        });

        // Thread C: mid-flight chained edit Gen-2 -> Gen-3.
        let g2_c = Arc::clone(&gen2);
        let g3_c = Arc::clone(&gen3);
        let b_c = Arc::clone(&barrier);
        let h_c = std::thread::spawn(move || {
            b_c.wait();
            std::thread::yield_now();
            let _ = g3_c.reseed_retained_from(&g2_c, &idx_map(&[(0, 0), (1, 1)]), 25_000);
        });

        let surviving_a = h_a.join().expect("thread A");
        let surviving_b = h_b.join().expect("thread B");
        h_c.join().expect("thread C");

        // All 32 surviving flows (16 from gen1 + 16 from gen2) must have DISTINCT
        // ports and ALL must be owned in gen3 (zero duplicates, zero missing).
        let mut seen_ports = FxHashSet::default();
        for &(f, t) in &surviving_a {
            assert!(
                seen_ports.insert(t),
                "duplicate port {t:?} across surviving window flows"
            );
            assert_eq!(
                gen3.debug_live_flow_translated(&f),
                Some(t),
                "gen1 surviving window flow must be owned in gen3"
            );
        }
        for &(f, t) in &surviving_b {
            assert!(
                seen_ports.insert(t),
                "duplicate port {t:?} across surviving mixed-generation flows"
            );
            assert_eq!(
                gen3.debug_live_flow_translated(&f),
                Some(t),
                "gen2 surviving flow must be owned in gen3"
            );
        }
        assert_eq!(
            gen3.live_flow_count(),
            32,
            "gen3 must have exactly the 32 surviving flows and ZERO phantom carried flows"
        );

        // Release all 32 surviving flows on gen3 -> must drain cleanly to 0/0!
        for (f, t) in surviving_a {
            assert!(gen3.release_flow(f, t, 40_000, NatHolder::Worker(0)));
        }
        for (f, t) in surviving_b {
            assert!(gen3.release_flow(f, t, 40_000, NatHolder::Worker(1)));
        }
        assert_eq!(gen3.live_flow_count(), 0);
        assert_eq!(gen3.debug_occupied_count(), 0);
    });
}

/// Fold Cycle 1 (BLOCKER-1): stale `prev` re-entry / `#19313` revalidation MUST
/// NOT displace a newer `T2` incumbent on `next` and MUST NOT bypass
/// `address_only` mode parity.
#[test]
fn stale_prev_reentry_does_not_displace_next_incumbent_or_mode_19314() {
    // --- (a) PAT tuple conflict: stale T1 on prev must NOT evict newer T2 on next ---
    let gen1 = PortAllocator::new(1, 20000, 20003);
    let gen2 = PortAllocator::new(2, 20000, 20003);
    let _ = gen2.reseed_retained_from(&gen1, &idx_map(&[(0, 0)]), 1_000);

    let flow = tcp_flow("10.50.0.1", 40001, "1.1.1.1", 443);
    let t1 = TranslatedTuple {
        ip: IpAddr::V4(A1),
        port: 20000,
    };
    let t2 = TranslatedTuple {
        ip: IpAddr::V4(A1),
        port: 20001,
    };

    // Newer incumbent T2 minted on gen2 for Worker(1).
    assert!(gen2.reserve_flow(flow, t2, 0, false, 2_000, NatHolder::Worker(1)));
    assert_eq!(gen2.debug_live_flow_translated(&flow), Some(t2));
    assert!(gen2.debug_is_port_occupied(0, t2.port));

    // Stale worker on gen1 re-reserves the same flow key at stale tuple T1.
    // Carry propagation uses `replace_incumbent = false`, so gen2 MUST keep T2
    // untouched and must NOT occupy T1's port on gen2.
    assert!(gen1.reserve_flow(flow, t1, 0, false, 2_500, NatHolder::Worker(0)));
    assert_eq!(
        gen2.debug_live_flow_translated(&flow),
        Some(t2),
        "stale prev reserve_flow must NOT displace newer T2 incumbent on next"
    );
    assert!(gen2.debug_is_port_occupied(0, t2.port));
    assert!(
        !gen2.debug_is_port_occupied(0, t1.port),
        "stale T1 port must NOT be leaked onto next"
    );

    // Releasing T2 for Worker(1) on gen2 succeeds and drains gen2 to 0/0.
    assert!(gen2.release_flow(flow, t2, 3_000, NatHolder::Worker(1)));
    assert_eq!(gen2.live_flow_count(), 0);
    assert_eq!(gen2.debug_occupied_count(), 0);

    // --- (b) Mode parity (#19313): stale PAT on prev must NOT overwrite address-only on next ---
    let m1 = PortAllocator::new(1, 20000, 20003);
    let m2 = PortAllocator::new(2, 20000, 20003);
    let _ = m2.reseed_retained_from(&m1, &idx_map(&[(0, 0)]), 1_000);

    let f_ao = tcp_flow("10.50.0.2", 40002, "8.8.8.8", 443);
    let t_ao = m2
        .reserve_address_only(f_ao, IpAddr::V4(A1), 0, NatHolder::Worker(1))
        .expect("address-only incumbent on m2");
    assert_eq!(t_ao.port, f_ao.src_port);

    let t_pat = TranslatedTuple {
        ip: IpAddr::V4(A1),
        port: 20002,
    };
    assert!(m1.reserve_flow(f_ao, t_pat, 0, false, 2_500, NatHolder::Worker(0)));
    assert_eq!(
        m2.debug_live_flow_translated(&f_ao),
        Some(t_ao),
        "stale PAT reserve on prev must NOT replace address-only incumbent on next"
    );
    assert!(!m2.debug_is_port_occupied(0, t_pat.port));

    // And the reverse direction: stale address-only on prev must NOT replace PAT on next.
    let f_pat = tcp_flow("10.50.0.3", 40003, "8.8.8.8", 443);
    let t_pat2 = TranslatedTuple {
        ip: IpAddr::V4(A1),
        port: 20003,
    };
    assert!(m2.reserve_flow(f_pat, t_pat2, 0, false, 3_000, NatHolder::Worker(1)));
    let _ = m1.reserve_address_only(f_pat, IpAddr::V4(A1), 0, NatHolder::Worker(0));
    assert_eq!(
        m2.debug_live_flow_translated(&f_pat),
        Some(t_pat2),
        "stale address-only reserve on prev must NOT replace PAT incumbent on next"
    );
    assert!(m2.debug_is_port_occupied(0, t_pat2.port));
}

/// Fold Cycle 1 (BLOCKER-1 + Seat 2 MINOR-1):
/// - Local window-minted, reused, and reseeded persistent leases remain
///   `imported == false` on `next` (`export_idle_leases` exports them after
///   release, preserving `#8121`).
/// - Peer-synced `imported == true` idle leases stay `imported == true` across
///   `reseed_retained_from` (anti-loop) until a local flow promotes them.
/// - `clear_persistent_leases` on `prev` revokes matching active leases and
///   retires matching idle leases on `next`.
#[test]
fn persistent_lease_carry_preserves_imported_flag_and_clear_revokes_next_19314() {
    let gen1 = PortAllocator::new(1, 21000, 21007);

    // 1) Locally minted persistent lease F1 on gen1 (imported == false).
    let f1 = tcp_flow("10.60.0.1", 41001, "1.1.1.1", 443);
    let t1 = gen1
        .allocate_translation(
            f1,
            PoolAddressFamily::V4(&[A1]),
            0,
            false,
            true,
            PersistentNatPermit::AnyRemoteHost,
            TIMEOUT_NS,
            0,
            1_000,
            NatHolder::Worker(0),
            0,
        )
        .expect("local F1 on gen1");

    // 2) Peer-synced imported idle lease K_imp on gen1 (imported == true).
    let f_imp = tcp_flow("10.60.0.9", 41009, "1.1.1.1", 443);
    let imp_port = if t1.port == 21007 { 21006 } else { 21007 };
    let imp_rec = IdleLeaseRecord {
        protocol: PROTO_TCP,
        src_ip: f_imp.src_ip,
        src_port: f_imp.src_port,
        routing_scope: 0,
        egress_scope: 0,
        mint_from_zone: None,
        remote: None,
        permit_any_remote: true,
        permitted_remotes: Vec::new(),
        translated_ip: IpAddr::V4(A1),
        translated_port: imp_port,
        address_only: false,
        deterministic: false,
        deterministic_identity: None,
        remaining_ns: TIMEOUT_NS,
        timeout_ns: TIMEOUT_NS,
    };
    assert_eq!(
        gen1.import_idle_lease(&imp_rec, &[IpAddr::V4(A1)], TIMEOUT_NS, 1_500),
        IdleLeaseImport::Installed
    );

    // 3) Peer-synced ACTIVE persistent lease F_synced on gen1 (imported == true)
    //    so `reseed_retained_from` actively carries it and must keep `imported == true`.
    let f_synced = tcp_flow("10.60.0.8", 41008, "1.1.1.1", 443);
    let synced_port = (21000..=21007)
        .find(|&p| p != t1.port && p != imp_port)
        .expect("free port for f_synced");
    let t_synced = TranslatedTuple {
        ip: IpAddr::V4(A1),
        port: synced_port,
    };
    let mut prev_snap = None;
    assert!(gen1.reserve_flow_maybe_persistent(
        f_synced,
        t_synced,
        0,
        false,
        1_600,
        NatHolder::Worker(0),
        Some((
            f_synced.persistent_source_key(PersistentNatPermit::AnyRemoteHost),
            TIMEOUT_NS,
        )),
        false,
        &mut prev_snap,
    ));

    // Edit pool [A1] -> [A1, A2].
    let gen2 = PortAllocator::new(2, 21000, 21007);
    let _ = gen2.reseed_retained_from(&gen1, &idx_map(&[(0, 0)]), 2_000);
    assert_eq!(gen2.debug_live_flow_translated(&f_synced), Some(t_synced));

    // Window-mint a new local persistent lease F2 on gen1 AND reuse F1 with F1b.
    let f1b = tcp_flow("10.60.0.1", 41001, "2.2.2.2", 443);
    let t1b = gen1
        .allocate_translation(
            f1b,
            PoolAddressFamily::V4(&[A1]),
            0,
            false,
            true,
            PersistentNatPermit::AnyRemoteHost,
            TIMEOUT_NS,
            0,
            2_500,
            NatHolder::Worker(0),
            0,
        )
        .expect("local F1b reuse on gen1");
    assert_eq!(t1b, t1);

    let f2 = tcp_flow("10.60.0.2", 41002, "1.1.1.1", 443);
    let t2 = gen1
        .allocate_translation(
            f2,
            PoolAddressFamily::V4(&[A1]),
            0,
            false,
            true,
            PersistentNatPermit::AnyRemoteHost,
            TIMEOUT_NS,
            0,
            2_600,
            NatHolder::Worker(0),
            0,
        )
        .expect("local window-mint F2 on gen1");
    assert_ne!(t2, t1);

    // Release F1, F1b, F2, and F_synced on gen2 so all become idle.
    assert!(gen2.release_flow(f1, t1, 3_000, NatHolder::Worker(0)));
    assert!(gen2.release_flow(f1b, t1b, 3_000, NatHolder::Worker(0)));
    assert!(gen2.release_flow(f2, t2, 3_000, NatHolder::Worker(0)));
    assert!(gen2.release_flow(f_synced, t_synced, 3_000, NatHolder::Worker(0)));
    assert!(
        gen2.debug_persistent_lease_for_flow(&f_synced, PersistentNatPermit::AnyRemoteHost)
            .is_some(),
        "carried peer-synced lease must remain as an idle lease on next"
    );

    // export_idle_leases MUST export BOTH local leases (F1 and F2) and MUST NOT
    // re-export the peer-synced carried lease (f_synced) or uncarried idle lease (f_imp).
    let exported = gen2.export_idle_leases(3_500);
    assert_eq!(
        exported.len(),
        2,
        "local reseeded + window-minted persistent leases must remain imported==false on next (exported={exported:?})"
    );
    assert!(exported.iter().any(|r| r.src_ip == f1.src_ip));
    assert!(exported.iter().any(|r| r.src_ip == f2.src_ip));
    assert!(
        !exported.iter().any(|r| r.src_ip == f_synced.src_ip),
        "carried peer-synced lease must stay imported==true on next (#8121 anti-loop)"
    );
    assert!(
        !exported.iter().any(|r| r.src_ip == f_imp.src_ip),
        "peer-synced imported idle lease must stay imported==true on next"
    );

    // Now a local flow on gen1 reuses f_imp's imported lease -> promotes
    // `imported` to `false` on both gen1 and gen2!
    let t_imp = gen1
        .allocate_translation(
            f_imp,
            PoolAddressFamily::V4(&[A1]),
            0,
            false,
            true,
            PersistentNatPermit::AnyRemoteHost,
            TIMEOUT_NS,
            0,
            4_000,
            NatHolder::Worker(0),
            0,
        )
        .expect("local flow promotes imported lease on gen1");
    assert_eq!(t_imp.port, imp_port);
    assert!(gen2.release_flow(f_imp, t_imp, 4_500, NatHolder::Worker(0)));
    let exported_after_promote = gen2.export_idle_leases(5_000);
    assert_eq!(
        exported_after_promote.len(),
        3,
        "promoted lease must now be exported from next"
    );

    // --- Seat 2 MINOR-1: clear_persistent_leases on prev revokes active & retires idle on next ---
    // Re-activate F1 on gen1 (active on both gen1 & gen2), while F2 & f_imp remain idle.
    let f1_active = tcp_flow("10.60.0.1", 41001, "3.3.3.3", 443);
    let t1_active = gen1
        .allocate_translation(
            f1_active,
            PoolAddressFamily::V4(&[A1]),
            0,
            false,
            true,
            PersistentNatPermit::AnyRemoteHost,
            TIMEOUT_NS,
            0,
            5_500,
            NatHolder::Worker(0),
            0,
        )
        .expect("reactivate F1 on gen1");
    assert_eq!(t1_active, t1);

    let cleared = gen1.clear_persistent_leases(6_000);
    assert!(cleared >= 2);

    // On gen2: idle F2 lease must be retired and its port freed immediately;
    // active F1 lease must be marked revoked so a new flow from F1's source on
    // gen2 does NOT reuse the revoked lease!
    assert!(
        gen2.debug_persistent_lease_for_flow(&f2, PersistentNatPermit::AnyRemoteHost)
            .is_none(),
        "clear_persistent_leases on prev must retire matching idle lease on next"
    );
    assert!(
        !gen2.debug_is_port_occupied(0, t2.port),
        "retired idle lease port must be freed on next"
    );
    assert!(
        gen2.export_idle_leases(6_500).is_empty(),
        "cleared/revoked leases must not be exported"
    );
    // New flow from F1's source on gen2 must NOT reuse the revoked lease's port.
    let f1_post_clear = tcp_flow("10.60.0.1", 41001, "4.4.4.4", 443);
    let t1_post_clear = gen2
        .allocate_translation(
            f1_post_clear,
            PoolAddressFamily::V4(&[A1, A2]),
            0,
            false,
            true,
            PersistentNatPermit::AnyRemoteHost,
            TIMEOUT_NS,
            0,
            6_500,
            NatHolder::Worker(1),
            0,
        )
        .expect("post-clear flow on gen2");
    assert_ne!(
        t1_post_clear, t1,
        "revoked active lease on next must not be reused after clear_persistent_leases on prev"
    );
}

/// Fold Cycle 1 (BLOCKER-3): atomic `Strict` carry propagation on:
///   (a) Idle PAT persistent lease reactivation,
///   (b) Inbound-held (`inbound_flows > 0`) PAT persistent lease reactivation,
///   (c) Address-only persistent reuse/mint contention,
///   (d) Deterministic-v6 idle BIB reactivation.
/// When `next` already owns the port/identity for another flow, `prev` MUST NOT
/// double-allocate it and MUST roll back cleanly without leaking 60s quarantine.
#[test]
fn idle_and_inbound_persistent_and_det_v6_bib_reactivation_strict_carry_19314() {
    // --- (a) Idle PAT persistent lease reactivation ---
    {
        let gen1 = PortAllocator::new(1, 22000, 22001);
        let f1 = tcp_flow("10.70.0.1", 42001, "1.1.1.1", 443);
        let t1 = gen1
            .allocate_translation(
                f1,
                PoolAddressFamily::V4(&[A1]),
                0,
                false,
                true,
                PersistentNatPermit::AnyRemoteHost,
                TIMEOUT_NS,
                0,
                1_000,
                NatHolder::Worker(0),
                0,
            )
            .expect("F1 on gen1");
        assert!(gen1.release_flow(f1, t1, 1_500, NatHolder::Worker(0)));

        let gen2 = PortAllocator::new(2, 22000, 22001);
        let _ = gen2.reseed_retained_from(&gen1, &idx_map(&[(0, 0)]), 2_000);
        // Clear idle lease on gen2 and let another flow F_other claim (A1, t1.port).
        let _ = gen2.clear_persistent_leases(2_500);
        let f_other = tcp_flow("10.70.9.9", 49999, "8.8.8.8", 443);
        assert!(gen2.reserve_flow(f_other, t1, 0, false, 3_000, NatHolder::Worker(1)));

        // New flow F2 from F1's source arrives on gen1 while gen1 still holds the
        // idle lease for t1. Strict carry must reject reusing t1 and allocate the
        // other port p2 != t1.port!
        let f2 = tcp_flow("10.70.0.1", 42001, "2.2.2.2", 443);
        let t2 = gen1
            .allocate_translation(
                f2,
                PoolAddressFamily::V4(&[A1]),
                0,
                false,
                true,
                PersistentNatPermit::AnyRemoteHost,
                TIMEOUT_NS,
                0,
                3_500,
                NatHolder::Worker(0),
                0,
            )
            .expect("F2 falls through to uncontended port");
        assert_ne!(t2, t1, "idle PAT reactivation must NOT double-allocate t1");
        assert_eq!(gen2.debug_live_flow_translated(&f_other), Some(t1));
        assert_eq!(gen2.debug_live_flow_translated(&f2), Some(t2));
    }

    // --- (b) Inbound-held (`inbound_flows > 0`) PAT persistent lease reactivation ---
    {
        let gen1 = PortAllocator::new(1, 22100, 22101);
        let f1 = tcp_flow("10.71.0.1", 42101, "1.1.1.1", 443);
        let t1 = gen1
            .allocate_translation(
                f1,
                PoolAddressFamily::V4(&[A1]),
                0,
                false,
                true,
                PersistentNatPermit::AnyRemoteHost,
                TIMEOUT_NS,
                0,
                1_000,
                NatHolder::Worker(0),
                0,
            )
            .expect("F1 on gen1");
        assert!(gen1.release_flow(f1, t1, 1_500, NatHolder::Worker(0)));
        // Hold an inbound reference on gen1 so active_flows == 0, inbound_flows == 1.
        let key = f1.persistent_source_key(PersistentNatPermit::AnyRemoteHost);
        assert!(gen1.acquire_persistent_inbound(key, 1_800));
        assert_eq!(
            gen1.debug_persistent_lease_for_flow(&f1, PersistentNatPermit::AnyRemoteHost)
                .expect("inbound-held lease")
                .inbound_flows,
            1
        );

        let gen2 = PortAllocator::new(2, 22100, 22101);
        let _ = gen2.reseed_retained_from(&gen1, &idx_map(&[(0, 0)]), 2_000);
        let _ = gen2.clear_persistent_leases(2_500);
        let f_other = tcp_flow("10.71.9.9", 49998, "8.8.8.8", 443);
        assert!(gen2.reserve_flow(f_other, t1, 0, false, 3_000, NatHolder::Worker(1)));

        let f2 = tcp_flow("10.71.0.1", 42101, "2.2.2.2", 443);
        let t2 = gen1
            .allocate_translation(
                f2,
                PoolAddressFamily::V4(&[A1]),
                0,
                false,
                true,
                PersistentNatPermit::AnyRemoteHost,
                TIMEOUT_NS,
                0,
                3_500,
                NatHolder::Worker(0),
                0,
            )
            .expect("inbound-held PAT reactivation falls through to uncontended port");
        assert_ne!(
            t2, t1,
            "inbound-held PAT reactivation must NOT double-allocate t1 on next"
        );
        assert_eq!(gen2.debug_live_flow_translated(&f_other), Some(t1));
        assert_eq!(gen2.debug_live_flow_translated(&f2), Some(t2));
    }

    // --- (c) Address-only persistent reuse contention ---
    {
        let gen1 = PortAllocator::new(2, 0, 0);
        let f1 = gre_flow("10.72.0.1", "8.8.8.8");
        let t1 = gen1
            .reserve_address_only_persistent(
                f1,
                PoolAddressFamily::V4(&[A1, A2]),
                0,
                false,
                PersistentNatPermit::AnyRemoteHost,
                0,
                TIMEOUT_NS,
                1_000,
                NatHolder::Worker(0),
                0,
            )
            .expect("address-only persistent F1");
        assert!(gen1.release_flow(f1, t1, 1_500, NatHolder::Worker(0)));

        let gen2 = PortAllocator::new(2, 0, 0);
        let _ = gen2.reseed_retained_from(&gen1, &idx_map(&[(0, 0), (1, 1)]), 2_000);
        let _ = gen2.clear_persistent_leases(2_500);
        // Another persistent source claims (t1.ip, dst=7.7.7.7) on gen2.
        let other_addr = if t1.ip == IpAddr::V4(A1) { A1 } else { A2 };
        let f_other = gre_flow("10.72.9.9", "7.7.7.7");
        let t_other = gen2
            .reserve_address_only_persistent(
                f_other,
                PoolAddressFamily::V4(&[other_addr]),
                if other_addr == A1 { 0 } else { 1 },
                false,
                PersistentNatPermit::AnyRemoteHost,
                0,
                TIMEOUT_NS,
                3_000,
                NatHolder::Worker(1),
                0,
            )
            .expect("F_other claims persistent address-only on gen2");
        assert_eq!(t_other.ip, t1.ip);

        // (c1) Existing persistent address-only lease reactivation for F1's source
        // to the contended remote MUST fail closed (preserving persistent-nat
        // address pinning, zero duplicate allocation).
        let f2 = gre_flow("10.72.0.1", "7.7.7.7");
        let err = gen1.reserve_address_only_persistent(
            f2,
            PoolAddressFamily::V4(&[A1, A2]),
            0,
            false,
            PersistentNatPermit::AnyRemoteHost,
            0,
            TIMEOUT_NS,
            3_500,
            NatHolder::Worker(0),
            0,
        );
        assert_eq!(
            err,
            Err(SourceNatFailureReason::AllocatorExhausted),
            "existing address-only persistent lease reactivation must fail closed on carry contention"
        );
        assert_eq!(gen2.debug_live_flow_translated(&f_other), Some(t_other));
        assert_eq!(gen2.debug_live_flow_translated(&f2), None);
        assert_eq!(gen1.debug_live_flow_translated(&f2), None);

        // (c2) A fresh (unpinned) persistent address-only source to the SAME
        // remote 7.7.7.7 on gen1 MUST skip t1.ip (contended on gen2) and pick
        // the other pool address cleanly on both gen1 and gen2.
        let f_fresh = gre_flow("10.72.0.5", "7.7.7.7");
        let t_fresh = gen1
            .reserve_address_only_persistent(
                f_fresh,
                PoolAddressFamily::V4(&[A1, A2]),
                0,
                false,
                PersistentNatPermit::AnyRemoteHost,
                0,
                TIMEOUT_NS,
                3_600,
                NatHolder::Worker(0),
                0,
            )
            .expect("fresh address-only persistent mint skips contended address");
        assert_ne!(
            t_fresh.ip, t1.ip,
            "fresh address-only persistent mint must NOT collide with next owner"
        );
        assert_eq!(gen2.debug_live_flow_translated(&f_other), Some(t_other));
        assert_eq!(gen2.debug_live_flow_translated(&f_fresh), Some(t_fresh));
    }

    // --- (d) Deterministic-v6 idle BIB reactivation ---
    {
        let sub: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let dst1 = Ipv4Addr::new(1, 1, 1, 1);
        let dst2 = Ipv4Addr::new(2, 2, 2, 2);
        let p1 = det_v6_params(2016);
        let p2 = det_v6_params(4032);

        let gen1 = PortAllocator::new(1, 1024, 65535);
        let f1 = det_v6_flow(sub, 43001, dst1);
        let t1 = gen1
            .allocate_deterministic_v6_at(f1, &[A1], p1, sub, 1_000, NatHolder::Worker(0))
            .expect("det v6 F1");
        // Release F1 -> BIB becomes idle on gen1.
        assert!(gen1.release_flow(f1, t1, 1_500, NatHolder::Worker(0)));

        let gen2 = PortAllocator::new(2, 1024, 65535);
        let _ = gen2.reseed_retained_deterministic_v6_from(
            &gen1,
            &idx_map(&[(0, 0)]),
            &[A1, A2],
            p2,
            2_000,
        );
        // Clear idle BIB on gen2 and let another flow F_other claim t1.
        let _ = gen2.clear_persistent_leases(2_500);
        let f_other = det_v6_flow("2001:db8::9".parse().unwrap(), 49000, dst1);
        assert!(gen2.reserve_flow(f_other, t1, 0, true, 3_000, NatHolder::Worker(1)));

        // Flow F2 with same (sub, src_port=43001) hits `join_bib_locked` on the
        // idle BIB in gen1. Strict carry MUST detect contention on gen2 and fail
        // closed (Err(AllocatorExhausted)) rather than double-allocating t1!
        let f2 = det_v6_flow(sub, 43001, dst2);
        let err = gen1.allocate_deterministic_v6_at(f2, &[A1], p1, sub, 3_500, NatHolder::Worker(0));
        assert_eq!(
            err,
            Err(SourceNatFailureReason::AllocatorExhausted),
            "det-v6 idle BIB reactivation must fail closed when next already owns the port"
        );
        assert_eq!(gen2.debug_live_flow_translated(&f_other), Some(t1));
        assert_eq!(gen2.debug_live_flow_translated(&f2), None);
        assert_eq!(gen1.debug_live_flow_translated(&f2), None);
    }
}

/// Fold Cycle 1 (Seat 2 MINOR-4): caller-side `rollback_flow` on a small pool
/// (`range <= 256`) MUST propagate as a rollback (zero 60s quarantine) on `next`,
/// so the port is immediately re-allocatable on `next` at `now_ns + 1`.
#[test]
fn caller_rollback_small_pool_leaves_zero_quarantine_on_next_19314() {
    let gen1 = PortAllocator::new(1, 23000, 23001);
    let gen2 = PortAllocator::new(1, 23000, 23001);
    let _ = gen2.reseed_retained_from(&gen1, &idx_map(&[(0, 0)]), 1_000);

    // Mint F1 (UDP, which DOES carry the 60s small-pool release quarantine on
    // #18713) on gen1 -> carried to gen2.
    let f1 = SourceNatFlowKey {
        protocol: PROTO_UDP,
        ..tcp_flow("10.80.0.1", 44001, "1.1.1.1", 53)
    };
    let t1 = gen1
        .allocate_translation(
            f1,
            PoolAddressFamily::V4(&[A1]),
            0,
            false,
            false,
            PersistentNatPermit::AnyRemoteHost,
            0,
            0,
            2_000,
            NatHolder::Worker(0),
            0,
        )
        .expect("F1 on gen1");
    assert_eq!(gen2.debug_live_flow_translated(&f1), Some(t1));

    // Occupy the only other port on gen2 so t1.port is the sole remaining port.
    let f_fill = SourceNatFlowKey {
        protocol: PROTO_UDP,
        ..tcp_flow("10.80.0.2", 44002, "1.1.1.1", 53)
    };
    let t_fill = gen2
        .allocate_translation(
            f_fill,
            PoolAddressFamily::V4(&[A1]),
            0,
            false,
            false,
            PersistentNatPermit::AnyRemoteHost,
            0,
            0,
            2_100,
            NatHolder::Worker(1),
            0,
        )
        .expect("fill other port on gen2");
    assert_ne!(t_fill.port, t1.port);

    // Caller rolls back F1 on gen1 (e.g. session install failure).
    assert!(gen1.rollback_flow(f1, t1, 2_200, NatHolder::Worker(0)));
    assert!(!gen2.debug_is_port_occupied(0, t1.port));

    // Immediately at now_ns + 1 (well inside the 60s release quarantine window),
    // gen2 MUST be able to allocate t1.port for the SAME UDP remote!
    let f_reuse = SourceNatFlowKey {
        protocol: PROTO_UDP,
        ..tcp_flow("10.80.0.3", 44003, "1.1.1.1", 53)
    };
    let t_reuse = gen2
        .allocate_translation(
            f_reuse,
            PoolAddressFamily::V4(&[A1]),
            0,
            false,
            false,
            PersistentNatPermit::AnyRemoteHost,
            0,
            0,
            2_201,
            NatHolder::Worker(1),
            0,
        )
        .expect("rolled-back port must be immediately re-allocatable on next without 60s quarantine");
    assert_eq!(t_reuse.port, t1.port);
}

/// Fold Cycle 1 (BLOCKER-2): concurrent `allocate_translation_locked` fast
/// re-entry (`reenter_existing_locked`) racing `reseed_retained_from` MUST NOT
/// drop the re-entering worker's holder bit from `next`.
#[test]
fn allocate_translation_reentry_racing_reseed_never_drops_holder_19314() {
    run_with_watchdog("allocate_translation_reentry_racing_reseed", || {
        for round in 0..48u64 {
            let gen1 = Arc::new(PortAllocator::new(1, 24000, 24063));
            let gen2 = Arc::new(PortAllocator::new(2, 24000, 24063));

            let mut flows = Vec::with_capacity(32);
            for i in 0..32u16 {
                let f = tcp_flow("10.90.0.1", 30000 + i, "1.1.1.1", 443);
                // Persistent=true forces `allocate_translation_locked` (where the
                // fast shard re-entry guard lives!).
                let t = gen1
                    .allocate_translation(
                        f,
                        PoolAddressFamily::V4(&[A1]),
                        0,
                        false,
                        true,
                        PersistentNatPermit::AnyRemoteHost,
                        TIMEOUT_NS,
                        0,
                        1_000 + round * 100 + i as u64,
                        NatHolder::Worker(0),
                        0,
                    )
                    .expect("seed gen1");
                flows.push((f, t));
            }

            let barrier = Arc::new(Barrier::new(2));
            let g1_a = Arc::clone(&gen1);
            let b_a = Arc::clone(&barrier);
            let flows_a = flows.clone();
            let h_a = std::thread::spawn(move || {
                b_a.wait();
                for (idx, (f, expected_t)) in flows_a.into_iter().enumerate() {
                    let t = g1_a
                        .allocate_translation(
                            f,
                            PoolAddressFamily::V4(&[A1]),
                            0,
                            false,
                            true,
                            PersistentNatPermit::AnyRemoteHost,
                            TIMEOUT_NS,
                            0,
                            5_000 + idx as u64,
                            NatHolder::Worker(1),
                            0,
                        )
                        .expect("Worker(1) re-entry on gen1");
                    assert_eq!(t, expected_t);
                }
            });

            let g1_b = Arc::clone(&gen1);
            let g2_b = Arc::clone(&gen2);
            let b_b = Arc::clone(&barrier);
            let h_b = std::thread::spawn(move || {
                b_b.wait();
                let _ = g2_b.reseed_retained_from(&g1_b, &idx_map(&[(0, 0)]), 6_000);
            });

            h_a.join().expect("re-entry thread");
            h_b.join().expect("reseed thread");

            // Every flow must hold BOTH Worker(0) and Worker(1) in gen2!
            for &(f, t) in &flows {
                assert!(
                    !gen2.release_flow(f, t, 7_000, NatHolder::Worker(0)),
                    "round {round}: Worker(0) release prematurely unlinked flow (Worker(1) holder bit dropped!)"
                );
                assert_eq!(
                    gen2.debug_live_flow_translated(&f),
                    Some(t),
                    "round {round}: Worker(1) holder bit was dropped during reseed race!"
                );
                assert!(
                    gen2.release_flow(f, t, 7_100, NatHolder::Worker(1)),
                    "round {round}: Worker(1) release failed to unlink flow"
                );
            }
            assert_eq!(gen2.live_flow_count(), 0);
        }
    });
}

/// Fold Cycle 1 (MAJOR-1): terminal non-port carry contention (e.g. conflicting
/// persistent lease pin on `next` or `max_tracked_flows` cap on `next`) MUST
/// break immediately instead of scanning all 64,512 ports quadratically under
/// `prev.live`.
#[test]
fn terminal_carry_contention_exits_promptly_without_quadratic_scan_19314() {
    // --- (a) Conflicting persistent lease pin on a full 64,512-port range ---
    {
        let gen1 = PortAllocator::new(1, 1024, 65535);
        let gen2 = PortAllocator::new(2, 1024, 65535);
        let _ = gen2.reseed_retained_from(&gen1, &idx_map(&[(0, 0)]), 1_000);

        // Pin persistent source 10.95.0.1:45001 to A2 (addr_index 1) on gen2,
        // which gen1's [A1] pool cannot match on ANY of its 64,512 ports!
        let f_pin = tcp_flow("10.95.0.1", 45001, "1.1.1.1", 443);
        let t_pin = gen2
            .allocate_translation(
                f_pin,
                PoolAddressFamily::V4(&[A2]),
                1,
                false,
                true,
                PersistentNatPermit::AnyRemoteHost,
                TIMEOUT_NS,
                0,
                2_000,
                NatHolder::Worker(1),
                0,
            )
            .expect("pin persistent lease on gen2 A2");
        assert_eq!(t_pin.ip, IpAddr::V4(A2));

        let f_race = tcp_flow("10.95.0.1", 45001, "2.2.2.2", 443);
        let start = std::time::Instant::now();
        let err = gen1.allocate_translation(
            f_race,
            PoolAddressFamily::V4(&[A1]),
            0,
            false,
            true,
            PersistentNatPermit::AnyRemoteHost,
            TIMEOUT_NS,
            0,
            2_500,
            NatHolder::Worker(0),
            0,
        );
        let elapsed = start.elapsed();
        assert_eq!(err, Err(SourceNatFailureReason::AllocatorExhausted));
        assert!(
            elapsed < Duration::from_millis(500),
            "terminal persistent-lease conflict scanned instead of breaking immediately: {elapsed:?}"
        );
        assert_eq!(gen2.debug_live_flow_translated(&f_pin), Some(t_pin));
        assert_eq!(gen1.live_flow_count(), 0);
    }

    // --- (b) `max_tracked_flows` cap on next with thousands of free PAT ports on prev ---
    {
        // 4096 ports -> max_tracked_flows == 4096. Fill gen2 to cap with
        // address-only flows so ALL 4096 PAT ports remain free on gen1!
        let gen1 = PortAllocator::new(1, 20000, 24095);
        let gen2 = PortAllocator::new(1, 20000, 24095);
        let _ = gen2.reseed_retained_from(&gen1, &idx_map(&[(0, 0)]), 1_000);

        let cap = gen2.snapshot().max_tracked_flows as usize;
        assert_eq!(cap, 4096);
        for i in 0..cap {
            let f = tcp_flow(
                &format!("10.96.{}.{}", (i >> 8) & 0xff, i & 0xff),
                10000 + (i as u16),
                "8.8.8.8",
                443,
            );
            let _ = gen2
                .reserve_address_only(f, IpAddr::V4(A1), 0, NatHolder::Worker(1))
                .expect("fill gen2 to max_tracked_flows");
        }
        assert_eq!(gen2.live_flow_count(), cap);

        let f_over = tcp_flow("10.97.0.1", 46001, "1.1.1.1", 443);
        let start = std::time::Instant::now();
        let err = gen1.allocate_translation(
            f_over,
            PoolAddressFamily::V4(&[A1]),
            0,
            false,
            false,
            PersistentNatPermit::AnyRemoteHost,
            0,
            0,
            3_000,
            NatHolder::Worker(0),
            0,
        );
        let elapsed = start.elapsed();
        assert_eq!(err, Err(SourceNatFailureReason::AllocatorExhausted));
        assert!(
            elapsed < Duration::from_millis(500),
            "terminal max_tracked_flows cap scanned all 4096 free ports instead of breaking immediately: {elapsed:?}"
        );
        assert_eq!(gen1.live_flow_count(), 0);
        assert_eq!(gen1.debug_occupied_count(), 0);
    }
}
