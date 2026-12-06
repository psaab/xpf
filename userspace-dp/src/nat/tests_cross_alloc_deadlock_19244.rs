// #19244: cross-allocator peer-ownership probes must NEVER take a peer
// allocator's `live` lock while the minting thread holds its own `live`
// (or `recycle`) lock, and read-only peer queries must take `read_live()`
// rather than exclusive `lock_live()`.
//
// Before the fix:
//   - `PortAllocator::allocate_translation_locked` held `self.live` (write)
//     and `__shard` while calling `claim_filtered_at(..., &ex, now_ns)`.
//   - `PortAllocator::allocate_interface_identity_excluding` held `self.live`
//     (write) and `__shard` while calling `excluded(preserved)` /
//     `excluded(candidate)`.
//   - `AddressOccupancy::claim_seeded_filtered_at` held `self.recycle` on
//     small pools (`range <= 256`) while calling `excluded(offset)`.
//   - `PortAllocator::holds_address_only_identity` and the three
//     `peer_import_idle_*_contended` helpers acquired exclusive `lock_live()`
//     instead of shared `read_live()`.
//
// Two concurrent mints on mutually overlapping domains (pool/pool
// persistent-NAT, pool/interface-SNAT, or small-pool mint+release) therefore
// formed an ABBA lock cycle (`A.live -> B.live` vs `B.live -> A.live`) and
// hung both allocators permanently.

use super::allocator::{AddressOnlyReverseKey, NatHolder, PortAllocator, TranslatedTuple};
use super::destination::PROTO_TCP;
use super::source::{SourceNatFailureReason, SourceNatLookup};
use super::*;
use crate::SourceNATRuleSnapshot;
use rustc_hash::{FxHashMap, FxHashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::mpsc;
use std::sync::{Arc, Barrier};
use std::time::Duration;

const SHARED_IP: &str = "203.0.113.1";
const REMOTE_IP: &str = "8.8.8.8";
const WATCHDOG_TIMEOUT: Duration = Duration::from_secs(5);

fn persistent_pool_rule(
    name: &str,
    pool: &str,
    source: &str,
    port_low: u16,
    port_high: u16,
) -> SourceNATRuleSnapshot {
    SourceNATRuleSnapshot {
        name: name.to_string(),
        from_zone: "lan".to_string(),
        to_zone: "wan".to_string(),
        source_addresses: vec![source.to_string()],
        pool_name: pool.to_string(),
        pool_addresses: vec![format!("{SHARED_IP}/32")],
        port_low,
        port_high,
        persistent_nat: true,
        persistent_nat_permit_any_remote_host: true,
        persistent_nat_inactivity_timeout: 300,
        ..SourceNATRuleSnapshot::default()
    }
}

fn pat_pool_rule(
    name: &str,
    pool: &str,
    source: &str,
    port_low: u16,
    port_high: u16,
) -> SourceNATRuleSnapshot {
    SourceNATRuleSnapshot {
        name: name.to_string(),
        from_zone: "lan".to_string(),
        to_zone: "wan".to_string(),
        source_addresses: vec![source.to_string()],
        pool_name: pool.to_string(),
        pool_addresses: vec![format!("{SHARED_IP}/32")],
        port_low,
        port_high,
        ..SourceNATRuleSnapshot::default()
    }
}

fn interface_snat_rule(name: &str, source: &str) -> SourceNATRuleSnapshot {
    SourceNATRuleSnapshot {
        name: name.to_string(),
        from_zone: "lan".to_string(),
        to_zone: "wan".to_string(),
        source_addresses: vec![source.to_string()],
        interface_mode: true,
        ..SourceNATRuleSnapshot::default()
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
            handle.join().expect("watchdog worker must exit cleanly");
            val
        }
        Err(mpsc::RecvTimeoutError::Timeout) => {
            panic!(
                "#19244 ABBA deadlock watchdog expired after {:?} in {label}",
                WATCHDOG_TIMEOUT
            );
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            panic!("worker thread panicked in {label}");
        }
    }
}

#[test]
fn pool_pool_persistent_nat_concurrent_mints_no_deadlock_and_no_duplicates_19244() {
    run_with_watchdog("pool_pool_persistent_nat_concurrent_mints", || {
        let snapshots = vec![
            persistent_pool_rule("r-a", "pool-a", "10.0.1.0/24", 20000, 20511),
            persistent_pool_rule("r-b", "pool-b", "10.0.2.0/24", 20000, 20511),
        ];
        let rules = Arc::new(parse_source_nat_rules(&snapshots));
        let iface_allocs = Arc::new(InterfaceNatAllocators::default());
        let dst: IpAddr = REMOTE_IP.parse().expect("dst");

        let threads_per_pool = 2usize;
        let flows_per_thread = 100usize;
        let barrier = Arc::new(Barrier::new(threads_per_pool * 2));
        let mut handles = Vec::new();

        for pool_idx in 0..2usize {
            for t in 0..threads_per_pool {
                let rules = Arc::clone(&rules);
                let iface_allocs = Arc::clone(&iface_allocs);
                let barrier = Arc::clone(&barrier);
                handles.push(std::thread::spawn(move || {
                    let mut minted: Vec<(usize, IpAddr, u16)> = Vec::new();
                    barrier.wait();
                    for i in 0..flows_per_thread {
                        let host = ((t * flows_per_thread + i) % 250 + 1) as u8;
                        let src = IpAddr::V4(Ipv4Addr::new(10, 0, (pool_idx + 1) as u8, host));
                        let src_port = 30000 + (t * flows_per_thread + i) as u16;
                        let mut counter = None;
                        let lookup = match_source_nat_result_for_tuple(
                            &iface_allocs,
                            &rules,
                            &NatScopeCtx::default(),
                            "lan",
                            "wan",
                            src,
                            dst,
                            Some(PROTO_TCP),
                            src_port,
                            443,
                            None,
                            None,
                            1_000_000,
                            false,
                            false,
                            NatHolder::Untracked,
                            &mut counter,
                        );
                        match lookup {
                            SourceNatLookup::Matched(d) => {
                                let ip = d.rewrite_src.expect("pool mint must set rewrite_src");
                                let port = d
                                    .rewrite_src_port
                                    .expect("PAT mint must set rewrite_src_port");
                                minted.push((pool_idx, ip, port));
                            }
                            SourceNatLookup::Unavailable(f) => {
                                assert!(
                                    matches!(
                                        f.reason,
                                        SourceNatFailureReason::PoolPeerAddressOverlap
                                            | SourceNatFailureReason::AllocatorExhausted
                                    ),
                                    "unexpected failure reason: {:?}",
                                    f.reason
                                );
                            }
                            SourceNatLookup::NoMatch => {
                                panic!("expected pool rule match for {src}");
                            }
                        }
                    }
                    minted
                }));
            }
        }

        let mut seen: FxHashMap<(IpAddr, u16), usize> = FxHashMap::default();
        let mut per_pool_counts = [0usize; 2];
        for h in handles {
            for (pool_idx, ip, port) in h.join().expect("worker must not panic") {
                per_pool_counts[pool_idx] += 1;
                if let Some(prev_pool) = seen.insert((ip, port), pool_idx) {
                    panic!(
                        "duplicate wire identity ({ip}, {port}) minted across pool {prev_pool} and pool {pool_idx}"
                    );
                }
            }
        }
        assert!(
            per_pool_counts[0] > 0 && per_pool_counts[1] > 0,
            "both overlapping pools must mint translations: {per_pool_counts:?}"
        );
    });
}

#[test]
fn pool_interface_snat_concurrent_mints_no_deadlock_and_no_duplicates_19244() {
    run_with_watchdog("pool_interface_snat_concurrent_mints", || {
        let shared_v4: Ipv4Addr = SHARED_IP.parse().expect("shared v4");
        let shared_ip = IpAddr::V4(shared_v4);
        let dst: IpAddr = REMOTE_IP.parse().expect("dst");

        let snapshots = vec![
            persistent_pool_rule("r-pool", "pool-a", "10.0.1.0/24", 20000, 20511),
            interface_snat_rule("r-iface", "10.0.2.0/24"),
        ];
        let mut rules = parse_source_nat_rules(&snapshots);
        let iface_allocs = Arc::new(InterfaceNatAllocators::default());
        let mut egress_addrs = FxHashSet::default();
        egress_addrs.insert(shared_ip);
        let mut prefixes = Vec::new();
        sync_interface_overlap_peers(&mut rules, &mut prefixes, &iface_allocs, &egress_addrs);
        let rules = Arc::new(rules);

        let threads_per_domain = 2usize;
        let flows_per_thread = 100usize;
        let barrier = Arc::new(Barrier::new(threads_per_domain * 2));
        let mut handles = Vec::new();

        for domain_idx in 0..2usize {
            for t in 0..threads_per_domain {
                let rules = Arc::clone(&rules);
                let iface_allocs = Arc::clone(&iface_allocs);
                let barrier = Arc::clone(&barrier);
                handles.push(std::thread::spawn(move || {
                    let mut minted: Vec<(usize, IpAddr, u16)> = Vec::new();
                    barrier.wait();
                    for i in 0..flows_per_thread {
                        let host = ((t * flows_per_thread + i) % 250 + 1) as u8;
                        let src = IpAddr::V4(Ipv4Addr::new(10, 0, (domain_idx + 1) as u8, host));
                        // Overlap interface preserve-first source ports with the
                        // pool's port range so both preserve-first and PAT walks
                        // actively collide with pool mints.
                        let src_port = 20000 + (t * flows_per_thread + i) as u16;
                        let mut counter = None;
                        let lookup = match_source_nat_result_for_tuple(
                            &iface_allocs,
                            &rules,
                            &NatScopeCtx::default(),
                            "lan",
                            "wan",
                            src,
                            dst,
                            Some(PROTO_TCP),
                            src_port,
                            443,
                            Some(shared_v4),
                            None,
                            1_000_000,
                            false,
                            false,
                            NatHolder::Untracked,
                            &mut counter,
                        );
                        match lookup {
                            SourceNatLookup::Matched(d) => {
                                let ip = d.rewrite_src.expect("mint must set rewrite_src");
                                let wire_port = d.rewrite_src_port.unwrap_or(src_port);
                                minted.push((domain_idx, ip, wire_port));
                            }
                            SourceNatLookup::Unavailable(f) => {
                                assert!(
                                    matches!(
                                        f.reason,
                                        SourceNatFailureReason::PoolPeerAddressOverlap
                                            | SourceNatFailureReason::AllocatorExhausted
                                            | SourceNatFailureReason::InterfaceIdentityExhausted
                                    ),
                                    "unexpected failure reason: {:?}",
                                    f.reason
                                );
                            }
                            SourceNatLookup::NoMatch => {
                                panic!("expected rule match for {src}");
                            }
                        }
                    }
                    minted
                }));
            }
        }

        let mut seen: FxHashMap<(IpAddr, u16), usize> = FxHashMap::default();
        let mut per_domain_counts = [0usize; 2];
        for h in handles {
            for (domain_idx, ip, wire_port) in h.join().expect("worker must not panic") {
                per_domain_counts[domain_idx] += 1;
                if let Some(prev_domain) = seen.insert((ip, wire_port), domain_idx) {
                    panic!(
                        "duplicate wire identity ({ip}, {wire_port}) minted across domain {prev_domain} and domain {domain_idx}"
                    );
                }
            }
        }
        assert!(
            per_domain_counts[0] > 0 && per_domain_counts[1] > 0,
            "both pool and interface domains must mint translations: {per_domain_counts:?}"
        );
    });
}

#[test]
fn small_pool_overlap_concurrent_mints_and_releases_no_recycle_deadlock_19244() {
    run_with_watchdog("small_pool_overlap_recycle_deadlock", || {
        // Range <= 256 engages `AddressOccupancy`'s small-pool recycle/quarantine
        // mutex during both `claim_seeded_filtered_at` and `free_recycle_at`.
        // Verify that `excluded` probes never run under `self.recycle`, preventing
        // `recycle -> peer.live` vs `live -> recycle` lock cycles.
        let snapshots = vec![
            pat_pool_rule("r-small-a", "small-a", "10.0.1.0/24", 20000, 20063),
            pat_pool_rule("r-small-b", "small-b", "10.0.2.0/24", 20000, 20063),
        ];
        let rules = Arc::new(parse_source_nat_rules(&snapshots));
        let iface_allocs = Arc::new(InterfaceNatAllocators::default());
        let dst: IpAddr = REMOTE_IP.parse().expect("dst");

        let barrier = Arc::new(Barrier::new(4));
        let mut handles = Vec::new();
        for pool_idx in 0..2usize {
            for t in 0..2usize {
                let rules = Arc::clone(&rules);
                let iface_allocs = Arc::clone(&iface_allocs);
                let barrier = Arc::clone(&barrier);
                handles.push(std::thread::spawn(move || {
                    barrier.wait();
                    let mut minted_ok = 0usize;
                    for i in 0..150usize {
                        let host = ((t * 150 + i) % 250 + 1) as u8;
                        let src = IpAddr::V4(Ipv4Addr::new(10, 0, (pool_idx + 1) as u8, host));
                        let src_port = 40000 + (t * 150 + i) as u16;
                        let now_ns = 10_000_000_000u64 + (i as u64) * 1_000_000_000;
                        let mut counter = None;
                        let lookup = match_source_nat_result_for_tuple(
                            &iface_allocs,
                            &rules,
                            &NatScopeCtx::default(),
                            "lan",
                            "wan",
                            src,
                            dst,
                            Some(PROTO_TCP),
                            src_port,
                            443,
                            None,
                            None,
                            now_ns,
                            false,
                            false,
                            NatHolder::Untracked,
                            &mut counter,
                        );
                        match lookup {
                            SourceNatLookup::Matched(d) => {
                                minted_ok += 1;
                                let ip = d.rewrite_src.expect("rewrite_src");
                                let port = d.rewrite_src_port.expect("rewrite_src_port");
                                let flow = SourceNatFlowKey {
                                    protocol: PROTO_TCP,
                                    src_ip: src,
                                    src_port,
                                    dst_ip: dst,
                                    dst_port: 443,
                                    routing_scope: 0,
                                };
                                rules[pool_idx].pool_allocator.release_flow(
                                    flow,
                                    TranslatedTuple { ip, port },
                                    now_ns + 1,
                                    NatHolder::Untracked,
                                );
                            }
                            SourceNatLookup::Unavailable(f) => {
                                assert!(
                                    matches!(
                                        f.reason,
                                        SourceNatFailureReason::PoolPeerAddressOverlap
                                            | SourceNatFailureReason::AllocatorExhausted
                                    ),
                                    "unexpected failure reason in small-pool churn: {:?}",
                                    f.reason
                                );
                            }
                            SourceNatLookup::NoMatch => {
                                panic!("expected small-pool rule match for {src}");
                            }
                        }
                    }
                    (pool_idx, minted_ok)
                }));
            }
        }
        let mut per_pool_counts = [0usize; 2];
        for h in handles {
            let (pool_idx, minted_ok) = h.join().expect("worker must not panic");
            per_pool_counts[pool_idx] += minted_ok;
        }
        assert!(
            per_pool_counts[0] > 0 && per_pool_counts[1] > 0,
            "both small pools must complete translations: {per_pool_counts:?}"
        );
    });
}

#[test]
fn peer_read_probes_do_not_take_exclusive_live_write_lock_19244() {
    let alloc = Arc::new(PortAllocator::new(1, 20000, 20063));
    let shared_ip: IpAddr = SHARED_IP.parse().expect("shared");
    let dst_ip: IpAddr = REMOTE_IP.parse().expect("dst");
    let translated = TranslatedTuple {
        ip: shared_ip,
        port: 20000,
    };
    let rkey = AddressOnlyReverseKey {
        protocol: PROTO_TCP,
        translated_ip: shared_ip,
        translated_port: 20000,
        dst_ip,
        dst_port: 443,
    };

    let write_acqs_before = alloc.snapshot().live_lock_acquisitions_total;
    // Hold the shared READ guard on the main thread. Any peer query that
    // mistakenly calls exclusive `lock_live()` will deadlock against this
    // reader and trip the watchdog.
    let _read_guard = alloc.debug_hold_live_read();

    let alloc_probe = Arc::clone(&alloc);
    run_with_watchdog("peer_read_probes_under_live_read_guard", move || {
        assert!(!alloc_probe.holds_address_only_identity(&rkey));
        assert!(!alloc_probe.peer_import_idle_address_only_contended(
            PROTO_TCP,
            translated,
            Some((dst_ip, 443)),
        ));
        assert!(!alloc_probe.peer_import_idle_pat_address_only_contended(
            PROTO_TCP,
            translated,
            Some((dst_ip, 443)),
        ));
        assert!(!alloc_probe.peer_import_idle_any_contended(PROTO_TCP, translated));
    });

    drop(_read_guard);
    assert_eq!(
        alloc.snapshot().live_lock_acquisitions_total,
        write_acqs_before,
        "read-only peer probes must use read_live() and never count as live write acquisitions"
    );
}

#[test]
fn concurrent_same_persistent_key_joins_single_lease_without_port_leak_19244() {
    run_with_watchdog("concurrent_same_persistent_key_joins_single_lease", || {
        let snapshots = vec![
            persistent_pool_rule("r-a", "pool-a", "10.0.1.0/24", 20000, 20511),
            persistent_pool_rule("r-b", "pool-b", "10.0.2.0/24", 20000, 20511),
        ];
        let rules = Arc::new(parse_source_nat_rules(&snapshots));
        let iface_allocs = Arc::new(InterfaceNatAllocators::default());

        // 4 threads hammer pool-a with flows sharing ONE PersistentSourceKey
        // per source host (same src_ip + src_port, distinct dst_ports), while
        // 2 threads hammer overlapping pool-b concurrently.
        let rounds = 32usize;
        let pool_a_threads = 4usize;
        let pool_b_threads = 2usize;
        let barrier = Arc::new(Barrier::new(pool_a_threads + pool_b_threads));
        let mut handles = Vec::new();

        for t in 0..pool_a_threads {
            let rules = Arc::clone(&rules);
            let iface_allocs = Arc::clone(&iface_allocs);
            let barrier = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                let mut results: Vec<(usize, IpAddr, u16)> = Vec::new();
                barrier.wait();
                for round in 0..rounds {
                    let src = IpAddr::V4(Ipv4Addr::new(10, 0, 1, (round + 1) as u8));
                    let dst = IpAddr::V4(Ipv4Addr::new(8, 8, 8, (t + 1) as u8));
                    let mut counter = None;
                    let lookup = match_source_nat_result_for_tuple(
                        &iface_allocs,
                        &rules,
                        &NatScopeCtx::default(),
                        "lan",
                        "wan",
                        src,
                        dst,
                        Some(PROTO_TCP),
                        31000,
                        443 + t as u16,
                        None,
                        None,
                        1_000_000,
                        false,
                        false,
                        NatHolder::Untracked,
                        &mut counter,
                    );
                    match lookup {
                        SourceNatLookup::Matched(d) => {
                            results.push((
                                round,
                                d.rewrite_src.expect("rewrite_src"),
                                d.rewrite_src_port.expect("rewrite_src_port"),
                            ));
                        }
                        SourceNatLookup::Unavailable(f) => {
                            assert!(
                                matches!(
                                    f.reason,
                                    SourceNatFailureReason::PoolPeerAddressOverlap
                                        | SourceNatFailureReason::AllocatorExhausted
                                ),
                                "unexpected failure reason on pool-a: {:?}",
                                f.reason
                            );
                        }
                        SourceNatLookup::NoMatch => {
                            panic!("expected pool-a match for {src}");
                        }
                    }
                }
                (0usize, results)
            }));
        }

        for t in 0..pool_b_threads {
            let rules = Arc::clone(&rules);
            let iface_allocs = Arc::clone(&iface_allocs);
            let barrier = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                let mut results: Vec<(usize, IpAddr, u16)> = Vec::new();
                barrier.wait();
                for round in 0..rounds {
                    let src = IpAddr::V4(Ipv4Addr::new(10, 0, 2, (t * rounds + round + 1) as u8));
                    let dst = IpAddr::V4(Ipv4Addr::new(8, 8, 4, 4));
                    let mut counter = None;
                    let lookup = match_source_nat_result_for_tuple(
                        &iface_allocs,
                        &rules,
                        &NatScopeCtx::default(),
                        "lan",
                        "wan",
                        src,
                        dst,
                        Some(PROTO_TCP),
                        32000 + (t * rounds + round) as u16,
                        443,
                        None,
                        None,
                        1_000_000,
                        false,
                        false,
                        NatHolder::Untracked,
                        &mut counter,
                    );
                    match lookup {
                        SourceNatLookup::Matched(d) => {
                            results.push((
                                round,
                                d.rewrite_src.expect("rewrite_src"),
                                d.rewrite_src_port.expect("rewrite_src_port"),
                            ));
                        }
                        SourceNatLookup::Unavailable(f) => {
                            assert!(
                                matches!(
                                    f.reason,
                                    SourceNatFailureReason::PoolPeerAddressOverlap
                                        | SourceNatFailureReason::AllocatorExhausted
                                ),
                                "unexpected failure reason on pool-b: {:?}",
                                f.reason
                            );
                        }
                        SourceNatLookup::NoMatch => {
                            panic!("expected pool-b match for {src}");
                        }
                    }
                }
                (1usize, results)
            }));
        }

        let mut pool_a_by_round: FxHashMap<usize, (IpAddr, u16)> = FxHashMap::default();
        let mut pool_a_wire: FxHashSet<(IpAddr, u16)> = FxHashSet::default();
        let mut pool_b_wire: FxHashSet<(IpAddr, u16)> = FxHashSet::default();
        for h in handles {
            let (pool_idx, results) = h.join().expect("worker must not panic");
            for (round, ip, port) in results {
                if pool_idx == 0 {
                    if let Some(&prev) = pool_a_by_round.get(&round) {
                        assert_eq!(
                            prev,
                            (ip, port),
                            "concurrent flows sharing persistent key {round} must join one lease"
                        );
                    } else {
                        pool_a_by_round.insert(round, (ip, port));
                    }
                    pool_a_wire.insert((ip, port));
                } else {
                    pool_b_wire.insert((ip, port));
                }
            }
        }
        assert!(
            !pool_a_by_round.is_empty() && !pool_b_wire.is_empty(),
            "both pools must mint translations"
        );
        // Zero duplicate wire identities across pool-a and pool-b.
        for wire in &pool_a_wire {
            assert!(
                !pool_b_wire.contains(wire),
                "duplicate wire identity {wire:?} published across pool-a and pool-b"
            );
        }
        // Every unpublished candidate port claimed by a losing racer joining an
        // existing persistent lease must have been freed back to pool-a's bitmap.
        assert_eq!(
            rules[0].pool_allocator.debug_occupied_count(),
            pool_a_by_round.len(),
            "losing persistent-lease racers must free unpublished ports without leaking bits"
        );
    });
}

#[test]
fn persistent_nat_lease_reuse_does_not_skew_round_robin_address_selection_19244() {
    // #13684 + #19244: on a 2-IP overlapping persistent-NAT PAT pool (taking the
    // two-phase excluded path), persistent lease reuse must NOT advance the
    // round-robin address counter, so the next fresh subscriber still lands on
    // the second pool IP instead of skipping it.
    let ip0: IpAddr = "203.0.113.10".parse().expect("ip0");
    let ip1: IpAddr = "203.0.113.11".parse().expect("ip1");
    let snapshots = vec![
        SourceNATRuleSnapshot {
            name: "r-rr-a".to_string(),
            from_zone: "lan".to_string(),
            to_zone: "wan".to_string(),
            source_addresses: vec!["10.0.1.0/24".to_string()],
            pool_name: "pool-rr-a".to_string(),
            pool_addresses: vec!["203.0.113.10/32".to_string(), "203.0.113.11/32".to_string()],
            port_low: 20000,
            port_high: 20511,
            persistent_nat: true,
            persistent_nat_permit_any_remote_host: true,
            persistent_nat_inactivity_timeout: 300,
            ..SourceNATRuleSnapshot::default()
        },
        SourceNATRuleSnapshot {
            name: "r-rr-b".to_string(),
            from_zone: "lan".to_string(),
            to_zone: "wan".to_string(),
            source_addresses: vec!["10.0.2.0/24".to_string()],
            pool_name: "pool-rr-b".to_string(),
            pool_addresses: vec!["203.0.113.10/32".to_string()],
            port_low: 20000,
            port_high: 20511,
            persistent_nat: true,
            persistent_nat_permit_any_remote_host: true,
            persistent_nat_inactivity_timeout: 300,
            ..SourceNATRuleSnapshot::default()
        },
    ];
    let rules = parse_source_nat_rules(&snapshots);
    assert!(
        rules[0].overlap_owners.is_some(),
        "fixture must engage the two-phase excluded path"
    );
    let iface_allocs = InterfaceNatAllocators::default();
    let sub_a: IpAddr = "10.0.1.1".parse().expect("sub_a");
    let sub_b: IpAddr = "10.0.1.2".parse().expect("sub_b");

    // First flow for subscriber A: claims IP 0.
    let mut counter = None;
    let first = match_source_nat_result_for_tuple(
        &iface_allocs,
        &rules,
        &NatScopeCtx::default(),
        "lan",
        "wan",
        sub_a,
        "8.8.8.1".parse().expect("dst"),
        Some(PROTO_TCP),
        40000,
        443,
        None,
        None,
        1_000_000,
        false,
        false,
        NatHolder::Untracked,
        &mut counter,
    );
    let SourceNatLookup::Matched(first_dec) = first else {
        panic!("expected initial match for sub_a");
    };
    assert_eq!(first_dec.rewrite_src, Some(ip0));
    let sub_a_port = first_dec.rewrite_src_port.expect("sub_a port");

    // 5 odd-count reuse flows for subscriber A (same src_ip + src_port, new
    // remote endpoints): must reuse (ip0, sub_a_port) and MUST NOT advance the
    // round-robin counter.
    for i in 0..5u16 {
        let reuse = match_source_nat_result_for_tuple(
            &iface_allocs,
            &rules,
            &NatScopeCtx::default(),
            "lan",
            "wan",
            sub_a,
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, (i + 10) as u8)),
            Some(PROTO_TCP),
            40000,
            443 + i,
            None,
            None,
            1_000_000 + u64::from(i),
            false,
            false,
            NatHolder::Untracked,
            &mut counter,
        );
        let SourceNatLookup::Matched(reuse_dec) = reuse else {
            panic!("expected reuse match #{i} for sub_a");
        };
        assert_eq!(reuse_dec.rewrite_src, Some(ip0));
        assert_eq!(reuse_dec.rewrite_src_port, Some(sub_a_port));
    }

    // First flow for fresh subscriber B: must land on IP 1 (unskewed!).
    let second = match_source_nat_result_for_tuple(
        &iface_allocs,
        &rules,
        &NatScopeCtx::default(),
        "lan",
        "wan",
        sub_b,
        "8.8.8.2".parse().expect("dst"),
        Some(PROTO_TCP),
        40001,
        443,
        None,
        None,
        2_000_000,
        false,
        false,
        NatHolder::Untracked,
        &mut counter,
    );
    let SourceNatLookup::Matched(second_dec) = second else {
        panic!("expected fresh match for sub_b");
    };
    assert_eq!(
        second_dec.rewrite_src,
        Some(ip1),
        "persistent lease reuse must not skew round-robin address selection"
    );
}

#[test]
fn non_overlapping_persistent_nat_and_nat64_take_single_live_write_lock_19244() {
    // #19244 HPC guard: when no cross-allocator / static / NPTv6 / interface
    // exclusion is active, persistent-NAT and round-robin NAT64 mints must take
    // ONLY ONE `live` write lock acquisition per fresh flow (not two).
    let snapshots = vec![persistent_pool_rule(
        "r-solo",
        "pool-solo",
        "10.0.1.0/24",
        20000,
        20511,
    )];
    let rules = parse_source_nat_rules(&snapshots);
    let iface_allocs = InterfaceNatAllocators::default();
    let dst: IpAddr = REMOTE_IP.parse().expect("dst");

    let before = rules[0]
        .pool_allocator
        .snapshot()
        .live_lock_acquisitions_total;
    let mut counter = None;
    let res = match_source_nat_result_for_tuple(
        &iface_allocs,
        &rules,
        &NatScopeCtx::default(),
        "lan",
        "wan",
        "10.0.1.5".parse().expect("src"),
        dst,
        Some(PROTO_TCP),
        41000,
        443,
        None,
        None,
        1_000_000,
        false,
        false,
        NatHolder::Untracked,
        &mut counter,
    );
    assert!(matches!(res, SourceNatLookup::Matched(_)));
    let after = rules[0]
        .pool_allocator
        .snapshot()
        .live_lock_acquisitions_total;
    assert_eq!(
        after - before,
        1,
        "non-overlapping persistent-NAT fresh mint must take exactly 1 live write lock"
    );

    // Same check for round-robin NAT64 (`allocate_nat64_pool_port`).
    let nat64_alloc = PortAllocator::new(1, 20000, 20511);
    let pool_v4 = [Ipv4Addr::new(203, 0, 113, 50)];
    let nat64_flow = SourceNatFlowKey {
        protocol: PROTO_TCP,
        src_ip: "2001:db8::1".parse().expect("src_v6"),
        src_port: 42000,
        dst_ip: "64:ff9b::8.8.8.8".parse().expect("dst_v6"),
        dst_port: 443,
        routing_scope: 0,
    };
    let n64_before = nat64_alloc.snapshot().live_lock_acquisitions_total;
    let _ = allocate_nat64_pool_port(
        &nat64_alloc,
        nat64_flow,
        &pool_v4,
        1_000_000,
        NatHolder::Untracked,
    )
    .expect("nat64 mint");
    let n64_after = nat64_alloc.snapshot().live_lock_acquisitions_total;
    assert_eq!(
        n64_after - n64_before,
        1,
        "non-excluded NAT64 fresh mint must take exactly 1 live write lock"
    );
}
