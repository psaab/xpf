//! Wave 2 hostile-review fold regression tests for PBA/HA/overload invariants
//! (`#19964`, `#20017`, `#20018`, `#20162`).

use super::natlog::{CacheAlignedAtomicU64, NatLogKind};
use super::occupancy::AddressOccupancy;
use super::pba::*;
use super::{
    AllocRequest, NatHolder, PoolAddressFamily, PortAllocator, SourceNatFlowKey, TranslatedTuple,
};
use rustc_hash::FxHashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

#[test]
fn pba_steal_expired_imported_hold_down_prunes_prev_shard_and_audits_clean_20017() {
    let v4_ips = [Ipv4Addr::new(203, 0, 113, 91)];
    let pool_ips: Arc<[IpAddr]> = vec![IpAddr::V4(v4_ips[0])].into();
    let cfg = PbaConfig {
        block_size: 64,
        max_blocks_per_host: 1,
        active_block_timeout_ns: 0,
        block_hold_down_ns: 10 * 1_000_000_000,
        port_overloading_factor: 1,
        ..PbaConfig::default()
    };
    let alloc = PortAllocator::new_with_pba_ips(pool_ips, 10000, 10063, cfg);
    let sub_a = IpAddr::V4(Ipv4Addr::new(100, 64, 10, 1));
    let sub_b = IpAddr::V4(Ipv4Addr::new(100, 64, 10, 2));

    // Import an expired (`remaining_hold_down_ns = 0` at `now_ns = 0`) HOLD_DOWN
    // block owned by sub_a: also verifies `now_ns == 0 && until_ns == 0` is NOT
    // falsely rejected by `full_until_ns` (#20162).
    let imported = PbaBlockSyncRecord {
        subscriber_ip: sub_a,
        routing_scope: 0,
        external_ip: IpAddr::V4(v4_ips[0]),
        port_low: 10000,
        port_high: 10063,
        generation: 7,
        remaining_active_ns: 0,
        remaining_hold_down_ns: 0,
        state: 2, // HOLD_DOWN
    };
    assert_eq!(alloc.import_pba_leases(&[imported], 0), 1);

    // Subscriber B steals sub_a's expired imported hold-down slot at now_ns = 0.
    let f_b = SourceNatFlowKey {
        protocol: 17,
        src_ip: sub_b,
        src_port: 40000,
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
        dst_port: 53,
        routing_scope: 0,
    };
    let _ = alloc
        .allocate(&AllocRequest {
            flow: f_b,
            family_addresses: PoolAddressFamily::V4(&v4_ips),
            family_offset: 0,
            address_persistent: false,
            persistent: None,
            now_ns: 0,
            holder: NatHolder::Worker(0),
            egress_scope: 0,
            mint_from_zone: None,
            pcp_scope: None,
            excluded: None,
        })
        .expect("sub B must steal expired imported hold-down at t=0");

    // sub_a's shard MUST have been pruned so `audit_consistency` has zero drift,
    // AND no spurious BlockFree was emitted for the imported standby slot.
    let audit = alloc.audit_consistency("pba-steal");
    assert!(
        audit.violations.is_empty(),
        "stealing expired imported hold-down must prune prev_owner shard cleanly: {:?}",
        audit.violations
    );
    let logs = alloc.drain_nat_logs(64);
    assert!(
        logs.iter().all(|ev| ev.kind != NatLogKind::BlockFree),
        "stealing an imported hold-down must not emit a spurious BlockFree: {logs:?}"
    );

    // Verify `u64::MAX` hold-down clamping in `PbaAddrGrid` never collides with
    // the all-Owned `u64::MAX` sentinel (#20162).
    let grid = PbaAddrGrid::new(10000, 10063, 64);
    let occ = AddressOccupancy::new(10000, 10063);
    let next_gen = CacheAlignedAtomicU64::new(0);
    let owner_a = PbaSubscriberKey {
        ip: sub_a,
        routing_scope: 0,
    };
    let owner_b = PbaSubscriberKey {
        ip: sub_b,
        routing_scope: 0,
    };
    assert!(grid.claim_block(owner_a, false, &occ, 1, &next_gen).is_some());
    assert!(
        grid.transition_to_hold_down(0, owner_a, u64::MAX, 10, false, &next_gen)
            .is_some()
    );
    // Clamped to MAX_HOLD_DOWN_UNTIL_NS = u64::MAX - 1: still quarantined before
    // u64::MAX - 1, claimable by owner_b at u64::MAX - 1!
    assert!(
        grid.claim_block(owner_b, false, &occ, u64::MAX - 2, &next_gen)
            .is_none()
    );
    assert!(
        grid.claim_block(owner_b, false, &occ, u64::MAX - 1, &next_gen)
            .is_some(),
        "clamped max hold-down must remain claimable at MAX_HOLD_DOWN_UNTIL_NS"
    );
}

#[test]
fn pba_standby_synced_reserve_preserves_imported_gen_for_primary_renewal_20017() {
    let v4_ips = [Ipv4Addr::new(203, 0, 113, 92)];
    let pool_ips: Arc<[IpAddr]> = vec![IpAddr::V4(v4_ips[0])].into();
    let cfg = PbaConfig {
        block_size: 64,
        max_blocks_per_host: 1,
        active_block_timeout_ns: 0,
        block_hold_down_ns: 60 * 1_000_000_000,
        port_overloading_factor: 1,
        ..PbaConfig::default()
    };
    let standby = PortAllocator::new_with_pba_ips(pool_ips, 10000, 10063, cfg);
    let sub_a = IpAddr::V4(Ipv4Addr::new(100, 64, 11, 1));
    let t0 = 50_000_000_000u64;

    // 1. Standby imports sub_a's HOLD_DOWN block at generation 5.
    let hd = PbaBlockSyncRecord {
        subscriber_ip: sub_a,
        routing_scope: 0,
        external_ip: IpAddr::V4(v4_ips[0]),
        port_low: 10000,
        port_high: 10063,
        generation: 5,
        remaining_active_ns: 0,
        remaining_hold_down_ns: 60 * 1_000_000_000,
        state: 2,
    };
    assert_eq!(standby.import_pba_leases(&[hd], t0), 1);

    // 2. A synced flow for sub_a arrives BEFORE the primary's renewed ACTIVE
    //    PBA sync record (gen 6). Standby reactivates the imported block WITHOUT
    //    bumping local `next_generation` past gen 5.
    let f_sync = SourceNatFlowKey {
        protocol: 6,
        src_ip: sub_a,
        src_port: 41000,
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)),
        dst_port: 443,
        routing_scope: 0,
    };
    let tup = TranslatedTuple {
        ip: IpAddr::V4(v4_ips[0]),
        port: 10005,
    };
    assert!(standby.reserve_flow_maybe_persistent(
        f_sync,
        tup,
        0,
        false,
        t0 + 1_000_000_000,
        NatHolder::Worker(0),
        None,
        false,
        &mut None,
    ));

    // 3. Primary's authoritative renewed ACTIVE PBA sync record at generation 6
    //    MUST be accepted (never rejected by a poisoned standby generation!).
    let renewed = PbaBlockSyncRecord {
        generation: 6,
        remaining_hold_down_ns: 0,
        state: 1, // ACTIVE
        ..hd
    };
    assert_eq!(
        standby.import_pba_leases(&[renewed], t0 + 2_000_000_000),
        1,
        "standby must accept primary's generation 6 renewal after synced-flow reactivation"
    );

    // 4. Releasing the synced flow on standby transitions back to imported HOLD_DOWN
    //    preserving gen 6 without emitting spurious standby BlockFree.
    assert!(standby.release_flow(f_sync, tup, t0 + 3_000_000_000, NatHolder::Worker(0)));
    assert!(standby.drain_nat_logs(64).is_empty());
    // Primary reassigns at generation 7 -> MUST be accepted cleanly.
    let reassigned = PbaBlockSyncRecord {
        subscriber_ip: IpAddr::V4(Ipv4Addr::new(100, 64, 11, 2)),
        generation: 7,
        remaining_hold_down_ns: 0,
        state: 1,
        ..hd
    };
    assert_eq!(
        standby.import_pba_leases(&[reassigned], t0 + 4_000_000_000),
        1,
        "standby hold-down transition must not poison generation against primary gen 7"
    );
    assert!(standby.audit_consistency("pba-standby-gen").violations.is_empty());
}

#[test]
fn pba_geometry_widening_blocks_both_prior_subscribers_until_max_hold_down_20018() {
    let v4_ips = [Ipv4Addr::new(203, 0, 113, 93)];
    let pool_ips: Arc<[IpAddr]> = vec![IpAddr::V4(v4_ips[0])].into();
    let t0 = 100_000_000_000u64;
    let hd_ns = 60 * 1_000_000_000u64;

    // Old pool: block_size = 64 -> two blocks [10000..10063] and [10064..10127].
    let prev = PortAllocator::new_with_pba_ips(
        pool_ips.clone(),
        10000,
        10127,
        PbaConfig {
            block_size: 64,
            max_blocks_per_host: 1,
            active_block_timeout_ns: 0,
            block_hold_down_ns: hd_ns,
            port_overloading_factor: 1,
            ..PbaConfig::default()
        },
    );
    let sub1 = IpAddr::V4(Ipv4Addr::new(100, 64, 12, 1));
    let sub2 = IpAddr::V4(Ipv4Addr::new(100, 64, 12, 2));
    let f1 = SourceNatFlowKey {
        protocol: 17,
        src_ip: sub1,
        src_port: 40001,
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
        dst_port: 53,
        routing_scope: 0,
    };
    let f2 = SourceNatFlowKey {
        src_ip: sub2,
        ..f1
    };
    let t1 = prev
        .allocate(&AllocRequest {
            flow: f1,
            family_addresses: PoolAddressFamily::V4(&v4_ips),
            family_offset: 0,
            address_persistent: false,
            persistent: None,
            now_ns: t0,
            holder: NatHolder::Worker(0),
            egress_scope: 0,
            mint_from_zone: None,
            pcp_scope: None,
            excluded: None,
        })
        .expect("sub1 block");
    let t2 = prev
        .allocate(&AllocRequest {
            flow: f2,
            family_addresses: PoolAddressFamily::V4(&v4_ips),
            family_offset: 0,
            address_persistent: false,
            persistent: None,
            now_ns: t0 + 10 * 1_000_000_000,
            holder: NatHolder::Worker(0),
            egress_scope: 0,
            mint_from_zone: None,
            pcp_scope: None,
            excluded: None,
        })
        .expect("sub2 block");
    // Release sub1 at t0+1s (hold_down until t0+61s), sub2 at t0+20s (hold_down until t0+80s).
    assert!(prev.release_flow(f1, t1, t0 + 1_000_000_000, NatHolder::Worker(0)));
    assert!(prev.release_flow(f2, t2, t0 + 20 * 1_000_000_000, NatHolder::Worker(0)));
    let _ = prev.drain_nat_logs(64);

    // Widen block_size 64 -> 128 at t0+25s: merges BOTH old blocks into [10000..10127].
    let next = PortAllocator::new_with_pba_ips(
        pool_ips,
        10000,
        10127,
        PbaConfig {
            block_size: 128,
            max_blocks_per_host: 1,
            active_block_timeout_ns: 0,
            block_hold_down_ns: hd_ns,
            port_overloading_factor: 1,
            ..PbaConfig::default()
        },
    );
    let mut map = FxHashMap::default();
    map.insert(0usize, 0usize);
    let _ = next.reseed_retained_from(&prev, &map, t0 + 25 * 1_000_000_000);

    // Exactly 2 BlockFree records emitted (one per abandoned 64-port block).
    let reseed_logs = next.drain_nat_logs(64);
    assert_eq!(
        reseed_logs
            .iter()
            .filter(|e| e.kind == NatLogKind::BlockFree)
            .count(),
        2
    );

    // Neither sub1 NOR sub2 may claim the merged 128-port block before max(t0+61s, t0+80s) = t0+80s!
    for (label, who, ts) in [
        ("sub1 before T1", sub1, t0 + 30 * 1_000_000_000),
        ("sub1 between T1 and T2", sub1, t0 + 70 * 1_000_000_000),
        ("sub2 before T2", sub2, t0 + 70 * 1_000_000_000),
    ] {
        let f_try = SourceNatFlowKey { src_ip: who, ..f1 };
        assert!(
            next.allocate(&AllocRequest {
                flow: f_try,
                family_addresses: PoolAddressFamily::V4(&v4_ips),
                family_offset: 0,
                address_persistent: false,
                persistent: None,
                now_ns: ts,
                holder: NatHolder::Worker(0),
                egress_scope: 0,
                mint_from_zone: None,
                pcp_scope: None,
                excluded: None,
            })
            .is_err(),
            "{label} must be blocked by merged geometry-change quarantine"
        );
    }
    assert!(next.audit_consistency("pba-widen").violations.is_empty());

    // After max(T1, T2) = t0+80s, block becomes claimable cleanly with ZERO duplicate BlockFree.
    let _ = next.drain_nat_logs(64);
    let _ = next
        .allocate(&AllocRequest {
            flow: f1,
            family_addresses: PoolAddressFamily::V4(&v4_ips),
            family_offset: 0,
            address_persistent: false,
            persistent: None,
            now_ns: t0 + 81 * 1_000_000_000,
            holder: NatHolder::Worker(0),
            egress_scope: 0,
            mint_from_zone: None,
            pcp_scope: None,
            excluded: None,
        })
        .expect("merged block becomes claimable after max hold-down expiry");
    let post_logs = next.drain_nat_logs(64);
    assert_eq!(
        post_logs
            .iter()
            .filter(|e| e.kind == NatLogKind::BlockFree)
            .count(),
        0,
        "expired geometry-change quarantine must not emit duplicate BlockFree"
    );
    assert!(next.audit_consistency("pba-widen-after").violations.is_empty());
}

#[test]
fn pba_concurrent_synced_overload_respects_factor_and_avoids_port_bit_uaf_19964() {
    let v4_ips = [Ipv4Addr::new(203, 0, 113, 94)];
    let pool_ips: Arc<[IpAddr]> = vec![IpAddr::V4(v4_ips[0])].into();
    let cfg = PbaConfig {
        block_size: 64,
        max_blocks_per_host: 1,
        active_block_timeout_ns: 0,
        block_hold_down_ns: 0,
        port_overloading_factor: 2,
        ..PbaConfig::default()
    };
    let standby = Arc::new(PortAllocator::new_with_pba_ips(pool_ips, 10000, 10063, cfg));
    let sub = IpAddr::V4(Ipv4Addr::new(100, 64, 13, 1));
    let tup = TranslatedTuple {
        ip: IpAddr::V4(v4_ips[0]),
        port: 10010,
    };
    let t0 = 50_000_000_000u64;

    // Seed initial synced flow F0 on port 10010 (1 of factor=2 slots occupied).
    let f0 = SourceNatFlowKey {
        protocol: 6,
        src_ip: sub,
        src_port: 50000,
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
        dst_port: 443,
        routing_scope: 0,
    };
    assert!(standby.reserve_flow_maybe_persistent(
        f0,
        tup,
        0,
        false,
        t0,
        NatHolder::Worker(0),
        None,
        false,
        &mut None,
    ));

    // Race 8 threads trying to synced-overload 8 distinct remotes onto the same
    // port 10010 at the factor=2 boundary: AT MOST ONE may succeed!
    let barrier = Arc::new(std::sync::Barrier::new(8));
    let mut handles = Vec::new();
    for idx in 0..8u8 {
        let alloc = Arc::clone(&standby);
        let b = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            let f = SourceNatFlowKey {
                protocol: 6,
                src_ip: sub,
                src_port: 50001 + u16::from(idx),
                dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10 + idx)),
                dst_port: 443,
                routing_scope: 0,
            };
            b.wait();
            let ok = alloc.reserve_flow_maybe_persistent(
                f,
                tup,
                0,
                false,
                t0 + 1,
                NatHolder::Worker(0),
                None,
                false,
                &mut None,
            );
            (ok, f)
        }));
    }
    let mut winners = Vec::new();
    for h in handles {
        let (ok, f) = h.join().unwrap();
        if ok {
            winners.push(f);
        }
    }
    assert_eq!(
        winners.len(),
        1,
        "concurrent synced overloads at factor=2 must admit exactly 1 additional flow"
    );

    // Releasing F0 while winner F_win is still live MUST keep port 10010 occupied.
    assert!(standby.release_flow(f0, tup, t0 + 2, NatHolder::Worker(0)));
    assert_eq!(
        standby.shared.occupancy[0].occupied_count(),
        1,
        "releasing sibling F0 must not clear occupancy bit while winner is live"
    );
    // Releasing winner frees the port bit cleanly.
    assert!(standby.release_flow(winners[0], tup, t0 + 3, NatHolder::Worker(0)));
    assert_eq!(standby.shared.occupancy[0].occupied_count(), 0);
}
