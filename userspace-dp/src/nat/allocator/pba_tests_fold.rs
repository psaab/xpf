//! Wave 2 hostile-review fold regression tests for PBA/HA/overload invariants
//! (`#19964`, `#20017`, `#20018`, `#20162`).

use super::natlog::{CacheAlignedAtomicU64, NATLOG_SHARDS, NATLOG_SHARD_CAP, NatLogKind};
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
        logs.iter().all(|ev| ev.kind_enum() != Some(NatLogKind::BlockFree)),
        "stealing an imported hold-down must not emit a spurious BlockFree: {logs:?}"
    );

    // Verify `u64::MAX` hold-down clamping in `PbaAddrGrid` never collides with
    // the all-Owned `u64::MAX` sentinel (#20162).
    let grid = PbaAddrGrid::new(10000, 10063, 64);
    let occ = AddressOccupancy::new(10000, 64);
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
    assert_eq!(standby.import_pba_leases(&[hd.clone()], t0), 1);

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
        ..hd.clone()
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
            .filter(|e| e.kind_enum() == Some(NatLogKind::BlockFree))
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
            .filter(|e| e.kind_enum() == Some(NatLogKind::BlockFree))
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

#[test]
fn pba_imported_idle_timeout_low_uptime_standby_20699() {
    let sec = 1_000_000_000u64;
    let ext_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 140));
    let pool_ips: Arc<[IpAddr]> = vec![ext_ip].into();
    let cfg = PbaConfig {
        block_size: 64,
        max_blocks_per_host: 2,
        active_block_timeout_ns: 300 * sec,
        block_hold_down_ns: 60 * sec,
        port_overloading_factor: 1,
    };
    let sub_idle = IpAddr::V4(Ipv4Addr::new(100, 64, 50, 1));
    let sub_active = IpAddr::V4(Ipv4Addr::new(100, 64, 50, 2));
    let idle_rec = PbaBlockSyncRecord {
        subscriber_ip: sub_idle,
        routing_scope: 0,
        external_ip: ext_ip,
        port_low: 10000,
        port_high: 10063,
        generation: 10,
        remaining_active_ns: 10 * sec,
        remaining_hold_down_ns: 0,
        state: PBA_STATE_ACTIVE,
    };
    let active_rec = PbaBlockSyncRecord {
        subscriber_ip: sub_active,
        routing_scope: 0,
        external_ip: ext_ip,
        port_low: 10064,
        port_high: 10127,
        generation: 11,
        remaining_active_ns: 10 * sec,
        remaining_hold_down_ns: 0,
        state: PBA_STATE_ACTIVE,
    };

    // Import identical records at low monotonic uptime (60s < 290s elapsed) and
    // high monotonic uptime (400s > 290s elapsed).
    let low_standby = PortAllocator::new_with_pba_ips(pool_ips.clone(), 10000, 10127, cfg);
    let high_standby = PortAllocator::new_with_pba_ips(pool_ips.clone(), 10000, 10127, cfg);
    assert_eq!(
        low_standby.import_pba_leases(&[idle_rec.clone(), active_rec.clone()], 60 * sec),
        2
    );
    assert_eq!(
        high_standby.import_pba_leases(&[idle_rec.clone(), active_rec], 400 * sec),
        2
    );

    // Active-port control on low-uptime standby: reserve a live flow in sub_active's block.
    let active_flow = SourceNatFlowKey {
        protocol: 6,
        src_ip: sub_active,
        src_port: 41000,
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
        dst_port: 443,
        routing_scope: 0,
    };
    let active_tup = TranslatedTuple {
        ip: ext_ip,
        port: 10065,
    };
    assert!(low_standby.reserve_flow_maybe_persistent(
        active_flow,
        active_tup,
        0,
        false,
        60 * sec,
        NatHolder::Worker(0),
        None,
        false,
        &mut None,
    ));

    // At +9s, neither idle block has expired yet.
    low_standby.sweep_pba_expired(69 * sec);
    high_standby.sweep_pba_expired(409 * sec);
    assert_eq!(low_standby.pba_snapshot().pba_quarantined_blocks, 0);
    assert_eq!(high_standby.pba_snapshot().pba_quarantined_blocks, 0);

    // Promotion + export at +4s preserves exact remaining active lifetime on a
    // freshly booted standby before any local activity resets the timer.
    let promo_standby = PortAllocator::new_with_pba_ips(pool_ips, 10000, 10127, cfg);
    assert_eq!(promo_standby.import_pba_leases(&[idle_rec], 60 * sec), 1);
    assert_eq!(promo_standby.promote_imported_pba_leases(), 1);
    let exported = promo_standby.export_pba_leases(64 * sec);
    assert_eq!(exported.len(), 1);
    assert_eq!(
        exported[0].remaining_active_ns,
        6 * sec,
        "promoted idle block must export exact remaining active lifetime"
    );
    promo_standby.sweep_pba_expired(70 * sec);
    assert_eq!(
        promo_standby.pba_snapshot().pba_quarantined_blocks,
        1,
        "promoted idle block must enter hold-down after the remaining 10s"
    );

    // At +10s (70s and 410s), BOTH low-uptime and high-uptime standbys move
    // the idle block into hold-down, while the active-port control stays ACTIVE.
    low_standby.sweep_pba_expired(70 * sec);
    high_standby.sweep_pba_expired(410 * sec);
    assert_eq!(
        low_standby.pba_snapshot().pba_quarantined_blocks,
        1,
        "low-uptime standby (60s) must expire idle block at 70s, not 300s"
    );
    assert_eq!(
        low_standby.pba_snapshot().pba_active_blocks,
        1,
        "active-port control block must remain ACTIVE"
    );
    assert_eq!(
        high_standby.pba_snapshot().pba_quarantined_blocks,
        2,
        "high-uptime standby (400s) must expire both idle blocks at 410s"
    );

    // Releasing the active port resets the idle timer to the full 300s from release.
    assert!(low_standby.release_flow(active_flow, active_tup, 80 * sec, NatHolder::Worker(0)));
    low_standby.sweep_pba_expired(379 * sec);
    assert_eq!(low_standby.pba_snapshot().pba_active_blocks, 1);
    low_standby.sweep_pba_expired(380 * sec);
    assert_eq!(low_standby.pba_snapshot().pba_active_blocks, 0);
}

#[test]
fn pba_disabled_and_interface_allocators_reserve_zero_log_slots_20782() {
    use crate::nat::iface_registry::InterfaceNatAllocators;

    // 256 placeholder default allocators + 256 retained interface-PAT allocators
    // must reserve zero attribution log ring slots.
    let defaults: Vec<PortAllocator> = (0..256).map(|_| PortAllocator::default()).collect();
    let default_slots: usize = defaults
        .iter()
        .map(PortAllocator::debug_pba_reserved_log_slots)
        .sum();
    assert_eq!(
        default_slots, 0,
        "placeholder default allocators must reserve 0 event ring slots"
    );

    let iface_reg = InterfaceNatAllocators::default();
    let mut iface_slots = 0usize;
    for i in 0..256u16 {
        let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, (i & 0xff) as u8));
        let alloc = iface_reg
            .allocator_for(ip)
            .expect("interface allocator within cap");
        iface_slots += alloc.debug_pba_reserved_log_slots();
    }
    assert_eq!(
        iface_slots, 0,
        "256 disabled interface-PAT allocators must reserve 0 event ring slots"
    );

    // An enabled PBA pool eagerly preallocates all 16 * 512 = 8192 slots at setup
    // and retains pending logs across both PBA-to-PBA and PBA-to-disabled edits.
    let ext_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 141));
    let pool_ips: Arc<[IpAddr]> = vec![ext_ip].into();
    let pba_cfg = PbaConfig {
        block_size: 64,
        max_blocks_per_host: 2,
        active_block_timeout_ns: 0,
        block_hold_down_ns: 0,
        port_overloading_factor: 1,
    };
    let active_pool = PortAllocator::new_with_pba_ips(pool_ips.clone(), 10000, 10127, pba_cfg);
    assert_eq!(
        active_pool.debug_pba_reserved_log_slots(),
        NATLOG_SHARDS * NATLOG_SHARD_CAP,
        "enabled PBA pool must eagerly preallocate 8192 event slots"
    );
    let ev = active_pool.emit_test_nat_log(1_000_000_000);

    // Edit to disabled successor must carry pending records cleanly.
    let disabled_next =
        PortAllocator::new_with_pba_ips(pool_ips, 10000, 10127, PbaConfig::default());
    assert_eq!(disabled_next.debug_pba_reserved_log_slots(), 0);
    disabled_next.carry_pba_logs_and_abandon_from(&active_pool, 2_000_000_000);
    let drained = disabled_next.drain_nat_logs(16);
    assert_eq!(drained, vec![ev]);
}

#[test]
fn pba_pool_exhausted_rate_limit_is_monotonic_20837() {
    let sec = 1_000_000_000u64;
    let ring = NatLogRing::new();
    let mk = |ts_sec: u64| {
        NatLogEvent::new(
            NatLogKind::PoolExhausted,
            IpAddr::V4(Ipv4Addr::new(100, 64, 60, 1)),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 142)),
            0,
            0,
            0,
            0,
            ts_sec * sec,
        )
    };

    // Out-of-order 101, 100, 101, 102 must emit only 101 and 102.
    for ts in [101u64, 100, 101, 102] {
        ring.emit_pool_exhausted_rate_limited(mk(ts));
    }
    let mut drained = ring.drain(16);
    drained.sort_by_key(|e| e.timestamp_ns);
    let secs: Vec<u64> = drained.iter().map(|e| e.timestamp_ns / sec).collect();
    assert_eq!(
        secs,
        vec![101, 102],
        "delayed second 100 must not roll clock backwards to reopen second 101"
    );

    // Legitimate first timestamp of 0 must still emit once and suppress duplicate 0.
    let zero_ring = NatLogRing::new();
    zero_ring.emit_pool_exhausted_rate_limited(mk(0));
    zero_ring.emit_pool_exhausted_rate_limited(mk(0));
    zero_ring.emit_pool_exhausted_rate_limited(mk(1));
    let mut zero_drained = zero_ring.drain(16);
    zero_drained.sort_by_key(|e| e.timestamp_ns);
    let zero_secs: Vec<u64> = zero_drained.iter().map(|e| e.timestamp_ns / sec).collect();
    assert_eq!(zero_secs, vec![0, 1]);
}

#[test]
fn pba_tied_hold_down_refresh_avoids_quadratic_grid_scans_20905() {
    let sec = 1_000_000_000u64;
    let ext_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 143));
    let pool_ips: Arc<[IpAddr]> = vec![ext_ip].into();
    let num_blocks = 64usize;
    let block_size = 16u16;
    let port_low = 10000u16;
    let port_high = port_low + (num_blocks as u16) * block_size - 1;
    let cfg = PbaConfig {
        block_size,
        max_blocks_per_host: 1,
        active_block_timeout_ns: 0,
        block_hold_down_ns: 60 * sec,
        port_overloading_factor: 1,
    };
    let alloc = PortAllocator::new_with_pba_ips(pool_ips, port_low, port_high, cfg);

    let make_records = |gen_val: u64, rem_hd_ns: u64| -> Vec<PbaBlockSyncRecord> {
        (0..num_blocks)
            .map(|i| {
                let lo = port_low + (i as u16) * block_size;
                PbaBlockSyncRecord {
                    subscriber_ip: IpAddr::V4(Ipv4Addr::new(100, 64, 70, (i + 1) as u8)),
                    routing_scope: 0,
                    external_ip: ext_ip,
                    port_low: lo,
                    port_high: lo + block_size - 1,
                    generation: gen_val,
                    remaining_active_ns: 0,
                    remaining_hold_down_ns: rem_hd_ns,
                    state: PBA_STATE_HOLD_DOWN,
                }
            })
            .collect()
    };

    // Initial bulk import of B tied hold-down slots ending at 160s.
    let recs_init = make_records(1, 60 * sec);
    assert_eq!(alloc.import_pba_leases(&recs_init, 100 * sec), num_blocks as u64);
    assert_eq!(alloc.debug_pba_full_until_ns(), vec![160 * sec]);
    assert_eq!(alloc.debug_pba_min_hold_down_scan_visits(), 0);
    assert_eq!(alloc.debug_pba_claim_slot_visits(), 0);

    // Refresh all B tied records twice with identical deadline 160s: zero scans.
    let recs_ref1 = make_records(1, 50 * sec);
    assert_eq!(alloc.import_pba_leases(&recs_ref1, 110 * sec), num_blocks as u64);
    let recs_ref2 = make_records(1, 40 * sec);
    assert_eq!(alloc.import_pba_leases(&recs_ref2, 120 * sec), num_blocks as u64);
    assert_eq!(alloc.debug_pba_full_until_ns(), vec![160 * sec]);
    assert_eq!(
        alloc.debug_pba_min_hold_down_recomputes(),
        0,
        "equal-deadline refreshes of tied hold-down slots must not rescan the grid"
    );
    assert_eq!(alloc.debug_pba_min_hold_down_scan_visits(), 0);
    assert_eq!(alloc.debug_pba_claim_slot_visits(), 0);

    // Advance all B tied records to 200s: at most 1 recompute scan (linear B visits, not B^2).
    let recs_later = make_records(2, 80 * sec);
    assert_eq!(alloc.import_pba_leases(&recs_later, 120 * sec), num_blocks as u64);
    assert_eq!(alloc.debug_pba_full_until_ns(), vec![200 * sec]);
    assert_eq!(alloc.debug_pba_min_hold_down_recomputes(), 1);
    assert_eq!(alloc.debug_pba_min_hold_down_scan_visits(), num_blocks as u64);

    // Install a unique earliest deadline (180s) on slot 0, then advance it to 220s
    // and verify the minimum advances back to 200s accurately.
    let mut earliest = recs_later[0].clone();
    earliest.generation = 3;
    earliest.remaining_hold_down_ns = 60 * sec; // 120 + 60 = 180s
    assert_eq!(alloc.import_pba_leases(&[earliest.clone()], 120 * sec), 1);
    assert_eq!(alloc.debug_pba_full_until_ns(), vec![180 * sec]);
    assert_eq!(alloc.debug_pba_min_hold_down_recomputes(), 1);

    earliest.generation = 4;
    earliest.remaining_hold_down_ns = 100 * sec; // 120 + 100 = 220s
    assert_eq!(alloc.import_pba_leases(&[earliest], 120 * sec), 1);
    assert_eq!(alloc.debug_pba_full_until_ns(), vec![200 * sec]);
    assert_eq!(alloc.debug_pba_min_hold_down_recomputes(), 2);
    assert_eq!(alloc.debug_pba_claim_slot_visits(), 0);
}
