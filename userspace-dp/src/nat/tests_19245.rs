//! #19245: large-range NAT pools (`range > SMALL_POOL_QUARANTINE_MAX_RANGE`)
//! must retain ZERO recycle-ring tokens and perform O(1) lock-free port frees.
//!
//! After `#16011` replaced the monotonic fresh-port cursor with an exhaustive
//! keyed bitmap probe over `0..self.range`, large pools never drained
//! `RecycleRing::queue`. Combined with `#16035`'s unconditional repeat-free
//! stamp scan (`queue.iter_mut().find(...)`), warming a default 64,512-port
//! pool retained up to 64,512 16-byte tokens (~1–2 MiB per address, 128x the
//! `#6812` 1-bit/slot bitmap budget) and turned every subsequent `release_flow`
//! into an O(range) linear scan under BOTH the per-address `recycle` mutex and
//! the pool-wide `live` write lock.

use super::allocator::{DeterministicV4, PoolAddressFamily, PortAllocator, TranslatedTuple};
use super::source::{PersistentNatPermit, SourceNatFlowKey};
use super::*;
use std::net::{IpAddr, Ipv4Addr};

const POOL: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 1);
const T0: u64 = 1_000_000_000_000;
const QUARANTINE_NS: u64 = super::allocator::PAT_PORT_QUARANTINE_NS_FOR_TEST;
const SMALL_MAX: u32 = super::allocator::SMALL_POOL_QUARANTINE_MAX_RANGE_FOR_TEST;

fn flow(idx: u32) -> SourceNatFlowKey {
    SourceNatFlowKey {
        protocol: 17,
        src_ip: IpAddr::V4(Ipv4Addr::new(
            10,
            ((idx >> 16) & 0xff) as u8,
            ((idx >> 8) & 0xff) as u8,
            (idx & 0xff) as u8,
        )),
        dst_ip: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        src_port: 1024 + (idx % 60_000) as u16,
        dst_port: 53,
        routing_scope: 0,
    }
}

fn alloc_at(alloc: &PortAllocator, f: SourceNatFlowKey, now_ns: u64) -> TranslatedTuple {
    let addrs = [POOL];
    alloc
        .allocate_translation(
            f,
            PoolAddressFamily::V4(&addrs),
            0,
            false,
            false,
            PersistentNatPermit::TargetHostPort,
            0,
            0,
            now_ns,
            NatHolder::Untracked,
            0,
        )
        .expect("allocation must succeed")
}

fn alloc_err_at(alloc: &PortAllocator, f: SourceNatFlowKey, now_ns: u64) -> bool {
    let addrs = [POOL];
    alloc
        .allocate_translation(
            f,
            PoolAddressFamily::V4(&addrs),
            0,
            false,
            false,
            PersistentNatPermit::TargetHostPort,
            0,
            0,
            now_ns,
            NatHolder::Untracked,
            0,
        )
        .is_err()
}

/// #19245 acceptance: warm ALL 64,512 ports of a default-range allocator
/// (`PortAllocator::new(1, 1024, 65535)`) via real `allocate_translation` +
/// `release_flow`, then run subsequent allocate/release waves and assert:
/// - zero retained recycle-ring tokens (`len == 0`)
/// - zero recycle-ring heap bytes (`heap_bytes == 0`, strictly within `#6812`)
/// - zero `recycle` mutex acquisitions (`recycle_lock_acquisitions == 0`, O(1)
///   lock-free port free and claim)
/// - immediate reclaimability of freed ports via `#16011` keyed probe with no
///   quarantine delay and zero recycled-phase walks.
#[test]
fn default_large_pool_warm_all_ports_zero_ring_tokens_and_o1_free_19245() {
    const RANGE: usize = 64_512;
    let alloc = PortAllocator::new(1, 1024, 65535);

    // Wave 1: occupy every single port in 1024..=65535 simultaneously so all
    // 64,512 ports are guaranteed to be warmed once, then release every flow.
    let mut live: Vec<(SourceNatFlowKey, TranslatedTuple)> = Vec::with_capacity(RANGE);
    for idx in 0..RANGE as u32 {
        let f = flow(idx);
        let t = alloc_at(&alloc, f, T0);
        live.push((f, t));
    }
    assert_eq!(alloc.debug_occupied_count(), RANGE);
    assert_eq!(alloc.debug_occupied_counter(0), RANGE as u32);
    assert!(
        alloc_err_at(&alloc, flow(RANGE as u32 + 1), T0),
        "fixture: all 64,512 ports must be occupied before warm-up release"
    );

    for (idx, (f, t)) in live.drain(..).enumerate() {
        assert!(
            alloc.release_flow(f, t, T0 + idx as u64 + 1, NatHolder::Untracked),
            "release of warmed port must succeed"
        );
    }
    assert_eq!(alloc.debug_occupied_count(), 0);
    assert_eq!(alloc.debug_occupied_counter(0), 0);
    assert_eq!(
        alloc.debug_recycle_ring_len(0),
        0,
        "#19245: warming all 64,512 ports on a default large pool must retain zero ring tokens"
    );
    assert_eq!(
        alloc.debug_recycle_ring_heap_bytes(0),
        0,
        "#19245: default large pool must allocate zero recycle-ring heap memory (#6812 budget)"
    );
    assert_eq!(
        alloc.debug_recycle_lock_acquisitions(0),
        0,
        "#19245: warm-up claims and releases on a default large pool must never lock `recycle`"
    );

    // Wave 2: post-warmup allocate+release cycles on the same allocator.
    // Pre-fix, EVERY release here linearly scanned up to 64,512 16-byte tokens
    // under both the per-address recycle mutex and the pool-wide live write lock.
    for idx in 0..4_096u32 {
        let f = flow(100_000 + idx);
        let t = alloc_at(&alloc, f, T0 + 1_000_000 + u64::from(idx));
        assert!(
            (1024..=65535).contains(&t.port),
            "reclaimed port must stay in range"
        );
        assert!(alloc.release_flow(f, t, T0 + 2_000_000 + u64::from(idx), NatHolder::Untracked));
    }

    let snap = alloc.snapshot();
    assert_eq!(alloc.debug_occupied_count(), 0);
    assert_eq!(alloc.debug_occupied_counter(0), 0);
    assert_eq!(
        alloc.debug_recycle_ring_len(0),
        0,
        "#19245: post-warmup releases on large pool must retain zero ring tokens"
    );
    assert_eq!(
        alloc.debug_recycle_ring_heap_bytes(0),
        0,
        "#19245: post-warmup large pool recycle ring must stay at zero heap bytes"
    );
    assert_eq!(
        alloc.debug_recycle_lock_acquisitions(0),
        0,
        "#19245: post-warmup claims and releases on a large pool must remain lock-free w.r.t. `recycle`"
    );
    assert_eq!(snap.recycle_scan_walks_total, 0);
    assert_eq!(snap.recycle_scan_pops_total, 0);
}

/// #19245 boundary pin: `SMALL_POOL_QUARANTINE_MAX_RANGE` (256) retains the
/// `#16035` small-pool quarantine ring with O(1) stamp updates and bounded
/// memory, while `SMALL_POOL_QUARANTINE_MAX_RANGE + 1` (257) retains zero ring
/// tokens and zero quarantine delay.
#[test]
fn small_pool_quarantine_boundary_and_o1_repeat_free_19245() {
    // At the small-pool ceiling (256 ports): quarantine holds all 256 ports
    // for PAT_PORT_QUARANTINE_NS, ring is bounded to <= 256 tokens, and repeat
    // frees refresh stamps in O(1) with zero queue scan steps.
    let small_high = 1024 + SMALL_MAX as u16 - 1;
    let small = PortAllocator::new(1, 1024, small_high);
    let mut small_live = Vec::with_capacity(SMALL_MAX as usize);
    for idx in 0..SMALL_MAX {
        let f = flow(idx);
        let t = alloc_at(&small, f, T0);
        small_live.push((f, t));
    }
    for (f, t) in small_live.drain(..) {
        assert!(small.release_flow(f, t, T0, NatHolder::Untracked));
    }
    assert_eq!(small.debug_recycle_ring_len(0), SMALL_MAX as usize);
    assert!(
        small.debug_recycle_lock_acquisitions(0) >= u64::from(SMALL_MAX) * 2,
        "non-vacuous control: small-pool claims and releases must exercise `recycle`"
    );
    assert!(
        small.debug_recycle_ring_heap_bytes(0) <= 4096,
        "#19245: 256-port small-pool recycle state must stay tiny, got {} bytes",
        small.debug_recycle_ring_heap_bytes(0)
    );
    assert!(
        alloc_err_at(&small, flow(10_000), T0 + QUARANTINE_NS - 1),
        "#16035: all 256 small-pool ports must stay quarantined until delay elapses"
    );

    // After quarantine expires, allocate all 256 ports again and release them
    // a second time (repeat-free over every already-queued token).
    let t1 = T0 + QUARANTINE_NS;
    for idx in 0..SMALL_MAX {
        let f = flow(20_000 + idx);
        let t = alloc_at(&small, f, t1);
        small_live.push((f, t));
    }
    for (f, t) in small_live.drain(..) {
        assert!(small.release_flow(f, t, t1 + 10, NatHolder::Untracked));
    }
    assert_eq!(small.debug_recycle_ring_len(0), SMALL_MAX as usize);
    assert!(
        small.debug_recycle_lock_acquisitions(0) >= u64::from(SMALL_MAX) * 4,
        "non-vacuous control: second small-pool wave must continue refreshing `recycle`"
    );
    assert!(
        alloc_err_at(&small, flow(30_000), t1 + 10 + QUARANTINE_NS - 1),
        "#16035: refreshed stamp must hold quarantine through the second window"
    );
    // After the second window elapses, allocate and rollback unpublished
    // (#19166): the port must be immediately reusable with no stale quarantine.
    let t2 = t1 + 10 + QUARANTINE_NS;
    let f_rb = flow(30_001);
    let t_rb = alloc_at(&small, f_rb, t2);
    assert!(small.rollback_flow(f_rb, t_rb, t2, NatHolder::Untracked));
    let _reclaimed = alloc_at(&small, flow(30_002), t2);

    // One port above the ceiling (257 ports): large-pool fast path — zero
    // retained ring tokens, zero ring heap bytes, zero quarantine delay.
    let large_count = SMALL_MAX + 1;
    let large_high = 1024 + large_count as u16 - 1;
    let large = PortAllocator::new(1, 1024, large_high);
    let mut large_live = Vec::with_capacity(large_count as usize);
    for idx in 0..large_count {
        let f = flow(40_000 + idx);
        let t = alloc_at(&large, f, T0);
        large_live.push((f, t));
    }
    for (f, t) in large_live.drain(..) {
        assert!(large.release_flow(f, t, T0, NatHolder::Untracked));
    }
    assert_eq!(
        large.debug_recycle_ring_len(0),
        0,
        "#19245: range 257 (> SMALL_POOL_QUARANTINE_MAX_RANGE) must retain zero ring tokens"
    );
    assert_eq!(large.debug_recycle_ring_heap_bytes(0), 0);
    assert_eq!(large.debug_recycle_lock_acquisitions(0), 0);
    let immediate = alloc_at(&large, flow(50_000), T0);
    assert!((1024..=large_high).contains(&immediate.port));
}

/// #19245 + #14625 + #16011 parity: on a large (64,512-port) pool flipped from
/// deterministic mode to round-robin PAT, a released deterministic port is
/// still reclaimable by PAT via `#16011`'s keyed bitmap probe with ZERO
/// recycle-ring tokens retained.
#[test]
fn large_pool_det_to_pat_flip_reclaims_without_ring_tokens_19245() {
    let alloc = PortAllocator::new(1, 1024, 65535);
    let pool = [POOL];
    let subscriber = Ipv4Addr::new(100, 64, 0, 0);
    let det = DeterministicV4 {
        block_size: 512,
        blocks_per_ip: 126,
        host_base: u32::from(subscriber),
        host_count: 126,
    };

    // Claim deterministic port 1024 for subscriber 0, then mark every OTHER
    // port in 1025..=65535 occupied out-of-band so 1024 is the sole free port
    // once released.
    let det_flow = SourceNatFlowKey {
        protocol: 6,
        src_ip: IpAddr::V4(subscriber),
        dst_ip: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        src_port: 40_000,
        dst_port: 443,
        routing_scope: 0,
    };
    let det_tuple = alloc
        .allocate_deterministic_v4(det_flow, &pool, det, subscriber, NatHolder::Untracked)
        .expect("deterministic claim must succeed");
    assert_eq!(det_tuple.port, 1024);
    for port in 1025..=65535u16 {
        alloc.debug_seed_owner(0, IpAddr::V4(POOL), port);
    }
    assert_eq!(alloc.debug_occupied_count(), 64_512);

    // Release the deterministic flow: bit clears, zero ring tokens retained.
    assert!(alloc.release_flow(det_flow, det_tuple, T0, NatHolder::Untracked));
    assert_eq!(alloc.debug_occupied_count(), 64_511);
    assert_eq!(alloc.debug_recycle_ring_len(0), 0);
    assert_eq!(alloc.debug_recycle_ring_heap_bytes(0), 0);

    // Mode flip to PAT: the keyed bitmap probe must reclaim port 1024 directly
    // even though the recycle ring is empty.
    let pat_tuple = alloc_at(&alloc, flow(90_000), T0);
    assert_eq!(
        pat_tuple.port, 1024,
        "#19245 + #14625 + #16011: PAT keyed probe must reclaim the freed large-pool \
         deterministic port directly from the bitmap without any recycle-ring token"
    );
}
