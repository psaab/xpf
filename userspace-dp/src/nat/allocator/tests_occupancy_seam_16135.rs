//! #16135 seam tests: `AddressOccupancy` driven WITHOUT a `PortAllocator`.
//!
//! Before the split every occupancy behaviour was only reachable through
//! the facade or its `#[cfg(test)]` debug accessors. These cells pin the
//! moved module's contract directly: fresh-cursor claim, FIFO recycle
//! (oldest-freed first, #3011), reserve / already-held rejection, the
//! deterministic block probe (#9902), and port/offset range rejection.
//! They do NOT cover retain-on-collision (a recycled token whose bit is
//! already set being re-queued, 062-10) or the exhausted-address
//! short-circuit counters (`recycle_scan_pops` / `recycle_scan_walks`);
//! that coverage stays with the facade-level tests in tests_pool.rs.
//! Reverting the split (or re-inlining occupancy into the facade) breaks
//! these at compile time; changing FIFO/atomic behaviour breaks them at
//! run time.

use super::occupancy::{AddressOccupancy, RecycleRing, SMALL_POOL_QUARANTINE_MAX_RANGE};

#[test]
fn occupancy_seam_claims_fresh_then_recycles_fifo_16135() {
    // #16011: seeded claim with distinct keys; the SET of fresh ports is
    // the whole range (order is keyed, not ascending), then the FIFO
    // ring drains oldest-freed first once every offset is occupied/free.
    let occ = AddressOccupancy::new(1024, 4);
    let mut fresh: Vec<u16> = (0..4u64)
        .map(|k| occ.claim_seeded(k, 0xA5A5).expect("fresh port"))
        .collect();
    fresh.sort_unstable();
    assert_eq!(
        fresh,
        vec![1024, 1025, 1026, 1027],
        "fresh claims must cover the range exactly once"
    );
    assert_eq!(
        occ.claim_seeded(99, 0xA5A5),
        None,
        "full address claims nothing"
    );
    // Free in reverse order; FIFO must hand back oldest-freed first via
    // the probe (the freed offsets are the only free ones).
    assert!(occ.free_recycle(1025));
    assert!(occ.free_recycle(1024));
    // #16011: keyed probe reaches freed offsets in keyed order.
    let mut reused = vec![
        occ.claim_seeded(100, 0xA5A5).expect("freed port"),
        occ.claim_seeded(101, 0xA5A5).expect("freed port"),
    ];
    reused.sort_unstable();
    assert_eq!(reused, vec![1024, 1025]);
    assert_eq!(occ.claim_seeded(102, 0xA5A5), None);
    assert_eq!(occ.occupied_count(), 4);
}

#[test]
fn occupancy_seam_reserve_and_block_probe_16135() {
    let occ = AddressOccupancy::new(1024, 64);
    assert!(occ.reserve(1024));
    assert!(!occ.reserve(1024), "a held bit cannot be re-claimed");
    // #16011: keyed block probe claims a free port inside the block
    // (1024 is reserved); exact port is secret-dependent.
    let claimed = occ.claim_in_block(1024, 1087).expect("free port in block");
    assert!(
        (1025..=1087).contains(&claimed),
        "keyed claim must stay in block, got {claimed}"
    );
    assert_eq!(occ.claim_in_block(1024, 1024), None);
    assert!(occ.free_no_recycle(1024));
    assert_eq!(occ.claim_in_block(1024, 1024), Some(1024));
}

#[test]
fn occupancy_seam_port_of_rejects_out_of_range_16135() {
    let occ = AddressOccupancy::new(1024, 4);
    assert_eq!(occ.port_of(0), Some(1024));
    assert_eq!(occ.port_of(4), None, "#5660: out-of-range must not wrap");
    assert_eq!(occ.offset_of(1023), None);
    assert_eq!(occ.offset_of(1028), None);
}

const T0: u64 = 1_000_000_000_000;
const QUARANTINE_NS: u64 = 60_000_000_000;

/// #16035 fold (a): a repeat free of an already-queued port must move
/// its stamp to the LATEST free. Shape: claim both ports, free one
/// at T0 (token queued), re-claim its bit out-of-band via
/// `claim_in_block` (which ignores the ring), free it again at
/// T0+50s. Without the stamp update the token keeps T0 and becomes
/// claimable at T0+60s — 50 s before the second free's window ends.
/// With it, the ring yields nothing until T0+110s.
#[test]
fn repeat_free_refreshes_quarantine_stamp_16035() {
    let occ = AddressOccupancy::new(1024, 2);
    let p1 = occ.claim_seeded(1, 0xA5A5).expect("fresh 1");
    let _p2 = occ.claim_seeded(2, 0xA5A5).expect("fresh 2");
    assert!(occ.free_recycle_at(p1, T0));
    // Out-of-band reclaim of the same bit, then a second free.
    assert_eq!(occ.claim_in_block(p1, p1), Some(p1));
    assert!(occ.free_recycle_at(p1, T0 + 50_000_000_000));
    // Exactly one token, still quarantined at the FIRST stamp's expiry.
    assert_eq!(occ.claim_recycled_only_at(T0 + QUARANTINE_NS), None);
    assert_eq!(occ.claim_recycled_only_at(T0 + 110_000_000_000 - 1), None);
    assert_eq!(
        occ.claim_recycled_only_at(T0 + 110_000_000_000),
        Some(p1),
        "claimable only when the SECOND free's delay elapses"
    );
}

/// #16035 fold (d): a collision-retained token (popped, bit occupied
/// out-of-band, re-queued) must keep its dedup bit, so a later free
/// of the occupying bit updates the SAME token instead of pushing a
/// duplicate. Pre-fix requeue left the bit unset after the collision
/// pop unmarked it, and the ring ended with two tokens for one port.
#[test]
fn collision_requeue_keeps_dedup_bit_16035() {
    let occ = AddressOccupancy::new(1024, 2);
    let p1 = occ.claim_seeded(1, 0xA5A5).expect("fresh 1");
    let _p2 = occ.claim_seeded(2, 0xA5A5).expect("fresh 2");
    assert!(occ.free_recycle_at(p1, T0));
    // Out-of-band owner takes the bit while the token is queued.
    assert_eq!(occ.claim_in_block(p1, p1), Some(p1));
    // Ring walk at post-quarantine time: pops the token, CAS fails
    // (occupied), retains it.
    assert_eq!(occ.claim_recycled_only_at(T0 + QUARANTINE_NS), None);
    // The out-of-band owner frees: exactly one token must exist.
    assert!(occ.free_recycle_at(p1, T0 + QUARANTINE_NS));
    assert_eq!(
        occ.claim_recycled_only_at(T0 + 2 * QUARANTINE_NS),
        Some(p1),
        "the single retained token claims the port"
    );
    assert_eq!(
        occ.claim_recycled_only_at(T0 + 2 * QUARANTINE_NS),
        None,
        "no duplicate token may remain for the same port"
    );
}

/// #19245 occupancy seam: a full default-range (1024..=65535, 64,512 ports)
/// `AddressOccupancy` retains ZERO recycle-ring tokens, allocates ZERO
/// recycle-ring heap bytes, and performs ZERO `recycle` mutex acquisitions
/// after warming every port via claim+free. Also pins the 16-byte inline
/// `RecycleRing` footprint and small-pool O(1) quarantine lookup/stamp refresh
/// at the 256-port ceiling.
#[test]
fn occupancy_recycle_ring_size_and_direct_push_o1_19245() {
    assert!(
        std::mem::size_of::<RecycleRing>() <= 16,
        "#19245: RecycleRing inline footprint must stay <= 16 bytes, got {} bytes",
        std::mem::size_of::<RecycleRing>()
    );

    const DEFAULT_RANGE: u32 = 64_512;
    let occ = AddressOccupancy::new(1024, DEFAULT_RANGE);
    let mut claimed = Vec::with_capacity(DEFAULT_RANGE as usize);
    for k in 0..u64::from(DEFAULT_RANGE) {
        claimed.push(
            occ.claim_seeded(k, 0x19245)
                .expect("fresh default-range port"),
        );
    }
    assert_eq!(occ.occupied_count(), DEFAULT_RANGE as usize);
    assert_eq!(occ.claim_seeded(999_999, 0x19245), None);

    // Free every single port once (normal warm-up).
    for (idx, &port) in claimed.iter().enumerate() {
        assert!(occ.free_recycle_at(port, T0 + idx as u64));
    }
    assert_eq!(occ.occupied_count(), 0);
    assert_eq!(
        occ.recycle_lock_acquisitions
            .load(std::sync::atomic::Ordering::Relaxed),
        0,
        "#19245: large-range claim/free must never acquire the recycle mutex"
    );
    {
        let mut ring = occ.recycle.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(
            ring.len(),
            0,
            "#19245: large-range warm-up must retain zero recycle tokens"
        );
        assert_eq!(
            ring.heap_bytes(),
            0,
            "#19245: large-range recycle ring must allocate zero heap bytes (#6812 budget)"
        );
        // Direct push_at on a large range is also a zero-alloc O(1) no-op.
        assert!(!ring.push_at(1024, Some(0), T0 + 1));
        assert_eq!(ring.len(), 0);
        assert_eq!(ring.heap_bytes(), 0);
    }

    // Small-pool ceiling (`range == SMALL_POOL_QUARANTINE_MAX_RANGE == 256`):
    // repeat frees refresh stamps in O(1) and quarantine checks stay exact.
    let small = AddressOccupancy::new(1024, SMALL_POOL_QUARANTINE_MAX_RANGE);
    let mut small_ports = Vec::with_capacity(SMALL_POOL_QUARANTINE_MAX_RANGE as usize);
    for k in 0..u64::from(SMALL_POOL_QUARANTINE_MAX_RANGE) {
        small_ports.push(small.claim_seeded(k, 0x19245).expect("small port"));
    }
    for &p in &small_ports {
        assert!(small.free_recycle_at(p, T0));
    }
    // Re-claim out-of-band and re-free every port at T0 + 30s (repeat-free
    // stamp refresh on every single slot in a full 256-slot small ring).
    for &p in &small_ports {
        assert!(small.reserve(p));
        assert!(small.free_recycle_at(p, T0 + 30_000_000_000));
    }
    assert!(
        small
            .recycle_lock_acquisitions
            .load(std::sync::atomic::Ordering::Relaxed)
            >= u64::from(SMALL_POOL_QUARANTINE_MAX_RANGE) * 3,
        "non-vacuous control: small-pool claims and frees must exercise the recycle mutex"
    );
    {
        let ring = small.recycle.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(ring.len(), SMALL_POOL_QUARANTINE_MAX_RANGE as usize);
    }
    assert!(small.port_quarantined(small_ports[0], T0 + QUARANTINE_NS));
    assert!(small.port_quarantined(small_ports[0], T0 + 30_000_000_000 + QUARANTINE_NS - 1));
    assert!(!small.port_quarantined(small_ports[0], T0 + 30_000_000_000 + QUARANTINE_NS));
    assert_eq!(
        small.claim_seeded_filtered_at(
            0,
            0x19245,
            &|_| false,
            T0 + 30_000_000_000 + QUARANTINE_NS - 1
        ),
        None
    );
    let reclaimed = small
        .claim_seeded_filtered_at(0, 0x19245, &|_| false, T0 + 30_000_000_000 + QUARANTINE_NS)
        .expect("small port must be reclaimable once refreshed quarantine expires");
    // Claiming clears the port's quarantine stamp so an immediately following
    // unpublished free (stamp 0) cannot inherit a stale quarantine window.
    assert!(!small.port_quarantined(reclaimed, T0 + 30_000_000_000));
}
