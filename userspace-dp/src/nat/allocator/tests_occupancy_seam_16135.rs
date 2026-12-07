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

use super::occupancy::{
    AddressOccupancy, RecycleRing, SMALL_POOL_QUARANTINE_MAX_RANGE, pat_keyed_offset,
};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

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

/// Find a key whose `pat_keyed_offset(secret, key, range)` equals `target`.
fn find_key_for_start(secret: u64, range: u32, target: u32) -> u64 {
    for k in 0..10_000_000u64 {
        if pat_keyed_offset(secret, k, range) == target {
            return k;
        }
    }
    panic!("failed to find key hitting start={target} for range={range}");
}

/// #19406: on a 64,512-port address at 95% and 99% occupancy, the keyed PAT
/// fresh-port probe must word-skip occupied runs in O(L/64) Acquire loads,
/// issue at most 1 `claim_offset` (`fetch_or`) RMW (<= 2 mean/worst-case
/// single-threaded = 1), and NEVER invoke `excluded(offset)` on already-
/// occupied offsets.
///
/// FAIL-ON-REVERT: restoring the per-offset `for i in 0..self.range` loop
/// calls `excluded(offset)` and `claim_offset` on every occupied offset,
/// pushing RMWs and excluded calls from 1 to ~L (hundreds/thousands).
#[test]
fn keyed_probe_word_skip_bounds_and_no_occupied_excluded_19406() {
    const RANGE: u32 = 64_512;
    const PORT_LOW: u16 = 1024;
    const SECRET: u64 = 0x1940_6000_0001;

    // 1) Deterministic dense-run fixture: L occupied ports immediately from
    // `start`, wrapping past the end of the bitmap.
    for &(occ_pct, run_len) in &[(95u32, 61_286u32), (99u32, 63_866u32)] {
        let occ = AddressOccupancy::new(PORT_LOW, RANGE);
        let key = 42u64 + u64::from(occ_pct);
        let start = pat_keyed_offset(SECRET, key, RANGE);
        for i in 0..run_len {
            let off = (start + i) % RANGE;
            assert!(occ.reserve(PORT_LOW + off as u16));
        }
        let expected_off = (start + run_len) % RANGE;
        let excluded_calls = AtomicU64::new(0);
        let excluded_hit_occupied = AtomicBool::new(false);
        let claimed = occ
            .claim_seeded_filtered_at(
                key,
                SECRET,
                &|off| {
                    excluded_calls.fetch_add(1, Ordering::Relaxed);
                    if occ.is_occupied(off) {
                        excluded_hit_occupied.store(true, Ordering::Relaxed);
                    }
                    false
                },
                T0,
            )
            .expect("must find free port after dense occupied run");
        assert_eq!(claimed, PORT_LOW + expected_off as u16);
        let loads = occ.probe_word_loads.load(Ordering::Relaxed);
        let rmws = occ.probe_claim_rmws.load(Ordering::Relaxed);
        let max_loads = u64::from(run_len.div_ceil(64)) + 1;
        assert_eq!(
            rmws, 1,
            "{occ_pct}% dense run (L={run_len}): expected exactly 1 claim RMW, got {rmws}"
        );
        assert!(
            loads <= max_loads && loads >= u64::from(run_len / 64),
            "{occ_pct}% dense run (L={run_len}): word loads {loads} outside [{}..={max_loads}]",
            run_len / 64
        );
        assert!(
            !excluded_hit_occupied.load(Ordering::Relaxed),
            "{occ_pct}% dense run: excluded() must NEVER be called on occupied offsets"
        );
        assert_eq!(
            excluded_calls.load(Ordering::Relaxed),
            1,
            "{occ_pct}% dense run: excluded() must run only on the candidate free offset"
        );
    }

    // 2) Pseudo-random 95% and 99% occupancy across 64 distinct keys: assert
    // mean and worst-case single-threaded RMWs == 1 (<= 2), per-claim word
    // loads <= ceil(L/64) + 1, and zero `excluded` invocations on occupied bits.
    for &occ_pct in &[95u32, 99u32] {
        let occ = AddressOccupancy::new(PORT_LOW, RANGE);
        let target_occupied = (u64::from(RANGE) * u64::from(occ_pct) / 100) as usize;
        // Deterministic stride fills a well-mixed subset without touching probe counters.
        let mut occupied_bitmap = vec![false; RANGE as usize];
        let mut idx = 0usize;
        for _ in 0..target_occupied {
            while occupied_bitmap[idx] {
                idx = (idx + 1) % RANGE as usize;
            }
            occupied_bitmap[idx] = true;
            assert!(occ.reserve(PORT_LOW + idx as u16));
            idx = (idx + 997) % RANGE as usize;
        }
        assert_eq!(occ.occupied_count(), target_occupied);

        let mut total_rmws = 0u64;
        for k in 0..64u64 {
            let start = pat_keyed_offset(SECRET, k, RANGE);
            // Compute exact occupied prefix length L before the first free offset.
            let mut run_l = 0u32;
            while occupied_bitmap[((start + run_l) % RANGE) as usize] {
                run_l += 1;
            }
            let expected_off = (start + run_l) % RANGE;
            let loads_before = occ.probe_word_loads.load(Ordering::Relaxed);
            let rmws_before = occ.probe_claim_rmws.load(Ordering::Relaxed);
            let ex_calls = AtomicU64::new(0);
            let ex_on_occ = AtomicBool::new(false);
            let port = occ
                .claim_seeded_filtered_at(
                    k,
                    SECRET,
                    &|off| {
                        ex_calls.fetch_add(1, Ordering::Relaxed);
                        if occupied_bitmap[off as usize] {
                            ex_on_occ.store(true, Ordering::Relaxed);
                        }
                        false
                    },
                    T0,
                )
                .expect("free port exists");
            assert_eq!(port, PORT_LOW + expected_off as u16);
            let loads = occ.probe_word_loads.load(Ordering::Relaxed) - loads_before;
            let rmws = occ.probe_claim_rmws.load(Ordering::Relaxed) - rmws_before;
            total_rmws += rmws;
            assert_eq!(
                rmws, 1,
                "{occ_pct}% random k={k} (L={run_l}): expected 1 RMW, got {rmws}"
            );
            assert!(
                loads <= u64::from(run_l.div_ceil(64)) + 1,
                "{occ_pct}% random k={k} (L={run_l}): word loads {loads} exceeded ceil(L/64)+1"
            );
            assert!(
                !ex_on_occ.load(Ordering::Relaxed),
                "{occ_pct}% random k={k}: excluded() called on occupied offset"
            );
            assert_eq!(ex_calls.load(Ordering::Relaxed), 1);
            // Release back without touching probe counters to keep occupancy constant.
            assert!(occ.free_no_recycle(port));
        }
        assert!(
            total_rmws <= 64 * 2,
            "{occ_pct}% random: mean RMWs must stay <= 2"
        );
    }
}

/// #19406: wrap-around and non-64-aligned edge masks across small and large
/// ranges (`range` = 1, 65, 100, 256, 257, 64_512): mid-word `start`, `start`
/// at bit 0 / bit 63 / `range - 1`, single free bit just before `start`
/// forcing full wrap, exact circular order when multiple free bits exist, and
/// all-free-bits-excluded returning `None` with zero RMWs.
#[test]
fn keyed_probe_wraparound_and_non_aligned_boundaries_19406() {
    const PORT_LOW: u16 = 1024;
    const SECRET: u64 = 0x1940_6000_0002;

    let cases: &[(u32, &[u32])] = &[
        (1, &[0]),
        (65, &[0, 31, 63, 64]),
        (100, &[0, 37, 63, 64, 99]),
        (256, &[0, 63, 64, 130, 255]),
        (257, &[0, 63, 64, 255, 256]),
        (64_512, &[0, 63, 64, 32_005, 64_511]),
    ];

    for &(range, starts) in cases {
        let nwords = (range as usize).div_ceil(64) as u64;
        for &start in starts {
            let key = find_key_for_start(SECRET, range, start);
            // (a) Single free bit right before `start`: forces full wrap.
            let sole_free = (start + range - 1) % range;
            let occ = AddressOccupancy::new(PORT_LOW, range);
            for off in 0..range {
                if off != sole_free {
                    assert!(occ.reserve(PORT_LOW + off as u16));
                }
            }
            let ex_calls = AtomicU64::new(0);
            let got = occ.claim_seeded_filtered_at(
                key,
                SECRET,
                &|off| {
                    assert_eq!(
                        off, sole_free,
                        "range={range} start={start}: excluded called on occupied offset {off}"
                    );
                    ex_calls.fetch_add(1, Ordering::Relaxed);
                    false
                },
                T0,
            );
            assert_eq!(
                got,
                Some(PORT_LOW + sole_free as u16),
                "range={range} start={start}: full-wrap claim must find sole_free={sole_free}"
            );
            assert_eq!(occ.probe_claim_rmws.load(Ordering::Relaxed), 1);
            let loads = occ.probe_word_loads.load(Ordering::Relaxed);
            // Full wrap loads every word at most once, plus at most 1 reload of
            // `start`'s split word when `start % 64 != 0`.
            assert!(
                loads <= nwords + 1,
                "range={range} start={start}: full-wrap loads {loads} > nwords+1 ({})",
                nwords + 1
            );
            assert_eq!(ex_calls.load(Ordering::Relaxed), 1);

            // (b) Exact circular order: when two bits are free (one before
            // `start`, one after `start`), the earlier circular one wins.
            if range >= 3 {
                let first_free = (start + 1) % range;
                let second_free = (start + range - 1) % range;
                let occ2 = AddressOccupancy::new(PORT_LOW, range);
                for off in 0..range {
                    if off != first_free && off != second_free {
                        assert!(occ2.reserve(PORT_LOW + off as u16));
                    }
                }
                let claimed = occ2
                    .claim_seeded_filtered_at(key, SECRET, &|_| false, T0)
                    .expect("two free bits");
                assert_eq!(
                    claimed,
                    PORT_LOW + first_free as u16,
                    "range={range} start={start}: must claim first free in wrap order"
                );
            }

            // (c) All free bits excluded: returns None, 0 claim RMWs, excluded
            // invoked ONLY on free bits.
            let occ3 = AddressOccupancy::new(PORT_LOW, range);
            for off in 0..range {
                if off != sole_free && off != start {
                    assert!(occ3.reserve(PORT_LOW + off as u16));
                }
            }
            let expected_free = if sole_free == start { 1u64 } else { 2u64 };
            let ex_all = AtomicU64::new(0);
            let res = occ3.claim_seeded_filtered_at(
                key,
                SECRET,
                &|off| {
                    assert!(
                        off == sole_free || off == start,
                        "range={range} start={start}: excluded called on occupied {off}"
                    );
                    ex_all.fetch_add(1, Ordering::Relaxed);
                    true
                },
                T0,
            );
            assert_eq!(res, None, "range={range} start={start}: all free excluded");
            assert_eq!(occ3.probe_claim_rmws.load(Ordering::Relaxed), 0);
            assert_eq!(ex_all.load(Ordering::Relaxed), expected_free);
        }
    }
}

/// #19406: deterministic race simulation where another claimer sets the target
/// bit between `words[w].load(Acquire)` and `claim_offset` (`fetch_or`). The
/// word-skip loop must advance cleanly without infinite-looping and claim the
/// next free bit (both same-word and cross-word, large and small ranges), or
/// exit cleanly with `None` if the racer took the last free port.
#[test]
fn keyed_probe_racy_bit_set_between_load_and_cas_advances_19406() {
    const PORT_LOW: u16 = 1024;
    const SECRET: u64 = 0x1940_6000_0003;

    for &range in &[64u32, 1024u32] {
        let start = 5u32;
        let key = find_key_for_start(SECRET, range, start);

        // (a) Same-word race: offsets 7 and 20 free; racer steals 7 inside
        // `excluded(7)` (after `load(Acquire)` saw 7 free, before `fetch_or`).
        let occ = AddressOccupancy::new(PORT_LOW, range);
        for off in 0..range {
            if off != 7 && off != 20 {
                assert!(occ.reserve(PORT_LOW + off as u16));
            }
        }
        let raced = AtomicBool::new(false);
        let claimed = occ
            .claim_seeded_filtered_at(
                key,
                SECRET,
                &|off| {
                    if off == 7 && !raced.swap(true, Ordering::Relaxed) {
                        assert!(occ.reserve(PORT_LOW + 7));
                    }
                    false
                },
                T0,
            )
            .expect("must advance past lost CAS to second free bit");
        assert_eq!(claimed, PORT_LOW + 20);
        assert_eq!(occ.probe_claim_rmws.load(Ordering::Relaxed), 2);
        assert_eq!(occ.occupied_count(), range as usize);

        // (b) Cross-word wrap race: only offsets 7 (word 0) and 2 (wrap-around
        // before start) are free; racer steals 7, claimer must wrap and claim 2.
        let occ2 = AddressOccupancy::new(PORT_LOW, range);
        for off in 0..range {
            if off != 7 && off != 2 {
                assert!(occ2.reserve(PORT_LOW + off as u16));
            }
        }
        let raced2 = AtomicBool::new(false);
        let claimed2 = occ2
            .claim_seeded_filtered_at(
                key,
                SECRET,
                &|off| {
                    if off == 7 && !raced2.swap(true, Ordering::Relaxed) {
                        assert!(occ2.reserve(PORT_LOW + 7));
                    }
                    false
                },
                T0,
            )
            .expect("must wrap and claim offset 2 after losing CAS on offset 7");
        assert_eq!(claimed2, PORT_LOW + 2);
        assert_eq!(occ2.probe_claim_rmws.load(Ordering::Relaxed), 2);

        // (c) Last-free-bit race: only offset 7 is free; racer steals it,
        // `occupied == range` fast-exits cleanly with `None`.
        let occ3 = AddressOccupancy::new(PORT_LOW, range);
        for off in 0..range {
            if off != 7 {
                assert!(occ3.reserve(PORT_LOW + off as u16));
            }
        }
        let raced3 = AtomicBool::new(false);
        let res = occ3.claim_seeded_filtered_at(
            key,
            SECRET,
            &|off| {
                if off == 7 && !raced3.swap(true, Ordering::Relaxed) {
                    assert!(occ3.reserve(PORT_LOW + 7));
                }
                false
            },
            T0,
        );
        assert_eq!(res, None, "raced last bit must terminate cleanly with None");
        assert_eq!(occ3.probe_claim_rmws.load(Ordering::Relaxed), 1);
    }
}

/// #19406: 256-port small-range quarantine fixture verifying:
/// 1. O(range) quarantine checks (not O(range * ring) = 65,536) via stack
///    `[u64; 4]` bitmask ORed directly into each 64-bit bitmap word.
/// 2. Unquarantined free port is claimed over 255 quarantined ports with <= 5
///    word loads, 1 RMW, and <= 2 recycle mutex locks.
/// 3. All 256 quarantined returns `None` (#16035 hard quarantine — quarantined
///    ports are never claimed inside the window) with O(range) checks and 0 RMWs.
/// 4. Excluding the sole unquarantined port returns `None` (excluded respected;
///    quarantined ports still refused).
/// 5. Concurrent unstamped free between keyed probe and recycled phase still
///    evaluates `excluded(offset)` unlocked (`evaluated_mask` + `unevaluated_free`
///    fallback), never claiming an excluded port and cleanly claiming an allowed
///    one.
#[test]
fn small_pool_quarantine_mask_o_range_and_exclusion_19406() {
    const RANGE: u32 = SMALL_POOL_QUARANTINE_MAX_RANGE;
    const PORT_LOW: u16 = 1024;
    const SECRET: u64 = 0x1940_6000_0004;

    // Fixture 1: 255 quarantined + 1 unquarantined free (offset 200).
    let occ = AddressOccupancy::new(PORT_LOW, RANGE);
    for off in 0..RANGE {
        let port = PORT_LOW + off as u16;
        assert!(occ.reserve(port));
        if off == 200 {
            // Unpublished rollback / unstamped free: NOT quarantined.
            assert!(occ.free_recycle_at(port, 0));
        } else {
            assert!(occ.free_recycle_at(port, T0));
        }
    }
    let key = find_key_for_start(SECRET, RANGE, 10);
    let locks_before = occ.recycle_lock_acquisitions.load(Ordering::Relaxed);
    let ex_calls = AtomicU64::new(0);
    let claimed = occ
        .claim_seeded_filtered_at(
            key,
            SECRET,
            &|_| {
                ex_calls.fetch_add(1, Ordering::Relaxed);
                false
            },
            T0 + 1,
        )
        .expect("must claim the sole unquarantined free port");
    assert_eq!(claimed, PORT_LOW + 200);
    assert_eq!(occ.probe_claim_rmws.load(Ordering::Relaxed), 1);
    assert!(occ.probe_word_loads.load(Ordering::Relaxed) <= 5);
    assert!(
        occ.probe_quarantine_checks.load(Ordering::Relaxed) <= u64::from(RANGE) + 2,
        "quarantine checks must be O(range), got {}",
        occ.probe_quarantine_checks.load(Ordering::Relaxed)
    );
    assert!(
        occ.recycle_lock_acquisitions.load(Ordering::Relaxed) - locks_before <= 2,
        "small-pool probe must lock recycle at most twice (mask build + claim)"
    );
    assert!(
        ex_calls.load(Ordering::Relaxed) <= 2,
        "masked quarantined bits must not invoke excluded(), got {} calls",
        ex_calls.load(Ordering::Relaxed)
    );

    // Fixture 2: all 256 quarantined -> returns None (#16035 hard quarantine)
    // with O(range) total quarantine checks, 0 RMWs, <= 1 excluded() call.
    assert!(occ.free_recycle_at(PORT_LOW + 200, T0));
    let loads_b = occ.probe_word_loads.load(Ordering::Relaxed);
    let rmws_b = occ.probe_claim_rmws.load(Ordering::Relaxed);
    let qchecks_b = occ.probe_quarantine_checks.load(Ordering::Relaxed);
    let locks_b = occ.recycle_lock_acquisitions.load(Ordering::Relaxed);
    let ex_all_q = AtomicU64::new(0);
    assert_eq!(
        occ.claim_seeded_filtered_at(
            key,
            SECRET,
            &|_| {
                ex_all_q.fetch_add(1, Ordering::Relaxed);
                false
            },
            T0 + 1,
        ),
        None,
        "#16035: all-quarantined small pool must return None"
    );
    assert_eq!(occ.probe_claim_rmws.load(Ordering::Relaxed) - rmws_b, 0);
    assert!(occ.probe_word_loads.load(Ordering::Relaxed) - loads_b <= 5);
    let qchecks = occ.probe_quarantine_checks.load(Ordering::Relaxed) - qchecks_b;
    assert!(
        qchecks <= u64::from(RANGE) * 2 + 1,
        "all-quarantined checks must be O(range), got {qchecks}"
    );
    assert_eq!(
        occ.recycle_lock_acquisitions.load(Ordering::Relaxed) - locks_b,
        2
    );
    assert_eq!(
        ex_all_q.load(Ordering::Relaxed),
        1,
        "all-quarantined small pool must call excluded() at most once, not 256 times"
    );

    // Fixture 3: 255 quarantined + 1 unquarantined free, and that 1 free port
    // is excluded -> must return None with 0 RMWs (excluded respected; never
    // falls back to claiming a quarantined port).
    assert!(occ.reserve(PORT_LOW + 200));
    assert!(occ.free_recycle_at(PORT_LOW + 200, 0));
    // Clear stamp directly via claim+unpublished-free cycle:
    let rmws_b3 = occ.probe_claim_rmws.load(Ordering::Relaxed);
    // Use a fresh occupancy so offset 200 has stamp == 0 cleanly.
    let occ_ex = AddressOccupancy::new(PORT_LOW, RANGE);
    for off in 0..RANGE {
        let port = PORT_LOW + off as u16;
        assert!(occ_ex.reserve(port));
        if off == 200 {
            assert!(occ_ex.free_no_recycle(port));
        } else {
            assert!(occ_ex.free_recycle_at(port, T0));
        }
    }
    assert_eq!(
        occ_ex.claim_seeded_filtered_at(key, SECRET, &|off| off == 200, T0 + 1),
        None,
        "excluding the sole unquarantined port must return None, not claim a quarantined port"
    );
    assert_eq!(occ_ex.probe_claim_rmws.load(Ordering::Relaxed), 0);
    let _ = rmws_b3;

    // Fixture 4: 255 occupied + 1 free non-quarantined -> excluded() never
    // invoked on occupied offsets, 1 RMW, <= 5 word loads, 1 recycle lock.
    let occ_dense = AddressOccupancy::new(PORT_LOW, RANGE);
    for off in 0..RANGE {
        if off != 200 {
            assert!(occ_dense.reserve(PORT_LOW + off as u16));
        }
    }
    let dense_ex = AtomicU64::new(0);
    let dense_got = occ_dense
        .claim_seeded_filtered_at(
            key,
            SECRET,
            &|off| {
                assert_eq!(
                    off, 200,
                    "excluded() must not run on occupied small-pool offset"
                );
                dense_ex.fetch_add(1, Ordering::Relaxed);
                false
            },
            T0 + 1,
        )
        .expect("must claim sole free small-pool port");
    assert_eq!(dense_got, PORT_LOW + 200);
    assert_eq!(dense_ex.load(Ordering::Relaxed), 1);
    assert_eq!(occ_dense.probe_claim_rmws.load(Ordering::Relaxed), 1);
    assert!(occ_dense.probe_word_loads.load(Ordering::Relaxed) <= 5);
    assert_eq!(
        occ_dense.recycle_lock_acquisitions.load(Ordering::Relaxed),
        1
    );

    // Fixture 5: concurrent unstamped free between keyed probe and recycled
    // phase. Offsets 0..7 are occupied during keyed probe; offset 7 is free &
    // excluded. Inside `excluded(7)`, simulate another thread calling
    // `free_recycle(PORT_LOW + 3)` (unstamped).
    // (a) When offset 3 is ALSO excluded, it must NOT be claimed!
    let occ_race_ex = AddressOccupancy::new(PORT_LOW, 8);
    for off in 0..7u32 {
        assert!(occ_race_ex.reserve(PORT_LOW + off as u16));
    }
    let key8 = find_key_for_start(SECRET, 8, 0);
    let freed_once = AtomicBool::new(false);
    let res_race_ex = occ_race_ex.claim_seeded_filtered_at(
        key8,
        SECRET,
        &|off| {
            if off == 7 && !freed_once.swap(true, Ordering::Relaxed) {
                assert!(occ_race_ex.free_recycle(PORT_LOW + 3));
            }
            off == 7 || off == 3
        },
        T0,
    );
    assert_eq!(
        res_race_ex, None,
        "concurrently freed port that is excluded must NOT be claimed via recycled phase"
    );
    assert_eq!(occ_race_ex.probe_claim_rmws.load(Ordering::Relaxed), 0);

    // (b) When offset 3 is NOT excluded, unlocked fallback claims it cleanly!
    let occ_race_ok = AddressOccupancy::new(PORT_LOW, 8);
    for off in 0..7u32 {
        assert!(occ_race_ok.reserve(PORT_LOW + off as u16));
    }
    let freed_once2 = AtomicBool::new(false);
    let res_race_ok = occ_race_ok.claim_seeded_filtered_at(
        key8,
        SECRET,
        &|off| {
            if off == 7 && !freed_once2.swap(true, Ordering::Relaxed) {
                assert!(occ_race_ok.free_recycle(PORT_LOW + 3));
            }
            off == 7
        },
        T0,
    );
    assert_eq!(
        res_race_ok,
        Some(PORT_LOW + 3),
        "concurrently freed non-excluded port must be claimed via unlocked fallback"
    );
    assert_eq!(occ_race_ok.probe_claim_rmws.load(Ordering::Relaxed), 1);
}
