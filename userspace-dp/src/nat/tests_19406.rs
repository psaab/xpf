//! #19406: keyed PAT fresh-port probe word-skipping (`#9902` F-098 parity) and
//! O(range) small-pool quarantine mask regression tests.
//!
//! Pre-fix, `AddressOccupancy::claim_seeded_filtered_at` looped per-offset
//! `for i in 0..self.range`, calling `excluded(offset)` (which runs a `SeqCst`
//! fence + peer probes on overlapping pools) and `claim_offset(offset)` (a
//! locked `fetch_or` RMW) on every already-occupied offset. At 95-99%
//! occupancy on a 64,512-port address, steady-state per-flow claims paid O(L)
//! locked RMWs and O(L) exclusion probes per occupied run.
//!
//! These end-to-end `PortAllocator` tests pin:
//! - 64,512-port address at 95% and 99% occupancy: `probe_claim_rmws <= 2`
//!   (exact single-thread = 1), `probe_word_loads` bounded by `ceil(L/64) + 1`,
//!   and `excluded` NEVER invoked for already-occupied ports.
//! - 256-port small-pool quarantined fixture: O(range) quarantine stamp checks
//!   (not O(range * ring)), non-quarantined free port claimed over quarantined
//!   ports, and all-quarantined failing closed (`AllocatorExhausted`) with 0
//!   claim RMWs.

use super::allocator::{PoolAddressFamily, PortAllocator, TranslatedTuple};
use super::source::{PersistentNatPermit, SourceNatFlowKey};
use super::*;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

const POOL: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 1);
const T0: u64 = 1_000_000_000_000;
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

/// #19406 acceptance: on a 64,512-port `PortAllocator` at 95% and 99%
/// occupancy, real `allocate_translation_with_exclusions` claims must:
/// - execute exactly 1 `claim_offset` (`fetch_or`) RMW per claim (mean <= 2);
/// - load bitmap words proportional to `ceil(L/64) + 1`, NOT `L`;
/// - NEVER invoke the `excluded` callback on already-occupied ports.
#[test]
fn pat_allocator_64512_95_and_99_pct_word_skip_bounds_19406() {
    const PORT_LOW: u16 = 1024;
    const PORT_HIGH: u16 = 65535;
    const RANGE: usize = 64_512;
    let addrs = [POOL];
    let pool_ip = IpAddr::V4(POOL);

    for &occ_pct in &[95usize, 99usize] {
        let alloc = PortAllocator::new(1, PORT_LOW, PORT_HIGH);
        let target_occupied = RANGE * occ_pct / 100;
        let mut occupied = vec![false; RANGE];
        // Leave a well-spread (100 - occ_pct)% free set via stride seeding;
        // `debug_seed_owner` sets bitmap bits without touching probe counters.
        let mut idx = 0usize;
        for _ in 0..target_occupied {
            while occupied[idx] {
                idx = (idx + 1) % RANGE;
            }
            occupied[idx] = true;
            alloc.debug_seed_owner(0, pool_ip, PORT_LOW + idx as u16);
            idx = (idx + 997) % RANGE;
        }
        assert_eq!(alloc.debug_occupied_count(), target_occupied);
        assert_eq!(
            alloc.debug_probe_attempts(0),
            (0, 0),
            "seeding must not count"
        );

        let trials = 64u32;
        let mut total_loads = 0u64;
        let mut total_rmws = 0u64;
        for i in 0..trials {
            let f = flow(10_000 + (occ_pct as u32) * 1000 + i);
            let (loads_before, rmws_before) = alloc.debug_probe_attempts(0);
            let ex_calls = AtomicU64::new(0);
            let ex_hit_occupied = AtomicBool::new(false);
            let t = alloc
                .allocate_translation_with_exclusions(
                    f,
                    PoolAddressFamily::V4(&addrs),
                    0,
                    false,
                    false,
                    PersistentNatPermit::TargetHostPort,
                    0,
                    0,
                    T0,
                    NatHolder::Untracked,
                    0,
                    &|_, port| {
                        ex_calls.fetch_add(1, Ordering::Relaxed);
                        let off = (port - PORT_LOW) as usize;
                        if occupied[off] {
                            ex_hit_occupied.store(true, Ordering::Relaxed);
                        }
                        false
                    },
                )
                .expect("free port exists");
            let (loads_after, rmws_after) = alloc.debug_probe_attempts(0);
            let loads = loads_after - loads_before;
            let rmws = rmws_after - rmws_before;
            total_loads += loads;
            total_rmws += rmws;

            assert_eq!(
                rmws, 1,
                "{occ_pct}% trial {i}: expected exactly 1 claim RMW, got {rmws}"
            );
            assert!(
                !ex_hit_occupied.load(Ordering::Relaxed),
                "{occ_pct}% trial {i}: excluded() must NEVER be called for occupied ports"
            );
            assert_eq!(
                ex_calls.load(Ordering::Relaxed),
                1,
                "{occ_pct}% trial {i}: excluded() must be called only on the free candidate"
            );
            // Word loads on a 64,512-port bitmap must never exceed nwords + 1.
            assert!(
                loads <= (RANGE.div_ceil(64) as u64) + 1,
                "{occ_pct}% trial {i}: loads {loads} exceeded bitmap width + 1"
            );
            assert!(alloc.release_flow(f, t, T0 + u64::from(i) + 1, NatHolder::Untracked));
        }

        // Mean RMWs must be strictly <= 2 (1.0 single-threaded) and mean word
        // loads across a uniform 95%/99% fill must be tiny (<< expected occupied
        // run length L ≈ 20 / 100 ports -> ~2-3 word loads, not 20-100).
        assert_eq!(total_rmws, u64::from(trials));
        let max_expected_avg_loads = if occ_pct == 95 { 8 } else { 16 };
        assert!(
            total_loads <= u64::from(trials) * max_expected_avg_loads,
            "{occ_pct}%: mean word loads too high ({total_loads} across {trials} claims)"
        );
    }
}

/// #19406 acceptance: 256-port small-pool quarantined fixture through real
/// `PortAllocator` verifying O(range) quarantine checks, word-skipping,
/// non-quarantined preference, and fail-closed hard quarantine (#16035).
#[test]
fn pat_allocator_256_small_pool_quarantine_o_range_19406() {
    const PORT_LOW: u16 = 1024;
    let port_high = PORT_LOW + SMALL_MAX as u16 - 1;
    let addrs = [POOL];
    let alloc = PortAllocator::new(1, PORT_LOW, port_high);

    // Fill all 256 ports, then release 255 published (quarantined) and roll
    // back 1 unpublished (#19166 -> unquarantined).
    let mut live: Vec<(SourceNatFlowKey, TranslatedTuple)> = Vec::with_capacity(SMALL_MAX as usize);
    for i in 0..SMALL_MAX {
        let f = flow(i);
        let t = alloc
            .allocate_translation(
                f,
                PoolAddressFamily::V4(&addrs),
                0,
                false,
                false,
                PersistentNatPermit::TargetHostPort,
                0,
                0,
                T0,
                NatHolder::Untracked,
                0,
            )
            .expect("initial fill");
        live.push((f, t));
    }
    let (unq_flow, unq_tuple) = live.pop().expect("256th port");
    for (f, t) in live.drain(..) {
        assert!(alloc.release_flow(f, t, T0, NatHolder::Untracked));
    }
    assert!(alloc.rollback_flow(unq_flow, unq_tuple, T0, NatHolder::Untracked));

    // Claiming while 255 are quarantined must pick the sole unquarantined port
    // in <= 5 word loads, 1 claim RMW, and O(range) quarantine checks.
    let (loads_b, rmws_b) = alloc.debug_probe_attempts(0);
    let qchecks_b = alloc.debug_probe_quarantine_checks(0);
    let ex_calls = AtomicU64::new(0);
    let f_next = flow(50_000);
    let claimed = alloc
        .allocate_translation_with_exclusions(
            f_next,
            PoolAddressFamily::V4(&addrs),
            0,
            false,
            false,
            PersistentNatPermit::TargetHostPort,
            0,
            0,
            T0 + 1,
            NatHolder::Untracked,
            0,
            &|_, _| {
                ex_calls.fetch_add(1, Ordering::Relaxed);
                false
            },
        )
        .expect("sole unquarantined port must be claimed");
    assert_eq!(claimed.port, unq_tuple.port);
    let (loads_a, rmws_a) = alloc.debug_probe_attempts(0);
    assert_eq!(rmws_a - rmws_b, 1);
    assert!(loads_a - loads_b <= 5);
    assert!(
        alloc.debug_probe_quarantine_checks(0) - qchecks_b <= u64::from(SMALL_MAX) + 2,
        "quarantine checks must be O(range)"
    );
    assert!(
        ex_calls.load(Ordering::Relaxed) <= 2,
        "masked quarantined bits must not invoke excluded()"
    );

    // Release that last port published so all 256 are quarantined -> must fail
    // closed with 0 RMWs, <= 3 * 5 word loads (fast path + locked attempt +
    // post-pressure-GC retry = 3 `claim_filtered_at` calls), O(range)
    // quarantine checks, and <= 3 `excluded()` calls (<= 1 per attempt).
    assert!(alloc.release_flow(f_next, claimed, T0 + 1, NatHolder::Untracked));
    let (loads_b2, rmws_b2) = alloc.debug_probe_attempts(0);
    let qchecks_b2 = alloc.debug_probe_quarantine_checks(0);
    let ex_calls2 = AtomicU64::new(0);
    let err = alloc.allocate_translation_with_exclusions(
        flow(50_001),
        PoolAddressFamily::V4(&addrs),
        0,
        false,
        false,
        PersistentNatPermit::TargetHostPort,
        0,
        0,
        T0 + 2,
        NatHolder::Untracked,
        0,
        &|_, _| {
            ex_calls2.fetch_add(1, Ordering::Relaxed);
            false
        },
    );
    assert!(err.is_err(), "all-quarantined small pool must fail closed");
    let (loads_a2, rmws_a2) = alloc.debug_probe_attempts(0);
    let loads2 = loads_a2 - loads_b2;
    assert_eq!(rmws_a2 - rmws_b2, 0);
    assert!(
        loads2 <= 15,
        "3 all-quarantined claim attempts must load <= 3*5 words, got {loads2}"
    );
    let qchecks2 = alloc.debug_probe_quarantine_checks(0) - qchecks_b2;
    assert!(
        qchecks2 <= 3 * (u64::from(SMALL_MAX) * 2 + 1),
        "all-quarantined checks across 3 attempts must stay O(range), got {qchecks2}"
    );
    assert!(
        ex_calls2.load(Ordering::Relaxed) <= 3,
        "all-quarantined pool must invoke excluded() at most once per attempt (<= 3), got {}",
        ex_calls2.load(Ordering::Relaxed)
    );
}
