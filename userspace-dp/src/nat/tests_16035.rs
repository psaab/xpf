//! #16035: freed PAT ports on small pools must sit out a minimum
//! reuse delay (quarantine) before any new flow can claim them, so a
//! delayed UDP reply for the old flow cannot land on a new owner of
//! the same (translated_ip, port, remote). Large pools and TCP are
//! controls: large pools already de-facto quarantine via FIFO-after-
//! fresh-range, and TCP endpoints reject stray segments by seq.
//!
//! Cells drive the real `PortAllocator` (allocate -> release ->
//! reallocate at injected monotonic times), not the ring in isolation,
//! so reverting the quarantine in EITHER the keyed probe or the
//! recycled phase turns the tiny-pool cell red: pre-fix, the freed
//! port's bit is clear and the very next claim at the same instant
//! hands it straight back out.

use super::allocator::{PoolAddressFamily, PortAllocator, TranslatedTuple};
use super::source::{PersistentNatPermit, SourceNatFlowKey};
use super::*;
use std::net::{IpAddr, Ipv4Addr};

const POOL: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 1);
const T0: u64 = 1_000_000_000_000;
const QUARANTINE_NS: u64 = super::allocator::PAT_PORT_QUARANTINE_NS_FOR_TEST;

fn flow(protocol: u8, src_port: u16, dst_port: u16) -> SourceNatFlowKey {
    SourceNatFlowKey {
        protocol,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 1, 100)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        src_port,
        dst_port,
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

/// Tiny pool (2 ports), UDP: fill it, free one port, and the freed
/// port must NOT be reissued during the quarantine — a new flow is
/// refused (both ports unavailable to it) — then must be reissued
/// once the delay has passed. Pre-fix the middle claim succeeds with
/// the just-freed port, which is exactly the misdelivery window.
#[test]
fn tiny_pool_udp_freed_port_quarantined_16035() {
    let alloc = PortAllocator::new(1, 1024, 1025);
    let a = flow(17, 40_000, 53);
    let b = flow(17, 40_001, 53);
    let ta = alloc_at(&alloc, a, T0);
    let tb = alloc_at(&alloc, b, T0);
    assert_ne!(ta.port, tb.port, "fixture: two distinct ports");
    assert!(
        alloc_err_at(&alloc, flow(17, 40_002, 53), T0),
        "full pool refuses"
    );

    // Free A's port at T0; a new UDP flow at the same instant (and
    // just before the delay elapses) must not receive it.
    assert!(alloc.release_flow(a, ta, T0, NatHolder::Untracked));
    let c = flow(17, 40_003, 53);
    assert!(
        alloc_err_at(&alloc, c, T0),
        "#16035: just-freed UDP port on a tiny pool must be quarantined, not instantly reused"
    );
    assert!(
        alloc_err_at(&alloc, c, T0 + QUARANTINE_NS - 1),
        "#16035: port must stay quarantined until the minimum reuse delay elapses"
    );
    // After the delay the port is reusable again (no leak).
    let tc = alloc_at(&alloc, c, T0 + QUARANTINE_NS);
    assert_eq!(
        tc.port, ta.port,
        "after quarantine the freed port must be handed out again"
    );
}

/// Control (#18713): TCP on the same tiny pool is NOT quarantined — TCP
/// endpoints validate ISN/seq + TIME_WAIT/RST so a freed TCP PAT port is
/// immediately reusable without sitting out the 60 s UDP/ICMP delay.
#[test]
fn tiny_pool_tcp_control_reuses_after_delay_16035() {
    let alloc = PortAllocator::new(1, 1024, 1025);
    let a = flow(6, 40_000, 443);
    let b = flow(6, 40_001, 443);
    let ta = alloc_at(&alloc, a, T0);
    let _tb = alloc_at(&alloc, b, T0);
    assert!(alloc.release_flow(a, ta, T0, NatHolder::Untracked));
    let c = flow(6, 40_003, 443);
    let tc = alloc_at(&alloc, c, T0);
    assert_eq!(
        tc.port, ta.port,
        "#18713: TCP port on small pool must be immediately reusable without 60 s hold"
    );
}

/// Control: a LARGE pool must not pay the delay — a freed port there
/// is reachable again immediately through the normal probe/ring,
/// because FIFO-after-fresh-range already spaces reuse. 1024 ports
/// (> SMALL_POOL_QUARANTINE_MAX_RANGE): fill, free one, reclaim at
/// the same instant must succeed.
#[test]
fn large_pool_no_quarantine_16035() {
    let alloc = PortAllocator::new(1, 1024, 2047);
    let a = flow(17, 40_000, 53);
    let ta = alloc_at(&alloc, a, T0);
    assert!(alloc.release_flow(a, ta, T0, NatHolder::Untracked));
    // A different flow may or may not land on ta's port (keyed probe
    // over 1024 ports), but SOME allocation must succeed instantly —
    // the pool is nearly empty, so any quarantine-induced refusal of
    // the whole claim would be the blanket-tax regression.
    let tb = alloc_at(&alloc, flow(17, 40_001, 53), T0);
    assert!((1024..=2047).contains(&tb.port));
}

/// Occupancy-level pin: the recycled phase itself honours the delay
/// and RETAINS (does not drop) a quarantined token, preserving its
/// original free time across repeated claims inside the window.
#[test]
fn recycled_phase_retains_quarantined_token_16035() {
    let alloc = PortAllocator::new(1, 1024, 1025);
    let a = flow(17, 40_000, 53);
    let b = flow(17, 40_001, 53);
    let ta = alloc_at(&alloc, a, T0);
    let _tb = alloc_at(&alloc, b, T0);
    assert!(alloc.release_flow(a, ta, T0, NatHolder::Untracked));
    // Inside the window the recycled phase yields nothing, twice,
    // and the token survives both walks.
    assert_eq!(alloc.debug_claim_recycled_only_at(0, T0), None);
    assert_eq!(alloc.debug_claim_recycled_only_at(0, T0 + 1), None);
    assert_eq!(
        alloc.debug_recycled_ports(0),
        vec![ta.port],
        "quarantined token must be retained, not dropped"
    );
    // At the boundary it is claimable through the ring.
    assert_eq!(
        alloc.debug_claim_recycled_only_at(0, T0 + QUARANTINE_NS),
        Some(ta.port),
        "token must be claimable once the delay elapses"
    );
}

/// #19166 (#17024 parity): `rollback_flow` undoes an unpublished,
/// untransmitted allocation (selector fence, TTL-exceeded, session
/// admission refusal) and MUST NOT put the never-exposed port into the
/// 60s #16035 small-pool quarantine — both for plain PAT and for a fresh
/// persistent-lease rollback. A normal `release_flow` of a published
/// flow still quarantines as before.
#[test]
fn tiny_pool_rollback_unpublished_skips_quarantine_19166() {
    // Plain PAT on a 1-port pool (UDP, which enters #16035/#18713 quarantine on release).
    let alloc = PortAllocator::new(1, 5000, 5000);
    let fenced = flow(17, 40_001, 53);
    let tf = alloc_at(&alloc, fenced, T0);
    assert_eq!(tf.port, 5000);
    assert!(alloc.rollback_flow(fenced, tf, T0, NatHolder::Untracked));
    let next = flow(17, 40_002, 53);
    let tn = alloc_at(&alloc, next, T0);
    assert_eq!(
        tn.port, 5000,
        "#19166: rolled-back unpublished port must be immediately reusable"
    );
    // Contrast: releasing the published UDP flow DOES quarantine the port.
    assert!(alloc.release_flow(next, tn, T0, NatHolder::Untracked));
    assert!(
        alloc_err_at(&alloc, flow(17, 40_003, 53), T0),
        "#16035: published UDP flow release must still quarantine the small-pool port"
    );

    // Fresh persistent-lease rollback on a 1-port pool.
    let palloc = PortAllocator::new(1, 5000, 5000);
    let addrs = [POOL];
    let pf = flow(17, 41_001, 53);
    let pt = palloc
        .allocate_translation(
            pf,
            PoolAddressFamily::V4(&addrs),
            0,
            false,
            true,
            PersistentNatPermit::AnyRemoteHost,
            0,
            60_000_000_000,
            T0,
            NatHolder::Untracked,
            0,
        )
        .expect("fresh persistent allocation");
    assert_eq!(pt.port, 5000);
    assert!(palloc.rollback_flow(pf, pt, T0, NatHolder::Untracked));
    let pt2 = palloc
        .allocate_translation(
            flow(17, 41_002, 53),
            PoolAddressFamily::V4(&addrs),
            0,
            false,
            true,
            PersistentNatPermit::AnyRemoteHost,
            0,
            60_000_000_000,
            T0,
            NatHolder::Untracked,
            0,
        )
        .expect("#19166: rolled-back fresh persistent lease must not quarantine port");
    assert_eq!(pt2.port, 5000);
}

/// #19315: worker-generation teardown (`RetirePortQuarantine::SkipForGenerationTeardown`)
/// must unlink plain-PAT ports unstamped (so bring-up replay can re-reserve them
/// within < 60 s) while:
/// - `RetirePortQuarantine::Quarantine` (dead-worker panic / full shutdown) still
///   quarantines freed small-pool ports for 60 s;
/// - already-closed ports' existing quarantine stamps survive a generation teardown;
/// - persistent leases completed during generation teardown still anchor
///   `expires_at_ns` to real `now_ns + timeout_ns` (never `0 + timeout_ns`);
/// - `RecycleRing::push_at(..., 0)` clears any prior stale quarantine stamp on
///   an explicitly unstamped free (`SkipForGenerationTeardown` / `rollback_flow`)
///   while `AddressOccupancy::reserve` stays 100% lock-free, so a subsequent
///   reservation inside `< 60 s` of the earlier stamp is never falsely refused.
#[test]
fn small_pool_retire_worker_policy_and_reserve_stamp_clear_19315() {
    use super::allocator::RetirePortQuarantine;

    // 1. Plain PAT on a 2-port small pool: flow A survives generation teardown,
    //    flow B genuinely closes beforehand.
    let alloc = PortAllocator::new(1, 5100, 5101);
    let addrs = [POOL];
    let fa = flow(17, 42_001, 53);
    let fb = flow(17, 42_002, 53);
    let ta = alloc
        .allocate_translation(
            fa,
            PoolAddressFamily::V4(&addrs),
            0,
            false,
            false,
            PersistentNatPermit::TargetHostPort,
            0,
            0,
            T0,
            NatHolder::Worker(0),
            0,
        )
        .expect("flow A");
    let tb = alloc
        .allocate_translation(
            fb,
            PoolAddressFamily::V4(&addrs),
            0,
            false,
            false,
            PersistentNatPermit::TargetHostPort,
            0,
            0,
            T0,
            NatHolder::Worker(0),
            0,
        )
        .expect("flow B");
    assert_ne!(ta.port, tb.port);

    // Genuinely close B at T0 -> B's port enters 60 s quarantine.
    assert!(alloc.release_flow(fb, tb, T0, NatHolder::Worker(0)));

    // Generation teardown retires Worker(0) without quarantining A's port.
    assert_eq!(
        alloc.retire_worker_with_policy(
            0,
            T0 + 1_000_000_000,
            RetirePortQuarantine::SkipForGenerationTeardown,
        ),
        1
    );
    assert!(!alloc.debug_is_port_occupied(0, ta.port));

    // Bring-up replay re-reserves A at T0 + 2 s under quarantine-enforcing
    // local revalidation -> must succeed because `SkipForGenerationTeardown`
    // stamped no quarantine (fail-on-revert).
    assert!(
        alloc
            .reserve_flow_for_revalidation(
                fa,
                ta,
                0,
                false,
                T0 + 2_000_000_000,
                NatHolder::Worker(0),
                None,
            )
            .is_ok(),
        "#19315: SkipForGenerationTeardown must allow bring-up replay to re-reserve within < 60 s"
    );
    assert!(alloc.debug_is_port_occupied(0, ta.port));

    // Flow B's genuinely closed port MUST STILL be quarantined at T0 + 2 s.
    assert!(
        alloc_err_at(&alloc, flow(17, 42_003, 53), T0 + 2_000_000_000),
        "#16035: genuinely closed port B must keep its 60 s quarantine across generation teardown"
    );

    // Contrast: Quarantine policy (panic / shutdown) DOES stamp 60 s quarantine
    // against local allocations and local revalidation reserves (`Enforce`).
    assert_eq!(
        alloc.retire_worker_with_policy(
            0,
            T0 + 3_000_000_000,
            RetirePortQuarantine::Quarantine,
        ),
        1
    );
    assert!(
        !alloc
            .reserve_flow_for_revalidation(
                flow(17, 42_004, 53),
                ta,
                0,
                false,
                T0 + 4_000_000_000,
                NatHolder::Worker(0),
                None,
            )
            .is_ok(),
        "#16035: Quarantine retirement must hold freed small-pool port against different local flows for 60 s"
    );
    // After 60 s elapses, `reserve_flow_for_revalidation` succeeds via lock-free
    // `AddressOccupancy::reserve` (leaving the old `T0 + 3 s` stamp in
    // `RecycleRing::freed_at`). Retiring unstamped (`SkipForGenerationTeardown`
    // -> `RecycleRing::push_unstamped_at(..., t_after + 1 s)`) MUST clear that
    // expired stale stamp so a check at `T0 + 4 s` (strictly `< QUARANTINE_NS`
    // past `T0 + 3 s`) sees no lingering quarantine.
    let t_after = T0 + 3_000_000_000 + QUARANTINE_NS;
    let fc = flow(17, 42_005, 53);
    assert!(
        alloc
            .reserve_flow_for_revalidation(fc, ta, 0, false, t_after, NatHolder::Worker(1), None)
            .is_ok()
    );
    assert_eq!(
        alloc.retire_worker_with_policy(
            1,
            t_after + 1_000_000_000,
            RetirePortQuarantine::SkipForGenerationTeardown,
        ),
        1
    );
    assert!(
        alloc
            .reserve_flow_for_revalidation(
                fc,
                ta,
                0,
                false,
                T0 + 4_000_000_000,
                NatHolder::Worker(1),
                None,
            )
            .is_ok(),
        "#19315: SkipForGenerationTeardown must clear expired stale quarantine stamp on unstamped free \
         while keeping AddressOccupancy::reserve lock-free"
    );

    // 2. Persistent lease completed by SkipForGenerationTeardown keeps real
    //    `expires_at_ns = retire_now_ns + timeout_ns` (not `0 + timeout_ns`).
    let palloc = PortAllocator::new(1, 5200, 5200);
    let pf = flow(17, 43_001, 53);
    let pt = palloc
        .allocate_translation(
            pf,
            PoolAddressFamily::V4(&addrs),
            0,
            false,
            true,
            PersistentNatPermit::AnyRemoteHost,
            0,
            60_000_000_000,
            T0,
            NatHolder::Worker(0),
            0,
        )
        .expect("persistent alloc");
    let retire_ns = T0 + 5_000_000_000;
    assert_eq!(
        palloc.retire_worker_with_policy(
            0,
            retire_ns,
            RetirePortQuarantine::SkipForGenerationTeardown,
        ),
        1
    );
    let lease = palloc
        .debug_persistent_lease_for_flow(&pf, PersistentNatPermit::AnyRemoteHost)
        .expect("persistent lease survives retirement");
    assert_eq!(lease.active_flows, 0);
    assert_eq!(
        lease.expires_at_ns,
        retire_ns + 60_000_000_000,
        "#19315: persistent lease completion must anchor expires_at_ns to real now_ns"
    );
    assert!(palloc.debug_is_port_occupied(0, pt.port));
}
