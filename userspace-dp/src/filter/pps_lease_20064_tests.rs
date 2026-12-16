//! Regression tests for #20064: PPS policer per-worker lease credit conservation.

use super::*;
use crate::afxdp::WorkerCounterSlotGuard;

#[test]
fn pps_multi_worker_subrate_round_robin_zero_drops_20064() {
    // 1000 pps limit, burst 64 (batch = 4, ttl = 4 ms).
    // 4 dedicated workers round-robin at 500 pps aggregate (2 ms spacing,
    // 8 ms per-worker inter-arrival > 4 ms lease TTL) over 2 simulated seconds.
    let policer = ThreeColorPolicerState::pps(1_000, 64).expect("valid PPS policer");
    let mut red = 0u64;
    let mut now_ns = 0u64;
    for i in 0..1_000u64 {
        let worker = (i % 4) as u32;
        let _guard = WorkerCounterSlotGuard::enter(worker);
        let d = policer.meter(now_ns, 64, PacketColor::Green);
        if d.color != PacketColor::Green || d.drop {
            red += 1;
        }
        now_ns += 2_000_000; // 2 ms -> 500 pps aggregate
    }
    assert_eq!(
        red, 0,
        "sub-limit 500 pps traffic across 4 workers must have 0 red drops under 1000 pps policer"
    );
}

#[test]
fn pps_hot_worker_expired_lease_refunds_unused_credits_20064() {
    // 1000 pps limit, burst 64 (batch = 4, ttl = 4 ms).
    // Drive worker 0 hot so it acquires a full 4-packet lease, then let its
    // remaining credits expire while the shared bucket stays below burst cap,
    // and verify every unused credit is conserved rather than destroyed.
    let policer = ThreeColorPolicerState::pps(1_000, 64).expect("valid PPS policer");

    // Step 1: drain 49 tokens at t=0 via worker 1 (1 cold + 12*4 hot = 49, leaving
    // worker 1's local shard empty and shared bucket at 15 < 64).
    {
        let _g = WorkerCounterSlotGuard::enter(1);
        for _ in 0..49 {
            assert_eq!(
                policer.meter(0, 64, PacketColor::Green).color,
                PacketColor::Green
            );
        }
    }
    // Step 2: worker 0 sends 2 packets at t=0 -> 1st takes 1 (cold), 2nd is hot and leases 4
    // (consumes 1, keeps 3 locally, expiry = 4 ms). Remaining shared = 10, total sent = 51.
    {
        let _g = WorkerCounterSlotGuard::enter(0);
        assert_eq!(
            policer.meter(0, 64, PacketColor::Green).color,
            PacketColor::Green
        );
        assert_eq!(
            policer.meter(0, 64, PacketColor::Green).color,
            PacketColor::Green
        );
    }
    // Step 3: advance past worker 0's 4 ms lease expiry (t = 5 ms -> +5 refill tokens).
    // True remaining budget = 64 + 5 - 51 = 18 tokens. Shared never hit cap (10 + 5 = 15 < 64).
    // Worker 0 wakes up at t = 5 ms (refunds its 3 unused tokens -> 18 total available) and
    // must be able to send all 18 conforming packets at t = 5 ms, with the 19th dropped.
    {
        let _g = WorkerCounterSlotGuard::enter(0);
        for k in 0..18 {
            assert_eq!(
                policer.meter(5_000_000, 64, PacketColor::Green).color,
                PacketColor::Green,
                "packet {k} of 18 conserved credits must pass"
            );
        }
        assert_eq!(
            policer.meter(5_000_000, 64, PacketColor::Green).color,
            PacketColor::Red,
            "19th packet exceeds exact token budget and must be red"
        );
    }
}

#[test]
fn pps_expired_lease_after_burst_cap_refill_does_not_inflate_burst_20064() {
    // 1000 pps, burst 64. Worker 0 leases 4 at t=0 (keeps 3). After 10 ms idle,
    // refill saturates the shared bucket back to 64 (advancing cap_epoch).
    // Worker 1 consumes all 64 burst tokens at t=10 ms. Worker 0's stale 3
    // credits from before saturation MUST NOT be refunded to create a 67-packet burst.
    let policer = ThreeColorPolicerState::pps(1_000, 64).expect("valid PPS policer");
    {
        let _g = WorkerCounterSlotGuard::enter(0);
        assert_eq!(
            policer.meter(0, 64, PacketColor::Green).color,
            PacketColor::Green
        );
        assert_eq!(
            policer.meter(0, 64, PacketColor::Green).color,
            PacketColor::Green
        );
    }
    // At t = 10 ms (+10 tokens), shared bucket saturates to 64. Worker 1 drains all 64.
    {
        let _g = WorkerCounterSlotGuard::enter(1);
        for k in 0..64 {
            assert_eq!(
                policer.meter(10_000_000, 64, PacketColor::Green).color,
                PacketColor::Green,
                "post-idle burst packet {k} must pass"
            );
        }
    }
    // Worker 0 wakes up at t = 10 ms with expired 3-credit pre-saturation lease: must be Red.
    {
        let _g = WorkerCounterSlotGuard::enter(0);
        assert_eq!(
            policer.meter(10_000_000, 64, PacketColor::Green).color,
            PacketColor::Red,
            "stale pre-saturation lease must not stack onto a refilled 64-packet burst"
        );
    }
}

#[test]
fn pps_multi_worker_jittery_near_limit_zero_drops_20064() {
    // 1000 pps, burst 64. 4 workers at 960 pps aggregate with alternating
    // bursty pairs (triggers hot lease acquisition) followed by gaps > 4 ms
    // (triggers lease expiry and refund). Must admit 100% of conforming traffic.
    let policer = ThreeColorPolicerState::pps(1_000, 64).expect("valid PPS policer");
    let mut red = 0u64;
    let mut now_ns = 0u64;
    // 240 groups of 4*2 = 8 packets per 8.333 ms -> 960 pps over 2 s (1920 pkts).
    for _group in 0..240u64 {
        for worker in 0..4u32 {
            let _g = WorkerCounterSlotGuard::enter(worker);
            // Back-to-back pair (100 us apart) triggers hot lease on the 2nd packet.
            for sub in 0..2u64 {
                let d = policer.meter(now_ns + sub * 100_000, 64, PacketColor::Green);
                if d.color != PacketColor::Green || d.drop {
                    red += 1;
                }
            }
        }
        now_ns += 8_334_000; // > 4 ms lease TTL so every worker's lease expires between groups
    }
    assert_eq!(
        red, 0,
        "jittery 960 pps multi-worker traffic must have 0 drops under 1000 pps policer"
    );
}

fn assert_subcap_idle_refill_bounded_20064(parked_workers: u32) {
    // 1000 pps, burst 64 (batch = 4, ttl = 4 ms).
    // At t = 0: `parked_workers` workers each send 2 packets (1 cold + 1 hot,
    // parking 3 credits each), then a drainer worker empties the shared bucket
    // to 0. At t = 63 ms (+63 refill tokens, strictly below 64 on the shared
    // bucket alone), the drainer consumes all 63 refilled tokens and every
    // parked worker wakes up in the same instant. Total green admissions at
    // t = 63 ms MUST NOT exceed burst = 64.
    let policer = ThreeColorPolicerState::pps(1_000, 64).expect("valid PPS policer");
    for w in 0..parked_workers {
        let _g = WorkerCounterSlotGuard::enter(w);
        assert_eq!(
            policer.meter(0, 64, PacketColor::Green).color,
            PacketColor::Green
        );
        assert_eq!(
            policer.meter(0, 64, PacketColor::Green).color,
            PacketColor::Green
        );
    }
    let drainer = parked_workers;
    {
        let _g = WorkerCounterSlotGuard::enter(drainer);
        while policer.meter(0, 64, PacketColor::Green).color == PacketColor::Green {}
    }

    // Sub-cap idle refill at t = 63 ms (+63 tokens).
    let t_refill = 63_000_000u64;
    let mut green_at_t63 = 0u64;
    {
        let _g = WorkerCounterSlotGuard::enter(drainer);
        while policer.meter(t_refill, 64, PacketColor::Green).color == PacketColor::Green {
            green_at_t63 += 1;
        }
    }
    for w in 0..parked_workers {
        let _g = WorkerCounterSlotGuard::enter(w);
        while policer.meter(t_refill, 64, PacketColor::Green).color == PacketColor::Green {
            green_at_t63 += 1;
        }
    }
    assert!(
        green_at_t63 <= 64,
        "sub-cap refill at t=63ms with {parked_workers} parked workers admitted {green_at_t63} > burst 64"
    );
}

#[test]
fn pps_subcap_idle_refill_2_workers_never_exceeds_burst_20064() {
    assert_subcap_idle_refill_bounded_20064(1);
}

#[test]
fn pps_subcap_idle_refill_12_workers_never_exceeds_burst_20064() {
    assert_subcap_idle_refill_bounded_20064(11);
}
