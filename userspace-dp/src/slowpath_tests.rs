use super::*;
use crate::slowpath_reinject_9506::CaptureOrigin;

/// #2378 fail-on-revert: when conf/all/rp_filter is strict (1) or loose (2),
/// the per-device rp_filter=0 we write on the slow-path TUN is overridden by
/// the kernel's max(all, dev) rule, so reinjected IPv4 packets are dropped.
/// `rp_filter_all_warning` MUST return a warning in that case. If the check
/// is removed (helper always returns None), these assertions fail.
#[test]
fn rp_filter_all_warning_fires_on_strict_and_loose() {
    let strict = rp_filter_all_warning("xpf-usp0", Some(1));
    assert!(strict.is_some(), "all=1 (strict) must warn");
    assert!(strict.unwrap().contains("rp_filter"));

    let loose = rp_filter_all_warning("xpf-usp0", Some(2));
    assert!(loose.is_some(), "all=2 (loose) must warn");
    let msg = loose.unwrap();
    assert!(msg.contains("xpf-usp0"), "warning names the device");
    assert!(msg.contains("=2"), "warning reports the offending value");
}

/// When conf/all/rp_filter is 0 (or unknown/unparsable) the per-device 0 is
/// effective, so the helper must stay quiet — no spurious operator warning.
#[test]
fn rp_filter_all_warning_quiet_when_zero_or_unknown() {
    assert!(
        rp_filter_all_warning("xpf-usp0", Some(0)).is_none(),
        "all=0 must not warn"
    );
    assert!(
        rp_filter_all_warning("xpf-usp0", None).is_none(),
        "unknown all value must not warn"
    );
}

/// The file-reading seam parses the sysctl value and tolerates trailing
/// whitespace; a missing or garbage file yields None (do-not-warn).
#[test]
fn read_all_rp_filter_parses_and_tolerates_missing() {
    let dir = std::env::temp_dir().join(format!("xpf-rpf-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let ok = dir.join("all_rp_filter");
    std::fs::write(&ok, "1\n").unwrap();
    assert_eq!(read_all_rp_filter(ok.to_str().unwrap()), Some(1));

    std::fs::write(&ok, "  2  ").unwrap();
    assert_eq!(read_all_rp_filter(ok.to_str().unwrap()), Some(2));

    let missing = dir.join("does-not-exist");
    assert_eq!(read_all_rp_filter(missing.to_str().unwrap()), None);

    std::fs::write(&ok, "garbage").unwrap();
    assert_eq!(read_all_rp_filter(ok.to_str().unwrap()), None);
    let _ = std::fs::remove_dir_all(&dir);
}

fn ipsec_descriptor_frame(bytes: Vec<u8>) -> SubmitFrame {
    SubmitFrame {
        lease: ReinjectLease {
            permit_epoch: 1,
            queue_epoch: 1,
            queue_number: 0,
            request_id: 1,
        },
        flow_tag: 0,
        flags: 0,
        origin: CaptureOrigin::default(),
        bytes,
        snapshot_generation: 0,
        config_generation: 0,
        fib_generation: 0,
        zone_id: 0,
        if_id: 1,
        pmech_inventory_generation: 0,
        pmech_inventory_fib_generation: 0,
        pmech_policy_identity: [0; 32],
        deadline_mono_ns: 0,
        deadline_clock_id: 0,
    }
}

fn ipv4_tcp_packet(tcp_header_len: usize, present_len: usize) -> Vec<u8> {
    let mut pkt = vec![0u8; present_len];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(present_len as u16).to_be_bytes());
    pkt[9] = 6;
    if present_len >= 20 + 13 {
        pkt[20 + 12] = ((tcp_header_len / 4) as u8) << 4;
    }
    pkt
}

#[test]
fn ipsec_inner_descriptor_uses_tcp_data_offset_with_options_13713() {
    // 32-byte TCP header (8 bytes of options): payload starts at 20+32=52,
    // not at the hardcoded 20-byte header end (40).
    let pkt = ipv4_tcp_packet(32, 52 + 7);
    let desc = ipsec_inner_descriptor(&ipsec_descriptor_frame(pkt), 1, 1, 1);
    assert_eq!(desc.protocol, 6);
    assert_eq!(desc.rel_l4_offset, 20);
    assert_eq!(desc.payload_offset, 52);
}

#[test]
fn ipsec_inner_descriptor_uses_tcp_data_offset_v6_13713() {
    let mut pkt = vec![0u8; 40 + 28 + 4];
    pkt[0] = 0x60;
    pkt[6] = 6;
    pkt[40 + 12] = 7 << 4;
    let desc = ipsec_inner_descriptor(&ipsec_descriptor_frame(pkt), 1, 1, 1);
    assert_eq!(desc.protocol, 6);
    assert_eq!(desc.rel_l4_offset, 40);
    assert_eq!(desc.payload_offset, 68);
}

#[test]
fn ipsec_inner_descriptor_rejects_subminimum_tcp_data_offset_13713() {
    let pkt = ipv4_tcp_packet(16, 20 + 20);
    let desc = ipsec_inner_descriptor(&ipsec_descriptor_frame(pkt), 1, 1, 1);
    assert_eq!((desc.rel_l4_offset, desc.protocol, desc.payload_offset), (0, 0, 0));
}

#[test]
fn ipsec_inner_descriptor_rejects_tcp_data_offset_past_packet_13713() {
    // Declares a 60-byte TCP header but only 20 TCP bytes are present.
    let pkt = ipv4_tcp_packet(60, 20 + 20);
    let desc = ipsec_inner_descriptor(&ipsec_descriptor_frame(pkt), 1, 1, 1);
    assert_eq!((desc.rel_l4_offset, desc.protocol, desc.payload_offset), (0, 0, 0));
}

/// #2471 fail-on-revert: when the MTU-programming ioctl FAILS, the slow
/// path must NOT report a bare `active = true`. It must report `degraded`,
/// fall the live MTU back to the kernel default (1500), and record the
/// error. If the failure handling reverts to the buggy unconditional
/// `active.store(true)` with no degraded bit, these assertions fail.
#[test]
fn apply_mtu_status_degrades_on_failure() {
    let status = SharedStatus::new();
    let live = status.apply_mtu_status("xpf-usp0", 9000, |_name, _mtu| {
        Err("SIOCSIFMTU xpf-usp0 mtu=9000: Operation not permitted".to_string())
    });
    // The worker would still flip active=true after this; what proves the
    // bug is fixed is the degraded bit + the live-MTU fallback.
    assert_eq!(live, DEFAULT_TUN_MTU, "failed program falls back to 1500");
    let snap = status.snapshot();
    assert!(
        snap.degraded,
        "MTU program failure must mark the path degraded"
    );
    assert_eq!(
        snap.live_mtu, DEFAULT_TUN_MTU,
        "live MTU reports the 1500 fallback"
    );
    assert!(
        !snap.last_error.is_empty(),
        "the ioctl error must be recorded for the operator"
    );
}

/// On a successful program the path is NOT degraded and the live MTU is the
/// desired (jumbo) MTU, so jumbo reinjection is permitted.
#[test]
fn apply_mtu_status_clean_on_success() {
    let status = SharedStatus::new();
    let live = status.apply_mtu_status("xpf-usp0", 9000, |name, mtu| {
        assert_eq!(name, "xpf-usp0");
        assert_eq!(mtu, 9000);
        Ok(())
    });
    assert_eq!(live, 9000);
    let snap = status.snapshot();
    assert!(!snap.degraded, "a successful program is not degraded");
    assert_eq!(snap.live_mtu, 9000, "live MTU is the desired jumbo MTU");
}

/// #2471 fail-on-revert: a frame larger than the live TUN MTU must be
/// REFUSED at enqueue (counted), not silently passed to the kernel where it
/// would be dropped on TUN egress. With the bug (no live-MTU gate) the
/// jumbo frame would be Accepted; this asserts MtuExceeded + the counters.
#[test]
fn enqueue_refuses_frame_above_live_mtu() {
    let reinjector = SlowPathReinjector::new_without_worker(9000);
    // Simulate a degraded TUN: the worker programmed (or failed to) and the
    // live MTU is the 1500 default. Force that state directly.
    reinjector
        .status
        .live_mtu
        .store(DEFAULT_TUN_MTU as i64, Ordering::Relaxed);
    reinjector.status.degraded.store(true, Ordering::Relaxed);

    // A <=1500 frame is admitted (not MTU-refused).
    let small = reinjector.enqueue(vec![0u8; 1400]).expect("enqueue small");
    assert!(
        matches!(small, EnqueueOutcome::Accepted),
        "a 1400-byte frame is within the live MTU and must be accepted"
    );

    // A jumbo frame above the live MTU is refused with the MTU outcome.
    let jumbo = reinjector.enqueue(vec![0u8; 8000]).expect("enqueue jumbo");
    assert!(
        matches!(jumbo, EnqueueOutcome::MtuExceeded),
        "an 8000-byte frame above the 1500 live MTU must be refused, not silently dropped"
    );
    let snap = reinjector.status();
    assert_eq!(snap.mtu_dropped_packets, 1, "the MTU drop is counted");
    assert!(
        snap.dropped_packets >= 1,
        "MTU drop also rolls into dropped_packets"
    );
    assert!(
        snap.dropped_bytes >= 8000,
        "dropped bytes accumulate the refused frame"
    );
}

/// #5801 fail-on-revert: a day-2 reconcile that raises the MTU must advance the
/// live MTU and clear degraded on a SUCCESSFUL program (the day-2 sibling of
/// `apply_mtu_status_clean_on_success`).
#[test]
fn reprogram_mtu_status_advances_on_success() {
    let status = SharedStatus::new(); // live_mtu starts at the 1500 default
    let live = status.reprogram_mtu_status("xpf-usp0", 9000, |name, mtu| {
        assert_eq!(name, "xpf-usp0");
        assert_eq!(mtu, 9000);
        Ok(())
    });
    assert_eq!(live, 9000, "a successful reconcile installs the desired MTU");
    let snap = status.snapshot();
    assert!(!snap.degraded, "a successful reconcile is not degraded");
    assert_eq!(snap.live_mtu, 9000, "live MTU converges to the new ceiling");
}

/// #5801 fail-on-revert: a FAILED day-2 reconcile must KEEP the current live
/// MTU — unlike the creation-time `apply_mtu_status`, which falls a failure
/// back to the 1500 kernel default because the TUN was just created at 1500. On
/// a reconcile the running TUN already carries its last-programmed MTU, so
/// resetting `live_mtu` to 1500 would wrongly refuse frames the device can
/// still carry. If `reprogram_mtu_status` reverts to the creation-path 1500
/// fallback (or to `apply_mtu_status`), the retained-MTU assertion fails.
#[test]
fn reprogram_mtu_status_keeps_live_on_failure() {
    let status = SharedStatus::new();
    // Simulate a TUN already reconciled up to a 9000 jumbo ceiling.
    status.live_mtu.store(9000, Ordering::Relaxed);
    status.degraded.store(false, Ordering::Relaxed);

    // A later reconcile whose SIOCSIFMTU fails must leave the live MTU at 9000
    // (the running TUN is unchanged), mark degraded, and record the error.
    let live = status.reprogram_mtu_status("xpf-usp0", 4000, |_name, _mtu| {
        Err("SIOCSIFMTU xpf-usp0 mtu=4000: Operation not permitted".to_string())
    });
    assert_eq!(
        live, 9000,
        "a failed reconcile retains the current live MTU, not the 1500 default"
    );
    let snap = status.snapshot();
    assert_eq!(snap.live_mtu, 9000, "live MTU is unchanged on a failed program");
    assert!(snap.degraded, "a failed reconcile marks the path degraded");
    assert!(
        !snap.last_error.is_empty(),
        "the ioctl error is recorded for the operator"
    );
}

/// #5801 fail-on-revert (METHOD): a day-2 reconcile on the PRESERVED reinjector
/// must reprogram its live MTU field AND converge enqueue admission, so a frame
/// between the old (1500) and new (9000) ceiling is no longer MTU-refused. An
/// injected SUCCEEDING programmer stands in for the real `SIOCSIFMTU` (unit
/// tests run without CAP_NET_ADMIN). With the bug (reconcile is a no-op) `mtu()`
/// and `live_mtu` stay at 1500 and the 8000-byte frame stays `MtuExceeded`, so
/// the post-reconcile assertions fail.
#[test]
fn reconcile_mtu_reprograms_live_tun_and_admission() {
    let reinjector =
        SlowPathReinjector::new_without_worker(1500);
    // Force the deterministic 1500 startup state (the worker may not have run,
    // and without CAP_NET_ADMIN its TUN open fails — irrelevant to the MTU
    // admission gate, which is driven entirely by status.live_mtu).
    reinjector
        .status
        .live_mtu
        .store(DEFAULT_TUN_MTU as i64, Ordering::Relaxed);
    reinjector.status.degraded.store(false, Ordering::Relaxed);
    assert_eq!(reinjector.mtu(), 1500, "reinjector starts at the 1500 ceiling");

    // Pre: an 8000-byte frame (between the old 1500 and new 9000 ceiling) is
    // MTU-refused. This return path precedes the tx channel, so it is
    // independent of whether the worker's TUN actually opened.
    let before = reinjector.enqueue(vec![0u8; 8000]).expect("enqueue pre-reconcile");
    assert!(
        matches!(before, EnqueueOutcome::MtuExceeded),
        "an 8000-byte frame must be MTU-refused while the live TUN is 1500"
    );

    // Day-2 reconcile 1500 -> 9000 with a SUCCEEDING injected programmer.
    let live = reinjector.reconcile_mtu(9000, |_name, _mtu| Ok(()));
    assert_eq!(live, 9000, "a successful reconcile installs the desired MTU");
    assert_eq!(
        reinjector.mtu(),
        9000,
        "reconcile updates the reinjector's live mtu() field"
    );
    let snap = reinjector.status();
    assert_eq!(snap.live_mtu, 9000, "live_mtu converges to the new ceiling");
    assert!(!snap.degraded, "a successful reconcile is not degraded");

    // Post: the same 8000-byte frame is NO LONGER MTU-refused. Depending on
    // whether the worker's TUN opened, enqueue now returns Accepted (worker
    // alive) or a worker-not-running Err (the worker could not open the TUN in
    // this environment) — either way it is NOT the MtuExceeded outcome the
    // pre-reconcile 1500 state produced. If the reconcile were a no-op the live
    // MTU would still be 1500 and this WOULD be MtuExceeded.
    let after = reinjector.enqueue(vec![0u8; 8000]);
    assert!(
        !matches!(after, Ok(EnqueueOutcome::MtuExceeded)),
        "after reconcile to 9000 the 8000-byte frame must not be MTU-refused"
    );
}

/// #7820: a worker that cannot open its TUN must make `new` return `Err` with
/// the CAUSE, not `Ok` wrapping a reinjector whose worker has already exited.
///
/// Before the startup handshake, `new` returned `Ok` the instant the thread was
/// spawned. The worker then failed `open_tun`, recorded the reason, cleared
/// `active` and returned — so the caller held a reinjector backed by a dropped
/// receiver, every enqueue reported the downstream symptom "slow-path worker is
/// not running", and the real reason was unreachable in `last_error`. The one
/// production caller (`reconcile/snapshot.rs`) has an `Err` arm that publishes
/// the cause into `last_slow_path_status`; this is what makes it reachable.
///
/// The device name is deliberately longer than IFNAMSIZ (15) so `open_tun`
/// fails on EVERY machine. Relying on the suite being unprivileged would make
/// this pass for an environmental reason and silently stop testing anything on
/// a box with CAP_NET_ADMIN — the class of vacuous green that produced #7820 in
/// the first place.
#[test]
fn new_reports_the_workers_tun_failure_rather_than_a_dead_ok() {
    let too_long = "xpf-usp-name-well-past-ifnamsiz";
    assert!(too_long.len() > 15, "the name must exceed IFNAMSIZ to fail everywhere");

    // `expect_err` would need `Debug` on the reinjector; match instead.
    let err = match SlowPathReinjector::new(too_long, 1500) {
        Ok(_) => panic!(
            "a reinjector whose TUN cannot open must not construct successfully \
             — `new` returned Ok wrapping a worker that has already exited"
        ),
        Err(err) => err,
    };

    assert!(
        !err.is_empty(),
        "the constructor must carry the worker's recorded cause, not an empty string"
    );
    assert!(
        !err.contains("slow-path worker is not running"),
        "the constructor must report the CAUSE, not the downstream enqueue symptom: {err}"
    );
}

#[test]
fn rate_limiter_refills_after_window() {
    // Token-bucket: drain the 1-token budget, then advance the injected
    // clock by a full second so exactly one token re-accrues.
    let mut limiter = RateLimiter::new(1, 128);
    let t0 = Instant::now();
    assert!(limiter.allow_at(t0, 64));
    assert!(!limiter.allow_at(t0, 64));
    assert!(limiter.allow_at(t0 + Duration::from_secs(1), 64));
}

/// #2912 fail-on-revert: the fixed-window limiter admits up to **2x** the
/// configured rate across a window boundary — a sender pacing its first full
/// budget to the last instant of window N and its second full budget to the
/// first instant of window N+1 gets two budgets in an arbitrarily short
/// real interval, because the boundary reset zeroes the counters regardless
/// of how recently the budget was spent.
///
/// This drives the limiter with an INJECTED clock (`allow_at`) so the
/// boundary is exact and deterministic. We spend the whole budget at t0
/// (the end of window N for the fixed window: its window started at t0), then
/// jump the clock to t0 + 1.001s — just past the fixed window's 1s reset
/// threshold but only ~1s of real time — and try to drain a second budget.
///
/// We model the exact straddle attack the issue describes: the fixed window
/// starts at t0. The sender spends its FULL budget at the very END of window
/// N (t0 + 0.999s) and its FULL budget at the very START of window N+1
/// (t0 + 1.001s) — TWO budgets across a 2ms real interval. The total
/// admitted in that 2ms must be at most one budget plus the ~0.02 tokens
/// that refill in 2ms — i.e. one budget — NOT two. The fixed-window bug
/// admits 2*rate here (window N late budget + window N+1 reset budget); the
/// token bucket admits only ~rate because just 2ms of tokens accrued between
/// the two bursts.
///
/// FAIL-ON-REVERT: with the fixed-window `allow_at` reinstated, the count
/// across the 2ms straddle is 2*rate and the `<= rate + slack` assertion goes
/// RED. The token bucket keeps it at rate.
#[test]
fn rate_limiter_no_double_budget_across_boundary() {
    let rate: u64 = 10;
    let mut limiter = RateLimiter::new(rate, 1_000_000);
    let t0 = Instant::now();

    // Warm to steady state: at the END of window N the bucket is full and
    // the fixed window has not yet crossed 1s. Spend the full budget here.
    let late_n = t0 + Duration::from_millis(999);
    let mut burst_end_of_n = 0u64;
    while limiter.allow_at(late_n, 100) {
        burst_end_of_n += 1;
        if burst_end_of_n > rate * 4 {
            break;
        }
    }
    assert_eq!(
        burst_end_of_n, rate,
        "end-of-window-N burst is one full budget"
    );

    // 2ms later we cross into window N+1. The fixed window RESETS and hands
    // out a SECOND full budget; the token bucket has only accrued
    // 2ms * 10/s = 0.02 tokens, so it admits nothing.
    let start_n1 = t0 + Duration::from_millis(1_001);
    let mut burst_start_of_n1 = 0u64;
    while limiter.allow_at(start_n1, 100) {
        burst_start_of_n1 += 1;
        if burst_start_of_n1 > rate * 4 {
            break;
        }
    }
    // Total across the 2ms straddle must not be a second full budget.
    // Allow a 1-packet slack for the sub-token accrual rounding.
    assert!(
        burst_start_of_n1 <= 1,
        "the 2ms boundary straddle must not refill a second budget — only \
             ~0.02 tokens accrue in 2ms; got {burst_start_of_n1} (fixed-window 2x, #2912)"
    );
}

/// #2912 fail-on-revert (the sharp discriminator): with only a SUB-second of
/// real spacing after the budget is drained, the token bucket REFUSES — it
/// has accrued only a fraction of a token. The fixed window admits a full
/// budget the instant its window crosses 1s, with no regard for how recently
/// the budget was spent, which is exactly the 2x-burst defect (two budgets in
/// ~2ms by straddling the boundary).
///
/// We drain the budget at t0, then advance only 100ms (0.1s). At 10 tokens/s
/// that is 1.0 token of refill — right at the edge — so we use 99ms to stay
/// strictly below one token and assert the packet is refused. The token
/// bucket admits 0 here; any window/period scheme that grants a full budget
/// on a boundary fails this assertion.
#[test]
fn rate_limiter_refuses_subsecond_refill_after_drain() {
    let rate: u64 = 10;
    let mut limiter = RateLimiter::new(rate, 1_000_000);
    let t0 = Instant::now();
    for _ in 0..rate {
        assert!(limiter.allow_at(t0, 100));
    }
    // 99ms * 10/s = 0.99 tokens — strictly below 1.
    let t1 = t0 + Duration::from_millis(99);
    assert!(
        !limiter.allow_at(t1, 100),
        "0.99 tokens refilled in 99ms — below one token, must refuse (#2912)"
    );
    // One more millisecond (total 100ms → 1.0 token) admits exactly one.
    let t2 = t0 + Duration::from_millis(100);
    assert!(
        limiter.allow_at(t2, 100),
        "at 100ms exactly one token has refilled — admit one"
    );
    assert!(
        !limiter.allow_at(t2, 100),
        "and only one — the second is refused with no further time"
    );
}

/// The bucket caps at one second of tokens: arbitrarily long idle time does
/// NOT let a sender bank an unbounded burst. After idling for 100s a sender
/// may still only emit the per-second budget at once.
#[test]
fn rate_limiter_bucket_caps_at_one_second() {
    let rate: u64 = 5;
    let mut limiter = RateLimiter::new(rate, 1_000_000);
    let t0 = Instant::now();
    // Drain the initial full bucket.
    for _ in 0..rate {
        assert!(limiter.allow_at(t0, 100));
    }
    assert!(!limiter.allow_at(t0, 100));
    // Idle 100s, then try to drain: only `rate` (not 500) admitted.
    let t1 = t0 + Duration::from_secs(100);
    let mut burst = 0u64;
    while limiter.allow_at(t1, 100) {
        burst += 1;
        if burst > rate * 100 {
            break;
        }
    }
    assert_eq!(
        burst, rate,
        "the bucket caps at one second of tokens — idle cannot bank a larger burst"
    );
}

/// A zero rate admits nothing (defensive: the configured defaults are
/// non-zero, but a 0 rate must never accrue tokens and silently pass).
#[test]
fn rate_limiter_zero_rate_admits_nothing() {
    let mut limiter = RateLimiter::new(0, 0);
    let t0 = Instant::now();
    assert!(!limiter.allow_at(t0, 1), "zero packet rate admits nothing");
    // Even after a long idle the zero-rate bucket stays empty.
    let t1 = t0 + Duration::from_secs(100);
    assert!(!limiter.allow_at(t1, 1), "zero rate never accrues tokens");
}

/// The byte bucket is independent of the packet bucket: a tiny packet rate
/// with a generous byte budget is bounded by packets, and a generous packet
/// rate with a tiny byte budget is bounded by bytes. A refused frame must
/// charge NEITHER bucket (so a too-big frame does not silently drain the
/// packet budget).
#[test]
fn rate_limiter_byte_bucket_is_independent() {
    // 1000 packets/s but only 150 bytes/s: a single 100-byte frame fits,
    // the next does not (200 > 150) until bytes refill.
    let mut limiter = RateLimiter::new(1000, 150);
    let t0 = Instant::now();
    assert!(
        limiter.allow_at(t0, 100),
        "first 100-byte frame fits in 150 byte budget"
    );
    assert!(
        !limiter.allow_at(t0, 100),
        "second 100-byte frame exceeds the 150-byte budget"
    );
    // The refused frame must not have consumed a packet token (still ~999
    // packet tokens) — proven by a tiny frame fitting the leftover bytes.
    assert!(
        limiter.allow_at(t0, 50),
        "a 50-byte frame fits the remaining ~50 byte budget; the refused \
             100-byte frame charged neither bucket"
    );
}

#[test]
fn status_snapshot_reflects_counters() {
    let status = SharedStatus::new();
    status.active.store(true, Ordering::Relaxed);
    status.queued_packets.store(2, Ordering::Relaxed);
    status.injected_packets.store(3, Ordering::Relaxed);
    status.set_mode("io_uring");
    status.set_device_name("xpf-usp0");
    status.set_last_error("none".to_string());
    let snap = status.snapshot();
    assert!(snap.active);
    assert_eq!(snap.queued_packets, 2);
    assert_eq!(snap.injected_packets, 3);
    assert_eq!(snap.mode, "io_uring");
    assert_eq!(snap.device_name, "xpf-usp0");
    assert_eq!(snap.last_error, "none");
}

/// A normal full write succeeds in a single `write()` call (no regression).
#[test]
fn sync_full_write_succeeds_single_call() {
    let len = 100usize;
    let mut calls = 0usize;
    let res = write_packet_atomic(len, |buf_len| {
        calls += 1;
        assert_eq!(buf_len, len, "writer must always be handed the full packet");
        buf_len as isize
    });
    assert!(res.is_ok());
    assert_eq!(calls, 1, "a full write must not loop");
}

/// #2407 fail-on-revert: a short count (0 < n < len) on the packet fd MUST
/// drop the packet (Err) — it must NOT issue a follow-up write of the
/// remaining bytes. The writer is invoked exactly once and always with the
/// FULL length; there is never a `write(bytes[n..])` of length `len - n`.
///
/// If the stream-style remainder loop were restored, the writer would be
/// called a SECOND time with `len - n` to finish the packet — corrupting the
/// TUN. This asserts call count == 1 and that the one call used the full
/// length, so a remainder resubmit fails the test.
#[test]
fn sync_short_write_drops_no_remainder() {
    let len = 100usize;
    let mut observed_lens = Vec::new();
    let res = write_packet_atomic(len, |buf_len| {
        observed_lens.push(buf_len);
        40 // partial: 40 of 100
    });
    let err = res.unwrap_err();
    assert!(
        err.contains("short write on packet fd"),
        "partial packet write must be a drop, got: {err}"
    );
    assert_eq!(
        observed_lens,
        vec![len],
        "a partial write must NOT trigger a remainder write — exactly one \
             full-length write, never a write of bytes[n..]"
    );
}

/// EINTR retries the WHOLE packet (offset 0), never a partial offset.
#[test]
fn sync_eintr_retries_whole_packet() {
    let len = 100usize;
    let mut observed_lens = Vec::new();
    let mut first = true;
    let res = write_packet_atomic(len, |buf_len| {
        observed_lens.push(buf_len);
        if first {
            first = false;
            // Simulate write() returning -1 with errno = EINTR.
            set_errno(libc::EINTR);
            -1
        } else {
            buf_len as isize
        }
    });
    assert!(res.is_ok(), "EINTR must retry, not fail");
    assert_eq!(
        observed_lens,
        vec![len, len],
        "EINTR retry must re-issue the WHOLE packet, never bytes[n..]"
    );
}

/// A zero count is treated as a short write and dropped (no infinite loop).
#[test]
fn sync_zero_write_drops() {
    let res = write_packet_atomic(100, |_| 0);
    assert!(res.unwrap_err().contains("short write on packet fd"));
}

/// A hard error (non-EINTR negative) drops the packet.
#[test]
fn sync_hard_error_drops() {
    let res = write_packet_atomic(100, |_| {
        set_errno(libc::EIO);
        -1
    });
    assert!(res.unwrap_err().contains("slow-path write"));
}

// --- #2438 NON-BLOCKING packet-write helper -----------------------
//
// These cover the WG/GRE local-delivery TUN write paths
// (`write_packet_nonblocking`), whose fds are O_NONBLOCK. The ONE
// behavioural difference from the blocking helper is the
// WouldBlock/EAGAIN arm: it must RETRY the WHOLE packet (backpressure
// on a non-blocking fd is not a fault), never resume `buf[n..]`, and
// never drop the packet outright the way the blocking #2407 helper
// does.

/// A normal full write succeeds in a single `write()` (no regression).
#[test]
fn nb_full_write_succeeds_single_call() {
    let len = 100usize;
    let mut calls = 0usize;
    let res = write_packet_atomic_nonblocking(len, |buf_len| {
        calls += 1;
        assert_eq!(buf_len, len, "writer must always be handed the full packet");
        buf_len as isize
    }, || {});
    assert!(res.is_ok());
    assert_eq!(calls, 1, "a full write must not loop");
}

/// #2438 fail-on-revert (corruption): a SHORT count (0 < n < len) on
/// the non-blocking packet fd MUST drop the packet (Err) and issue
/// EXACTLY ONE write of the FULL length — never a follow-up
/// `write(buf[n..])` of `len - n`. The std `Write::write_all` this
/// replaced loops on `Ok(n)` and re-writes the remainder, injecting it
/// as a second malformed packet (the #2407 corruption class). If that
/// loop is restored, the writer is called a second time with `len - n`
/// and this fails the call-count + observed-length assertion.
#[test]
fn nb_short_write_drops_no_remainder() {
    let len = 100usize;
    let mut observed_lens = Vec::new();
    let res = write_packet_atomic_nonblocking(len, |buf_len| {
        observed_lens.push(buf_len);
        40 // partial: 40 of 100
    }, || {});
    let err = res.unwrap_err();
    assert_eq!(
        err.raw_os_error(),
        Some(libc::EMSGSIZE),
        "a partial packet write must be a (non-fatal) drop, got: {err}"
    );
    assert_eq!(
        observed_lens,
        vec![len],
        "a partial write must NOT trigger a remainder write — exactly one \
             full-length write, never a write of buf[n..]"
    );
}

/// #2438 fail-on-revert (packet loss): WouldBlock/EAGAIN on the
/// NON-BLOCKING fd is legitimate backpressure — the helper must RETRY
/// the WHOLE packet (offset 0), NOT drop it. The blocking #2407 helper
/// drops on EAGAIN (its fd can never legitimately block); doing that
/// here would lose packets under load, which is the #2438 bug. This
/// asserts the retried write is re-issued at full length and ultimately
/// succeeds. If the EAGAIN arm were changed to drop (the blocking
/// behaviour), the second full-length write never happens and the
/// observed-length vec is `[len]` not `[len, len]`.
#[test]
fn nb_wouldblock_retries_whole_packet() {
    let len = 100usize;
    let mut observed_lens = Vec::new();
    let mut first = true;
    let res = write_packet_atomic_nonblocking(len, |buf_len| {
        observed_lens.push(buf_len);
        if first {
            first = false;
            set_errno(libc::EAGAIN);
            -1
        } else {
            buf_len as isize
        }
    }, || {});
    assert!(res.is_ok(), "WouldBlock must retry, not drop");
    assert_eq!(
        observed_lens,
        vec![len, len],
        "WouldBlock retry must re-issue the WHOLE packet, never buf[n..], \
             and must not drop it"
    );
}

/// EINTR retries the WHOLE packet (offset 0), like the blocking helper.
#[test]
fn nb_eintr_retries_whole_packet() {
    let len = 100usize;
    let mut observed_lens = Vec::new();
    let mut first = true;
    let res = write_packet_atomic_nonblocking(len, |buf_len| {
        observed_lens.push(buf_len);
        if first {
            first = false;
            set_errno(libc::EINTR);
            -1
        } else {
            buf_len as isize
        }
    }, || {});
    assert!(res.is_ok(), "EINTR must retry, not fail");
    assert_eq!(
        observed_lens,
        vec![len, len],
        "EINTR retry re-issues the whole packet"
    );
}

/// A WouldBlock that never clears is bounded: the helper gives up
/// after `NONBLOCK_WOULDBLOCK_RETRY_BUDGET` retries and drops the
/// packet with a non-fatal `ENOBUFS` (so the caller's fatal-errno
/// classifier drops + counts rather than killing the thread). Without
/// the bound this would spin forever. The writer is called
/// budget-plus-one times, always at full length, never a remainder.
#[test]
fn nb_wouldblock_budget_is_bounded_and_drops() {
    let len = 100usize;
    let mut calls = 0u32;
    let mut all_full_len = true;
    let res = write_packet_atomic_nonblocking(len, |buf_len| {
        calls += 1;
        if buf_len != len {
            all_full_len = false;
        }
        set_errno(libc::EAGAIN);
        -1
    }, || {});
    let err = res.unwrap_err();
    assert_eq!(
        err.raw_os_error(),
        Some(libc::ENOBUFS),
        "exhausted WouldBlock budget drops with non-fatal ENOBUFS, got: {err}"
    );
    assert_eq!(
        calls,
        NONBLOCK_WOULDBLOCK_RETRY_BUDGET + 1,
        "the busy-spin must be bounded by the retry budget"
    );
    assert!(all_full_len, "every retry must use the WHOLE packet length");
}

/// A hard error (e.g. EBADF) drops with the underlying errno preserved
/// so the WG/GRE fatal-errno classifier can act on it.
#[test]
fn nb_hard_error_preserves_errno() {
    let res = write_packet_atomic_nonblocking(100, |_| {
        set_errno(libc::EBADF);
        -1
    }, || {});
    assert_eq!(
        res.unwrap_err().raw_os_error(),
        Some(libc::EBADF),
        "hard errno must propagate for fatal-errno classification"
    );
}

/// Set the thread-local errno so the seam can simulate `libc::write`'s
/// errno reporting. `io::Error::last_os_error()` reads this.
fn set_errno(e: libc::c_int) {
    unsafe {
        *libc::__errno_location() = e;
    }
}

/// #2408: `set_if_mtu` rejects a non-positive MTU before touching any
/// device (defensive — the caller sources a clamped value, but a 0/neg
/// MTU must never be programmed). FAILS if the `mtu <= 0` guard is dropped
/// (the call would then open a socket and attempt the ioctl).
#[test]
fn set_if_mtu_rejects_nonpositive() {
    assert!(
        set_if_mtu("xpf-usp0", 0)
            .unwrap_err()
            .contains("invalid MTU")
    );
    assert!(
        set_if_mtu("xpf-usp0", -1)
            .unwrap_err()
            .contains("invalid MTU")
    );
}

/// #2479: the `ioctl_then_close` seam must capture the ioctl's errno
/// BEFORE `close()` runs, so a failing close() cannot clobber the reported
/// error. This is the deterministic fail-on-revert guard for both
/// `set_if_up` (SIOCSIFFLAGS) and `set_if_mtu` (SIOCSIFMTU), which both
/// route their capture-then-close through this seam.
///
/// We make close() FAIL deterministically by handing the seam an invalid
/// fd (`-1`): `close(-1)` returns -1 and sets errno to `EBADF`. The ioctl
/// closure instead leaves a sentinel errno (`ENODEV`). The seam must
/// return the SENTINEL — proving the capture happened before close.
///
/// FAIL-ON-REVERT: if the capture is moved to AFTER `close()` (the #2479
/// bug), `err` carries `EBADF` (close's errno), not `ENODEV`, and this
/// assertion goes RED. The valid-fd path is exercised by the live
/// `set_if_mtu_reports_ioctl_failure` test below.
#[test]
fn ioctl_then_close_captures_errno_before_close() {
    let (rc, err, close_rc) = ioctl_then_close(-1, |_fd| {
        // Simulate a failing ioctl that leaves ENODEV in errno.
        set_errno(libc::ENODEV);
        -1
    });
    assert_eq!(rc, -1, "the simulated ioctl returns failure");
    assert_eq!(close_rc, -1, "close(-1) must fail (EBADF)");
    assert_eq!(
        err.raw_os_error(),
        Some(libc::ENODEV),
        "seam must report the IOCTL errno (ENODEV), not close()'s EBADF: {err}"
    );
    assert_ne!(
        err.raw_os_error(),
        Some(libc::EBADF),
        "the close()-clobbered errno must NOT leak through: {err}"
    );
}

/// #2479 (live path): a genuine `SIOCSIFMTU` failure surfaces a non-zero
/// ioctl errno, never close()'s success. Targets a nonexistent interface
/// (no NIC/privilege needed — opening an `AF_INET`/`SOCK_DGRAM` socket and
/// issuing a failing ioctl works in the sandbox). The errno varies with
/// privileges (`ENODEV`/`ENXIO` unprivileged, `EPERM` when CAP_NET_ADMIN
/// is checked first), so we assert only the load-bearing property: the
/// message carries a non-zero os-error, not "success (os error 0)".
#[test]
fn set_if_mtu_reports_ioctl_failure() {
    let err =
        set_if_mtu("xpf-nodev-zzz9", 9000).expect_err("ioctl on a nonexistent interface must fail");
    assert!(
        err.contains("SIOCSIFMTU"),
        "error should name the failing ioctl: {err}"
    );
    assert!(
        err.contains("os error") && !err.contains("os error 0"),
        "error must report a non-zero ioctl os-error, not success: {err}"
    );
}

/// #2408: the MTU is written into the `ifru.mtu` arm of the ifreq union
/// that `SIOCSIFMTU` reads. FAILS if the value is not stored (e.g. the
/// assignment is removed) — the union would carry 0, not 9000.
#[test]
fn ifreq_carries_mtu_value() {
    let mut ifr = IfReq::new("xpf-usp0", 0).unwrap();
    ifr.ifru.mtu = 9000;
    // SAFETY: we just wrote the `mtu` arm, so reading it back is defined.
    assert_eq!(unsafe { ifr.ifru.mtu }, 9000);
    assert_eq!(ifr.name_string(), "xpf-usp0");
}

/// #13706: `IfReq` must match the kernel `struct ifreq` ABI (40 bytes:
/// 16-byte name + 24-byte `ifr_ifru` union whose largest member is
/// `struct ifmap`). A 32-byte struct under-allocates every ioctl buffer
/// handed to the kernel.
#[test]
fn ifreq_layout_matches_kernel_ifreq() {
    assert_eq!(
        std::mem::size_of::<IfReq>(),
        40,
        "sizeof(IfReq) must equal kernel sizeof(struct ifreq)"
    );
    assert_eq!(
        std::mem::align_of::<IfReq>(),
        8,
        "align(IfReq) must equal kernel _Alignof(struct ifreq)"
    );
    assert_eq!(
        std::mem::size_of::<Ifru>(),
        24,
        "sizeof(Ifru) must equal kernel sizeof(ifr_ifru) (largest member: struct ifmap)"
    );
}

/// #13706: ioctl requests must not expose uninitialized bytes in the larger
/// ifreq union after initialization through the flags arm.
#[test]
fn ifreq_initializes_full_ioctl_union() {
    let ifr = IfReq::new("xpf-usp0", 0x1234).unwrap();
    // SAFETY: IfMap's explicit padding makes the union's 24-byte object
    // representation fully initialized by IfReq::new.
    let union_bytes = unsafe {
        std::slice::from_raw_parts(
            (&ifr.ifru as *const Ifru).cast::<u8>(),
            std::mem::size_of::<Ifru>(),
        )
    };
    let mut expected = [0; 24];
    expected[..std::mem::size_of::<libc::c_short>()].copy_from_slice(&0x1234i16.to_ne_bytes());
    assert_eq!(union_bytes, expected);
}

use crate::io_uring_write::WriteResult;
use std::cell::Cell;

/// #2477 fail-on-revert: a PARTIAL io_uring write (`WriteResult::Transferred`)
/// already placed bytes on the packet-oriented TUN. Classification MUST NOT
/// invoke the synchronous write — doing so re-sends the whole frame on top of
/// the truncated one (truncated + duplicate delivery).
///
/// The sync-fallback thunk records whether it ran. With the old behaviour
/// (sync on ANY error), the thunk would fire for this partial and the assertions
/// below fail.
#[test]
fn partial_iouring_write_does_not_sync_fallback() {
    let sync_ran = Cell::new(false);
    let outcome = classify_io_uring_write(
        WriteResult::Transferred(
            vec![0u8; 1400],
            "slow-path io_uring short write on packet fd: wrote 40 of 1400 bytes".to_string(),
        ),
        |_b| {
            sync_ran.set(true);
            Ok(())
        },
    );
    assert!(
        !sync_ran.get(),
        "a partial io_uring write must NOT sync-retry — re-sending the whole \
             packet on top of the bytes already on the TUN double-transmits (#2477)"
    );
    assert!(
        outcome.result.is_err(),
        "the partial packet must be DROPPED (Err), not silently succeeded"
    );
    assert!(
        !outcome.ring_terminal,
        "a reaped partial is a packet anomaly, not a ring death — keep io_uring"
    );
}

/// #5800: an ambiguous reap where the SQE may still be in flight is now a
/// `Deferred` (the owned buffer is parked in the ring's registry, not handed
/// back) — never sync-retry (the buffer is no longer ours and a re-send could
/// double-transmit).
#[test]
fn ambiguous_reap_error_does_not_sync_fallback() {
    let sync_ran = Cell::new(false);
    let outcome = classify_io_uring_write(
        WriteResult::Deferred {
            id: 7,
            message: "slow-path io_uring wait interrupted repeatedly (4096 EINTR)".to_string(),
            fatal_ring: false,
        },
        |_b| {
            sync_ran.set(true);
            Ok(())
        },
    );
    assert!(
        !sync_ran.get(),
        "an in-flight-ambiguous (deferred) error must not sync-retry"
    );
    assert!(outcome.result.is_err());
}

/// Complement: a ZERO-byte io_uring failure (`WriteResult::NothingWritten`) put
/// nothing on the TUN, so the synchronous fallback MUST run from the handed-back
/// buffer — the packet is still deliverable and dropping it would be a regression.
#[test]
fn zero_byte_iouring_failure_does_sync_fallback() {
    let sync_ran = Cell::new(false);
    let outcome = classify_io_uring_write(
        WriteResult::NothingWritten(
            vec![0u8; 64],
            "slow-path io_uring write failed: Input/output error".to_string(),
        ),
        |b| {
            sync_ran.set(true);
            assert_eq!(b.len(), 64, "the handed-back buffer feeds the sync retry");
            Ok(())
        },
    );
    assert!(
        sync_ran.get(),
        "a zero-byte io_uring failure transferred nothing — sync-retry MUST run"
    );
    assert!(
        outcome.result.is_ok(),
        "the sync fallback succeeded, so the result is Ok"
    );
}

/// The happy path: a successful io_uring write never touches the sync path.
#[test]
fn successful_iouring_write_skips_sync_fallback() {
    let sync_ran = Cell::new(false);
    let outcome = classify_io_uring_write(WriteResult::Done(vec![0u8; 4]), |_b| {
        sync_ran.set(true);
        Ok(())
    });
    assert!(
        !sync_ran.get(),
        "a successful io_uring write must not sync-retry"
    );
    assert!(outcome.result.is_ok());
}

// ── #5172: io_uring WriteMode must DEMOTE to SyncFallback after a TERMINAL
// runtime ring failure, so subsequent slow-path packets stop retrying the
// broken ring (which degrades BGP/OSPF/mgmt/local traffic). Mirrors the
// state_writer #2958 runtime-demotion, adding a terminal-vs-transient split. ──

/// #5172 + #5800: `classify_io_uring_write` separates packet-transfer certainty
/// from ring health. A FATAL ring — `WriteResult::Deferred { fatal_ring: true }`,
/// the owned buffer parked in the registry pending teardown — must (a) flag
/// `ring_terminal` so the loop demotes, and (b) DROP the packet WITHOUT invoking
/// the sync fallback (the deferred write may be in flight and the buffer is
/// retained by the ring — re-sending would double-transmit, NO-RETRY).
#[test]
fn classify_terminal_ring_failure_flags_demote_and_does_not_resend() {
    let sync_ran = Cell::new(false);
    let outcome = classify_io_uring_write(
        WriteResult::Deferred {
            id: 3,
            message: "slow-path io_uring permanent submit/wait error: EBADF".to_string(),
            fatal_ring: true,
        },
        |_b| {
            sync_ran.set(true);
            Ok(())
        },
    );
    assert!(
        outcome.ring_terminal,
        "a fatal io_uring ring failure must be classified TERMINAL so the worker \
         demotes to sync (#5172)"
    );
    assert!(
        !sync_ran.get(),
        "the deferred (in-flight) packet must NOT be sync-resent (no double-transmit)"
    );
    assert!(
        outcome.result.is_err(),
        "the deferred packet is dropped (no-retry), so the result is Err"
    );
    assert!(
        outcome.demotion_cause.is_some(),
        "a terminal failure records a demotion cause for status.last_error"
    );
}

/// #5172 (complement / #2477 preserved): a TRANSIENT io_uring failure —
/// `NothingWritten` — put nothing on the TUN, so the per-call sync fallback
/// rescues THIS packet and the ring is NOT demoted (do not abandon io_uring on a
/// momentary blip). `ring_terminal` must be false.
#[test]
fn classify_transient_ring_failure_keeps_iouring_and_rescues_packet() {
    let sync_ran = Cell::new(false);
    let outcome = classify_io_uring_write(
        WriteResult::NothingWritten(
            vec![0u8; 128],
            "slow-path io_uring write failed: Input/output error".to_string(),
        ),
        |_b| {
            sync_ran.set(true);
            Ok(())
        },
    );
    assert!(
        !outcome.ring_terminal,
        "a nothing-written io_uring failure is TRANSIENT — keep io_uring, do not demote"
    );
    assert!(
        sync_ran.get(),
        "a transient (nothing-written) failure must sync-rescue the packet (#2477)"
    );
    assert!(outcome.result.is_ok(), "the sync fallback delivered the packet");
    assert!(outcome.demotion_cause.is_none());
}

/// #5800 fail-on-revert: a NON-fatal retry-ceiling deferral drops the packet but
/// KEEPS io_uring — the ring is otherwise healthy and the parked buffer is
/// reclaimed on a later write's reap. `ring_terminal` must be false, the sync
/// fallback must NOT run, and no demotion cause is recorded. Neutralising the
/// `ring_terminal: fatal_ring` line in `classify_io_uring_write` (e.g. hardcoding
/// `true`) would demote on every EINTR storm, turning this RED.
#[test]
fn classify_nonfatal_deferral_keeps_iouring_and_drops_packet() {
    let sync_ran = Cell::new(false);
    let outcome = classify_io_uring_write(
        WriteResult::Deferred {
            id: 9,
            message: "slow-path io_uring wait interrupted repeatedly (4096 EINTR)".to_string(),
            fatal_ring: false,
        },
        |_b| {
            sync_ran.set(true);
            Ok(())
        },
    );
    assert!(
        !outcome.ring_terminal,
        "a bare EINTR-ceiling storm is not a fatal ring — keep io_uring (#5800)"
    );
    assert!(!sync_ran.get(), "a deferred packet is not sync-resent");
    assert!(outcome.result.is_err(), "the deferred packet is dropped");
    assert!(
        outcome.demotion_cause.is_none(),
        "no demotion on a non-fatal deferral"
    );
}

/// #5172: a successful io_uring write is healthy — no demotion, no cause.
#[test]
fn classify_successful_write_is_healthy() {
    let outcome = classify_io_uring_write(WriteResult::Done(vec![0u8; 4]), |_b| Ok(()));
    assert!(!outcome.ring_terminal);
    assert!(outcome.result.is_ok());
    assert!(outcome.demotion_cause.is_none());
}

/// #5172 fail-on-revert: `apply_slowpath_outcome` is the runtime-demotion
/// chokepoint. On a TERMINAL ring failure it MUST demote `WriteMode` to
/// `SyncFallback` so every subsequent packet takes the sync branch (never the
/// broken ring), flip the reported `mode` to "sync", and record the demotion
/// cause. Reverting the `*mode = SyncFallback` assignment in `retire_ring_to_sync`
/// leaves `mode` as `IoUring`, turning the `matches!(mode, SyncFallback)`
/// assertion RED.
#[test]
fn terminal_ring_failure_demotes_write_mode_to_sync() {
    // Production always starts in io_uring when a ring is available; construct
    // that state. If the kernel cannot provide a ring (older CI), the demotion
    // path is unreachable — skip rather than give a false pass (mirrors the
    // state_writer #2958 demotion test).
    let ring = match crate::io_uring_write::RingWriter::new(256) {
        Ok(r) => r,
        Err(_) => {
            eprintln!("io_uring unavailable on this kernel; skipping demotion test");
            return;
        }
    };
    let mut mode = WriteMode::IoUring(ring);
    let status = SharedStatus::new();
    status.set_mode("io_uring");

    // A terminal outcome as `classify_io_uring_write` would produce for a wedged
    // ring: the packet is dropped (Err), the ring is terminal, a cause is set.
    let cause = "slow-path io_uring ring failure, demoting to sync: ring wedged".to_string();
    let outcome = SlowPathWriteOutcome {
        result: Err("slow-path io_uring submit/wait: ring wedged".to_string()),
        ring_terminal: true,
        demotion_cause: Some(cause.clone()),
    };
    apply_slowpath_outcome(outcome, &mut mode, 1400, &status);

    // (a) mode demoted — the core #5172 fix (fail-on-revert anchor).
    assert!(
        matches!(mode, WriteMode::SyncFallback),
        "a terminal io_uring ring failure MUST demote WriteMode to SyncFallback \
         so later packets stop retrying the broken ring (#5172)"
    );
    // (b) reported status flipped to sync, and the drop counters advanced with
    // the demotion cause recorded as last_error.
    let snap = status.snapshot();
    assert_eq!(snap.mode, "sync", "status.mode must report sync after demotion");
    assert_eq!(snap.write_errors, 1, "the dropped ambiguous packet counts a write error");
    assert_eq!(snap.dropped_packets, 1);
    assert_eq!(snap.dropped_bytes, 1400);
    assert_eq!(
        snap.last_error, cause,
        "last_error must record WHY io_uring was retired"
    );

    // (c) the demotion is durable: a following packet takes the SyncFallback
    // branch structurally (the enum can no longer reach the ring). A transient
    // (or successful) outcome on the now-sync mode must NOT resurrect io_uring.
    let ok = SlowPathWriteOutcome {
        result: Ok(()),
        ring_terminal: false,
        demotion_cause: None,
    };
    apply_slowpath_outcome(ok, &mut mode, 100, &status);
    assert!(
        matches!(mode, WriteMode::SyncFallback),
        "mode must stay sync for the worker's lifetime (no flapping / re-promote)"
    );
    assert_eq!(status.snapshot().injected_packets, 1, "the sync write injected");
}

/// #5172 guard: a TRANSIENT outcome must NOT demote — reverting the
/// `ring_terminal` gate to demote on every failure would abandon io_uring on a
/// momentary blip, which this catches (mode must stay IoUring).
#[test]
fn transient_outcome_does_not_demote_write_mode() {
    let ring = match crate::io_uring_write::RingWriter::new(256) {
        Ok(r) => r,
        Err(_) => {
            eprintln!("io_uring unavailable on this kernel; skipping no-demote test");
            return;
        }
    };
    let mut mode = WriteMode::IoUring(ring);
    let status = SharedStatus::new();
    status.set_mode("io_uring");

    // A transient failure that the sync fallback rescued: Ok result, not terminal.
    let outcome = SlowPathWriteOutcome {
        result: Ok(()),
        ring_terminal: false,
        demotion_cause: None,
    };
    apply_slowpath_outcome(outcome, &mut mode, 512, &status);

    assert!(
        matches!(mode, WriteMode::IoUring(_)),
        "a transient (non-terminal) failure must NOT demote — io_uring stays live"
    );
    assert_eq!(
        status.snapshot().mode,
        "io_uring",
        "status.mode must remain io_uring when no terminal failure occurred"
    );
    assert_eq!(status.snapshot().injected_packets, 1);
}

/// #7174 M05: every WouldBlock retry must WAIT for the device, not re-ask
/// immediately.
///
/// The arm used to be a bare `continue`, so a full TUN queue produced up to
/// NONBLOCK_WOULDBLOCK_RETRY_BUDGET back-to-back EAGAIN syscalls before the
/// packet was dropped — a tight spin that burns a core under sustained
/// backpressure, once per dropped packet.
///
/// WHY THIS ASSERTS THE WAIT COUNT RATHER THAN TIMING. The wait is injected as
/// a closure precisely so it is observable: a poll() buried inside the function
/// could not be asked whether it happened, and a timing assertion would be a
/// flake on a loaded box. Counting the injected waits binds the WIRING — remove
/// the `wait_writable()` call and this reds, while every pre-existing
/// WouldBlock test stays green because they only ever asserted the retry count.
#[test]
fn nb_wouldblock_waits_between_retries_7174() {
    let len = 100usize;
    let mut writes = 0usize;
    let mut waits = 0usize;
    // Two EAGAINs, then success.
    let res = write_packet_atomic_nonblocking(
        len,
        |buf_len| {
            writes += 1;
            if writes <= 2 {
                unsafe { *libc::__errno_location() = libc::EAGAIN };
                return -1;
            }
            buf_len as isize
        },
        || waits += 1,
    );
    assert!(res.is_ok(), "the write must succeed once the device drains");
    assert_eq!(writes, 3, "two EAGAINs then one successful write");
    assert_eq!(
        waits, 2,
        "each WouldBlock must be followed by a wait — one per retry. Zero waits \
         means the arm is spinning on the device again (#7174 M05)"
    );
}

/// Control: a write that succeeds first time must NOT wait. Without this, a
/// change that waited unconditionally would satisfy the cell above while adding
/// a poll to every single packet on the fast path.
#[test]
fn nb_successful_write_does_not_wait_7174() {
    let mut waits = 0usize;
    let res = write_packet_atomic_nonblocking(100, |buf_len| buf_len as isize, || waits += 1);
    assert!(res.is_ok());
    assert_eq!(
        waits, 0,
        "a write that never blocked must not poll — waiting unconditionally would \
         put a syscall on every packet"
    );
}

/// And the budget still bounds a genuinely wedged device: persistent EAGAIN
/// must terminate rather than wait forever, with one wait per retry.
#[test]
fn nb_wedged_device_still_terminates_with_bounded_waits_7174() {
    let mut waits = 0usize;
    let res = write_packet_atomic_nonblocking(
        100,
        |_| {
            unsafe { *libc::__errno_location() = libc::EAGAIN };
            -1
        },
        || waits += 1,
    );
    assert!(res.is_err(), "a permanently wedged device must give up, not hang");
    assert!(
        waits as u32 <= NONBLOCK_WOULDBLOCK_RETRY_BUDGET + 1,
        "waits must be bounded by the retry budget — the budget is what stops the \
         wait becoming an unbounded block, which would trade a CPU-burn for a \
         head-of-line stall. got {waits}"
    );
}

// #9637 F3 (GPT-1 form): staggered-start handshake matrix over the
// single-atom outlet outcomes. The load-bearing row is the second block's
// first: a live first outlet plus an initializing second must WAIT — never
// fail construction. The old two-load handshake failed exactly this shape
// (the live worker's io_uring-fallback note skewed the read); with one
// atomic per outlet that skew is unrepresentable — there is no input row
// for "live with a diagnostic", by construction. Genuine failure fast-fails
// without waiting for the sibling; both-pending timeout stays optimistic
// (pre-existing behaviour, not this lane's to change).
#[test]
fn handshake_step_staggered_start_waits_genuine_failure_fails() {
    use HandshakePoll::{Fail, Ready, Wait};
    use OutletInit::{Failed, Live, Starting};
    // Both live: ready.
    assert_eq!(handshake_step(Live, Live, false), Ready);
    // STAGGERED (F3): live + initializing waits, either side; both
    // initializing waits.
    assert_eq!(handshake_step(Live, Starting, false), Wait);
    assert_eq!(handshake_step(Starting, Live, false), Wait);
    assert_eq!(handshake_step(Starting, Starting, false), Wait);
    // GENUINE FAILURE: fast-fails, either outlet, without waiting for the
    // sibling — even against a live sibling.
    assert_eq!(handshake_step(Failed, Starting, false), Fail);
    assert_eq!(handshake_step(Failed, Live, false), Fail);
    assert_eq!(handshake_step(Starting, Failed, false), Fail);
    assert_eq!(handshake_step(Live, Failed, false), Fail);
    // TIMEOUT with anything pending: optimistic ready (pre-existing).
    assert_eq!(handshake_step(Starting, Starting, true), Ready);
    assert_eq!(handshake_step(Live, Starting, true), Ready);
}

/// #17169: the hermetic constructor must run the production V1 submit.
/// Each `admit_descriptor` refusal reason maps to exactly one ADMIT wire
/// reason; mutating the WORKER_QUEUE_BUSY arm to ADMIT_BAD_LEASE must fail
/// the BUSY cell below. All cells assert V1 routing (q0 queued == 0).
#[test]
fn v1_submit_reason_map_table_17169() {
    use crate::slowpath_reinject_9506::{
        ReinjectCore, ReinjectLease, ADMIT_BAD_LEASE, ADMIT_FULL, ADMIT_SHUTDOWN,
    };
    fn v1_frame(id: u64, flow_tag: u64, deadline: u64) -> SubmitFrame {
        SubmitFrame {
            lease: ReinjectLease { permit_epoch: 7, queue_epoch: 11, queue_number: 1, request_id: id },
            flow_tag, flags: 0,
            origin: CaptureOrigin::inet_forward(42, "owner", "stn"),
            bytes: vec![0x45u8; 64],
            snapshot_generation: 1, config_generation: 1, fib_generation: 1,
            zone_id: 1, if_id: 1,
            pmech_inventory_generation: 0, pmech_inventory_fib_generation: 0,
            pmech_policy_identity: [0; 32],
            deadline_mono_ns: deadline, deadline_clock_id: 1,
        }
    }
    fn v1_reinjector() -> (SlowPathReinjector, std::sync::Arc<ReinjectCore>) {
        let core = ReinjectCore::new_shared();
        core.publish_epochs(7, &[(1, 11)]);
        let r = SlowPathReinjector::new_without_worker_with_core(1500, core.clone());
        (r, core)
    }
    let future = || crate::afxdp::monotonic_nanos() + 500_000_000;
    // EVALUATOR_UNAVAILABLE (no published worker) -> ADMIT_SHUTDOWN.
    {
        let (r, core) = v1_reinjector();
        let d = r.submit_adjudicated_frame(v1_frame(1, 1, future()));
        assert!(!d.admitted);
        assert_eq!(d.reason, ADMIT_SHUTDOWN, "EVALUATOR_UNAVAILABLE cell");
        assert_eq!(core.live_count(), 1, "refused entry stays live until purge (socket pin)");
        assert_eq!(r.adjudicated_status().queued_packets, 0);
        assert_eq!(r.delegated_status().queued_packets, 0);
    }
    // Success: descriptor lands in worker queue, never q0.
    {
        let (r, core) = v1_reinjector();
        r.ipsec_inner_transport().publish_workers([0]);
        let d = r.submit_adjudicated_frame(v1_frame(2, 1, future()));
        assert!(d.admitted, "success cell must admit: {d:?}");
        assert_eq!(core.live_count(), 1);
        assert_eq!(r.adjudicated_status().queued_packets, 0, "V1 never q0");
        assert_eq!(r.delegated_status().queued_packets, 0, "V1 never q1");
        assert_eq!(r.ipsec_inner_transport().worker_pending(0), Some(1));
    }
    // WORKER_QUEUE_FULL -> ADMIT_FULL. Fill via transport directly (core
    // admit would consume request ids, but transport fill is the queue).
    {
        let (r, _core) = v1_reinjector();
        r.ipsec_inner_transport().publish_workers([0]);
        for i in 0..crate::afxdp::ipsec_inner_queue::IPSEC_INNER_QUEUE_DEPTH {
            let d = r.submit_adjudicated_frame(v1_frame(100 + i as u64, 1000 + i as u64, future()));
            assert!(d.admitted, "fill {i} must admit: {d:?}");
        }
        let d = r.submit_adjudicated_frame(v1_frame(9999, 9999, future()));
        assert!(!d.admitted);
        assert_eq!(d.reason, ADMIT_FULL, "WORKER_QUEUE_FULL cell");
        assert_eq!(r.adjudicated_status().queued_packets, 0);
        assert_eq!(r.delegated_status().queued_packets, 0);
    }
    // WORKER_QUEUE_BUSY -> ADMIT_FULL (mutating arm to BAD_LEASE fails here).
    {
        let (r, _core) = v1_reinjector();
        let transport = r.ipsec_inner_transport();
        transport.publish_workers([0]);
        transport.authority().add_worker(9);
        // live {0,9}; flow_tag 1 -> index 1 -> worker 9 (no queue).
        let d = r.submit_adjudicated_frame(v1_frame(7, 1, future()));
        assert!(!d.admitted, "BUSY cell must refuse: {d:?}");
        assert_eq!(d.reason, ADMIT_FULL, "WORKER_QUEUE_BUSY cell");
        assert_eq!(r.adjudicated_status().queued_packets, 0);
        assert_eq!(r.delegated_status().queued_packets, 0);
    }
    // Core P2 deadline refusal -> ADMIT_BAD_LEASE.
    {
        let (r, _core) = v1_reinjector();
        r.ipsec_inner_transport().publish_workers([0]);
        let past = crate::afxdp::monotonic_nanos().saturating_sub(1);
        let d = r.submit_adjudicated_frame(v1_frame(8, 1, past.max(1)));
        assert!(!d.admitted);
        assert_eq!(d.reason, ADMIT_BAD_LEASE, "expired deadline cell");
        assert_eq!(r.adjudicated_status().queued_packets, 0);
        assert_eq!(r.delegated_status().queued_packets, 0);
    }
    // Slab exhausted (submit acquire fails) -> ADMIT_FULL.
    {
        let (r, _core) = v1_reinjector();
        r.ipsec_inner_transport().publish_workers([0]);
        let pool = r.ipsec_inner_transport().pool().clone();
        let mut held = Vec::new();
        while let Some(id) = pool.acquire() { held.push(id); }
        let d = r.submit_adjudicated_frame(v1_frame(9, 1, future()));
        assert!(!d.admitted);
        assert_eq!(d.reason, ADMIT_FULL, "slab exhausted cell");
        for id in held { pool.force_release(id); }
    }
}

/// #13707 cross-outlet starvation: flooding the delegated outlet must not
/// consume the trusted outlet's rate-limit tokens. On the shared-limiter
/// code every enqueue_* variant spends from one Mutex<RateLimiter>, so a
/// delegated flood leaves the subsequent trusted (control-plane) punt
/// refused RateLimited.
#[test]
fn delegated_flood_does_not_starve_trusted_control_punt_13707() {
    let r = SlowPathReinjector::new_without_worker(1500);
    // Give each outlet a small deterministic budget without waiting for the
    // production defaults to drain.
    for limiter in &r.limiters {
        let mut limiter = limiter.lock().unwrap();
        limiter.max_packets_per_sec = 1;
        limiter.max_bytes_per_sec = 1500;
        limiter.packet_tokens = 1.0;
        limiter.byte_tokens = 1500.0;
    }
    // Spend the delegated outlet's entire initial allowance.
    assert!(matches!(
        r.enqueue_delegated(vec![0u8; 1500]).expect("enqueue delegated"),
        EnqueueOutcome::Accepted
    ));
    assert!(matches!(
        r.enqueue_delegated(vec![0u8; 1500]).expect("enqueue delegated"),
        EnqueueOutcome::RateLimited
    ));
    // Trusted control-plane punt (e.g. a 64-byte BGP keepalive) must be
    // admitted against the trusted outlet's untouched bucket.
    let keepalive = r.enqueue(vec![0u8; 64]).expect("enqueue trusted");
    assert!(
        matches!(keepalive, EnqueueOutcome::Accepted),
        "delegated flood must not starve a trusted control-plane punt"
    );
    // Adjudicated q0 admission shares the delegated TUN but not the
    // delegated (queue-1) bucket: it must still be admitted.
    let adjudicated = r
        .enqueue_adjudicated(vec![0u8; 64])
        .expect("enqueue adjudicated");
    assert!(
        matches!(adjudicated, EnqueueOutcome::Accepted),
        "delegated flood must not starve adjudicated reinjects"
    );
}

/// A token-bucket admission is provisional until its bounded queue accepts
/// the packet. Queue-full refusal must refund both packet and byte tokens.
#[test]
fn queue_full_refunds_slowpath_rate_limit_tokens_13707() {
    let r = SlowPathReinjector::new_without_worker(1500);
    // Fill the trusted queue while the production bucket has ample tokens.
    for _ in 0..DEFAULT_QUEUE_DEPTH {
        assert!(matches!(
            r.enqueue(vec![0u8; 64]).expect("fill queue"),
            EnqueueOutcome::Accepted
        ));
    }
    {
        let mut limiter = r.limiters[rate_limiter_index(PacketQueue::Trusted)]
            .lock()
            .unwrap();
        limiter.max_packets_per_sec = 1;
        limiter.max_bytes_per_sec = 64;
        limiter.packet_tokens = 1.0;
        limiter.byte_tokens = 64.0;
        limiter.last_refill = Instant::now();
    }
    // Both requests are refused by the full queue. The second must not become
    // RateLimited, which would show the first queue failure consumed a token.
    for _ in 0..2 {
        assert!(matches!(
            r.enqueue(vec![0u8; 64]).expect("queue-full enqueue"),
            EnqueueOutcome::QueueFull
        ));
    }
}

/// #17164 parity table: identical inners through BOTH descriptor builders
/// — the IPsec-inner descriptor (`ipsec_inner_descriptor`, deny-only
/// slowpath) and the shared tunnel-inner parser
/// (`parse_inner_protocol_and_offsets`, GRE/WG decap). A `None` from the
/// shared parser maps to (0,0,0) on the IPsec side; anything else must
/// match exactly. Each row cites the divergence it pins: short UDP and
/// ICMP diverged pre-fix (IPsec admitted short UDP with payload == L4
/// and stamped ICMP payload == L4 instead of L4+8), and TCP+options was
/// the #13713 copy-caused bug.
#[test]
fn ipsec_inner_descriptor_matches_shared_parser_17164() {
    use crate::afxdp::frame::parse_inner_protocol_and_offsets;
    use crate::session::SHIM_PROTO_FRAGMENT_NO_L4;

    fn v4(protocol: u8, frag_off: u16, l4: &[u8]) -> Vec<u8> {
        let total = 20 + l4.len();
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[6..8].copy_from_slice(&frag_off.to_be_bytes());
        p[9] = protocol;
        p[20..].copy_from_slice(l4);
        p
    }
    fn v6(next: u8, chain: &[u8], l4: &[u8]) -> Vec<u8> {
        let mut p = vec![0u8; 40];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&((chain.len() + l4.len()) as u16).to_be_bytes());
        p[6] = next;
        p.extend_from_slice(chain);
        p.extend_from_slice(l4);
        p
    }
    fn frag_hdr(next: u8, off_word: u16) -> Vec<u8> {
        let mut h = vec![0u8; 8];
        h[0] = next;
        h[2..4].copy_from_slice(&off_word.to_be_bytes());
        h
    }
    fn hbh_tcp() -> Vec<u8> {
        // Hop-by-Hop (len 0 => 8 bytes) then TCP.
        let mut h = vec![0u8; 8];
        h[0] = 6;
        h
    }
    fn ah_tcp() -> Vec<u8> {
        // AH: next=TCP, len=0 => (0+2)*4 = 8 bytes, then TCP.
        let mut h = vec![0u8; 8];
        h[0] = 6;
        h[1] = 0;
        h
    }

    let mut tcp_opts = vec![0u8; 32 + 4];
    tcp_opts[12] = 8 << 4; // 32-byte TCP header
    let mut tcp20 = vec![0u8; 20 + 3];
    tcp20[12] = 5 << 4;

    // (name, packet, family, expected shared-parser verdict)
    let cases: Vec<(&str, Vec<u8>, u8, Option<(u8, u16, u16)>)> = vec![
        // Short UDP: 2 L4 bytes (< 8-byte header) must fail closed on both.
        (
            "v4 short UDP",
            v4(17, 0, &[0u8; 2]),
            libc::AF_INET as u8,
            None,
        ),
        (
            "v4 UDP ok",
            v4(17, 0, &[0u8; 8 + 3]),
            libc::AF_INET as u8,
            Some((17, 20, 28)),
        ),
        // ICMP payload is L4+8, not L4 (pre-fix IPsec stamped 20).
        (
            "v4 ICMP",
            v4(1, 0, &[0u8; 8 + 2]),
            libc::AF_INET as u8,
            Some((1, 20, 28)),
        ),
        (
            "v4 short ICMP",
            v4(1, 0, &[0u8; 4]),
            libc::AF_INET as u8,
            None,
        ),
        (
            "v4 TCP+options",
            v4(6, 0, &tcp_opts),
            libc::AF_INET as u8,
            Some((6, 20, 52)),
        ),
        // Non-first fragments: sentinel, payload == L4, on both.
        (
            "v4 non-first frag",
            v4(6, 185, &[0u8; 20]),
            libc::AF_INET as u8,
            Some((SHIM_PROTO_FRAGMENT_NO_L4, 20, 20)),
        ),
        (
            "v6 non-first frag",
            v6(44, &frag_hdr(6, 0x05c8), &[0u8; 20]),
            libc::AF_INET6 as u8,
            Some((SHIM_PROTO_FRAGMENT_NO_L4, 48, 48)),
        ),
        // IPv6 extension chains resolve to the inner TCP on both.
        (
            "v6 HbH->TCP",
            v6(0, &hbh_tcp(), &tcp20),
            libc::AF_INET6 as u8,
            Some((6, 48, 68)),
        ),
        (
            "v6 AH->TCP",
            v6(51, &ah_tcp(), &tcp20),
            libc::AF_INET6 as u8,
            Some((6, 48, 68)),
        ),
        (
            "v6 short UDP",
            v6(17, &[], &[0u8; 2]),
            libc::AF_INET6 as u8,
            None,
        ),
        (
            "v6 ICMPv6",
            v6(58, &[], &[0u8; 8 + 1]),
            libc::AF_INET6 as u8,
            Some((58, 40, 48)),
        ),
    ];

    for (name, pkt, family, expected) in cases {
        assert_eq!(
            parse_inner_protocol_and_offsets(&pkt, family),
            expected,
            "{name}: shared parser verdict changed"
        );
        let desc = ipsec_inner_descriptor(&ipsec_descriptor_frame(pkt), 1, 1, 1);
        let ipsec = match expected {
            Some((protocol, rel_l4, payload)) => (rel_l4, protocol, payload),
            None => (0, 0, 0),
        };
        assert_eq!(
            (desc.rel_l4_offset, desc.protocol, desc.payload_offset),
            ipsec,
            "{name}: IPsec descriptor diverged from the shared parser"
        );
    }
}

/// #19214: pin `AtomicHostReplyRateLimiter` against rollover underflow and
/// backward `window_sec` races:
/// - advancing to second `T+1` resets counters; a lagging worker arriving with
///   `now_sec = T` must NOT roll `window_sec` backward or clear `T+1` counters;
/// - packet-limit and byte-limit rejections and post-rollover `refund()` calls
///   must never underflow counters to `u64::MAX` (full-second blackhole).
#[test]
fn atomic_host_reply_rate_limiter_monotonic_and_no_underflow_19214() {
    let lim = AtomicHostReplyRateLimiter::new_at(2, 150, 100);

    // Second 100: admit 2 packets totaling 100 bytes; 3rd rejected on pkt cap.
    assert_eq!(lim.try_admit_at(100, 60), Some(100));
    assert_eq!(lim.try_admit_at(100, 40), Some(100));
    assert_eq!(lim.try_admit_at(100, 10), None);
    assert_eq!(lim.global.current_packets(), 2);
    assert_eq!(lim.global.current_bytes(), 100);

    // Advance to second 101: window resets and admits 1 packet (80 bytes).
    assert_eq!(lim.try_admit_at(101, 80), Some(101));
    assert_eq!(lim.global.current_window_sec(), 101);
    assert_eq!(lim.global.current_packets(), 1);
    assert_eq!(lim.global.current_bytes(), 80);

    // Lagging worker with older timestamp 100 must NOT roll window_sec back or
    // zero active counters for second 101.
    assert_eq!(lim.try_admit_at(100, 100), None); // 80 + 100 > 150 byte cap
    assert_eq!(lim.global.current_window_sec(), 101);
    assert_eq!(lim.global.current_packets(), 1);
    assert_eq!(lim.global.current_bytes(), 80);

    // Second 101 still admits a 60-byte packet (80 + 60 <= 150) using the
    // monotonic active window (101), proving the rollback above did not corrupt
    // packets_in_window.
    assert_eq!(lim.try_admit_at(100, 60), Some(101));
    assert_eq!(lim.global.current_packets(), 2);
    assert_eq!(lim.global.current_bytes(), 140);

    // Roll over to second 102, then invoke a stale refund for second 101 AND an
    // over-sized refund for second 102 when counters are 0: neither may wrap to
    // u64::MAX, and second 102 must remain usable.
    assert_eq!(lim.try_admit_at(102, 200), None); // exceeds 150 byte cap on fresh window
    assert_eq!(lim.global.current_window_sec(), 102);
    assert_eq!(lim.global.current_packets(), 0);
    assert_eq!(lim.global.current_bytes(), 0);
    lim.refund(101, 80);
    lim.refund(102, 80);
    assert_eq!(lim.global.current_packets(), 0);
    assert_eq!(lim.global.current_bytes(), 0);
    assert_eq!(lim.try_admit_at(102, 100), Some(102));
}

/// #20695: deterministic two-worker rollover pause starting from a full
/// second-100 bucket. Worker A publishes second 101 and pauses before touching
/// either counter; Worker B must still admit its fresh-window reply without
/// seeing stale second-100 full counts, Worker A's resumption must preserve
/// Worker B's reservation (accounting both replies exactly once), and a 3rd
/// reply beyond capacity (2) must be rejected.
#[test]
fn host_reply_limiter_paused_rollover_never_rejects_or_erases_20695() {
    use std::sync::{Arc, Barrier};

    let lim = Arc::new(AtomicHostReplyRateLimiter::new_at(2, 200, 100));
    // Saturate second 100 completely (2/2 packets, 200/200 bytes).
    assert_eq!(lim.try_admit_at(100, 100), Some(100));
    assert_eq!(lim.try_admit_at(100, 100), Some(100));
    assert_eq!(lim.try_admit_at(100, 10), None);

    let published = Arc::new(Barrier::new(2));
    let worker_b_done = Arc::new(Barrier::new(2));

    let lim_a = Arc::clone(&lim);
    let pub_a = Arc::clone(&published);
    let done_a = Arc::clone(&worker_b_done);
    let handle_a = std::thread::spawn(move || {
        lim_a
            .global
            .try_admit_at_with_hook(101, 50, 2, 200, || {
                // Signal main thread that second 101 is now published, then
                // stay paused until Worker B completes its fresh-window admit.
                pub_a.wait();
                done_a.wait();
            })
    });

    // Wait until Worker A has published second 101 and is paused.
    published.wait();
    // Worker B arrives while Worker A is paused mid-rollover: MUST be admitted!
    assert_eq!(
        lim.try_admit_at(101, 60),
        Some(101),
        "worker B must not be rejected against stale second-100 full counters (#20695)"
    );
    assert_eq!(lim.global.current_packets(), 1);
    assert_eq!(lim.global.current_bytes(), 60);

    // Release Worker A: it must admit its own 50-byte reply WITHOUT erasing Worker B's.
    worker_b_done.wait();
    assert_eq!(
        handle_a.join().expect("worker A joined"),
        Some(101),
        "worker A must admit its own fresh-window reply"
    );
    assert_eq!(
        lim.global.current_packets(),
        2,
        "both fresh-window replies must be accounted exactly once"
    );
    assert_eq!(lim.global.current_bytes(), 110);

    // 3rd reply in second 101 exceeds max_pkts=2 and must be rejected.
    assert_eq!(
        lim.try_admit_at(101, 10),
        None,
        "3rd reply beyond fresh-window capacity must still be rejected"
    );

    // Refund of a second-101 reservation after rollover to 102 must NOT touch 102.
    assert_eq!(lim.try_admit_at(102, 40), Some(102));
    lim.refund(101, 60);
    assert_eq!(lim.global.current_packets(), 1);
    assert_eq!(lim.global.current_bytes(), 40);
}

/// #19214: when `xpf-usp2` fails a day-2 `SIOCSIFMTU` reprogram while `xpf-usp0`
/// and `xpf-usp1` converge, `reconcile_delegated_mtu` retries only `xpf-usp2`
/// and updates aggregate `mtu()` once `xpf-usp2` recovers.
#[test]
fn host_reply_partial_mtu_failure_recovers_19214() {
    let r = SlowPathReinjector::new_without_worker(1500);
    *crate::sync_util::lock_tolerant(&r.status_host_reply.device_name) =
        crate::afxdp::HOST_REPLY_SLOW_PATH_TUN.to_string();

    let mut programmed = Vec::new();
    let live = r.reconcile_mtu(9000, |name, mtu| {
        programmed.push((name.to_string(), mtu));
        if name == crate::afxdp::HOST_REPLY_SLOW_PATH_TUN {
            Err("SIOCSIFMTU: transient xpf-usp2 failure".to_string())
        } else {
            Ok(())
        }
    });
    assert_eq!(live, 1500);
    assert_eq!(r.status().live_mtu, 9000);
    assert_eq!(r.delegated_status().live_mtu, 9000);
    assert_eq!(r.host_reply_status().live_mtu, 1500);
    assert!(r.host_reply_status().degraded);

    programmed.clear();
    let recovered = r.reconcile_delegated_mtu(9000, |name, mtu| {
        programmed.push((name.to_string(), mtu));
        Ok(())
    });
    assert_eq!(recovered, 9000);
    assert_eq!(r.mtu(), 9000);
    assert_eq!(r.host_reply_status().live_mtu, 9000);
    assert!(!r.host_reply_status().degraded);
    assert_eq!(
        programmed,
        vec![(crate::afxdp::HOST_REPLY_SLOW_PATH_TUN.to_string(), 9000)],
        "recovery must reprogram only the lagging xpf-usp2 outlet"
    );
}

/// #19238 fail-on-revert: filling `tx_delegated` to `DEFAULT_QUEUE_DEPTH` until
/// `QueueFull` must NEVER cause `enqueue_adjudicated` or
/// `forward_ipsec_inner_permit` to hit `QueueFull` or terminally `Refused`.
/// On the buggy shared-channel code both paths push into `tx_delegated`, so
/// `enqueue_adjudicated` returns `QueueFull` and `forward_ipsec_inner_permit`
/// returns `false` (terminalizing the `#9506` lease as `Refused`).
#[test]
fn delegated_queue_full_does_not_starve_adjudicated_or_ipsec_permit_19238() {
    let r = SlowPathReinjector::new_without_worker(1500);
    r.publish_reinject_epochs(7, &[(1, 11)]);

    let lease = ReinjectLease {
        permit_epoch: 7,
        queue_epoch: 11,
        queue_number: 1,
        request_id: 42,
    };
    let future = crate::afxdp::monotonic_nanos() + 500_000_000;
    let permit_frame = SubmitFrame {
        lease,
        flow_tag: 1,
        flags: 0,
        origin: CaptureOrigin::inet_forward(42, "owner", "stn"),
        bytes: vec![0x45u8; 64],
        snapshot_generation: 1,
        config_generation: 1,
        fib_generation: 1,
        zone_id: 1,
        if_id: 1,
        pmech_inventory_generation: 0,
        pmech_inventory_fib_generation: 0,
        pmech_policy_identity: [0; 32],
        deadline_mono_ns: future,
        deadline_clock_id: 1,
    };
    let admit = r.reinject_core().admit(&permit_frame);
    assert!(admit.admitted, "permit frame must admit into ReinjectCore");

    // Saturate the Delegated queue to its exact bounded capacity.
    for i in 0..DEFAULT_QUEUE_DEPTH {
        let outcome = r
            .enqueue_delegated(vec![0x45u8; 64])
            .expect("enqueue delegated fill");
        assert!(
            matches!(outcome, EnqueueOutcome::Accepted),
            "delegated fill slot {i} must be Accepted"
        );
    }
    let overflow = r
        .enqueue_delegated(vec![0x45u8; 64])
        .expect("enqueue delegated overflow");
    assert!(
        matches!(overflow, EnqueueOutcome::QueueFull),
        "delegated queue must report QueueFull at DEFAULT_QUEUE_DEPTH"
    );

    // Adjudicated enqueue and IPsec-inner permit forward must remain completely
    // unaffected while tx_delegated is saturated.
    let adj = r
        .enqueue_adjudicated(vec![0x45u8; 64])
        .expect("enqueue adjudicated under delegated flood");
    assert!(
        matches!(adj, EnqueueOutcome::Accepted),
        "saturated tx_delegated must NOT cause enqueue_adjudicated QueueFull (#19238)"
    );
    assert!(
        r.forward_ipsec_inner_permit(vec![0x45u8; 64], lease, 1, 0),
        "saturated tx_delegated must NOT cause forward_ipsec_inner_permit refusal (#19238)"
    );
    assert!(
        r.reinject_core().drain_ready(16).is_empty(),
        "armed IPsec-inner permit lease must not be terminalized as Refused"
    );

    // Status isolation: delegated overflow stays strictly on status_delegated,
    // while status_adjudicated accounts for the two accepted q0 frames cleanly.
    let del = r.delegated_status();
    let adj_status = r.adjudicated_status();
    assert_eq!(del.queued_packets, DEFAULT_QUEUE_DEPTH as u64);
    assert_eq!(del.queue_full_packets, 1);
    assert_eq!(del.dropped_packets, 1);
    assert_eq!(adj_status.queued_packets, 2);
    assert_eq!(adj_status.queue_full_packets, 0);
    assert_eq!(adj_status.dropped_packets, 0);
}

/// #19238 negative control: `tx_adjudicated` is still bounded at its own cap
/// (`DEFAULT_QUEUE_DEPTH`), and saturating `tx_adjudicated` returns `QueueFull`
/// without affecting `tx_delegated`, `tx_host_reply`, or `tx` (Trusted).
#[test]
fn adjudicated_queue_full_is_bounded_and_isolated_from_siblings_19238() {
    let r = SlowPathReinjector::new_without_worker(1500);
    for i in 0..DEFAULT_QUEUE_DEPTH {
        let outcome = r
            .enqueue_adjudicated(vec![0x45u8; 64])
            .expect("enqueue adjudicated fill");
        assert!(
            matches!(outcome, EnqueueOutcome::Accepted),
            "adjudicated fill slot {i} must be Accepted"
        );
    }
    let overflow = r
        .enqueue_adjudicated(vec![0x45u8; 64])
        .expect("enqueue adjudicated overflow");
    assert!(
        matches!(overflow, EnqueueOutcome::QueueFull),
        "adjudicated queue must still be bounded at DEFAULT_QUEUE_DEPTH"
    );

    // Sibling outlets remain completely unaffected when tx_adjudicated is full.
    assert!(
        matches!(
            r.enqueue_delegated(vec![0x45u8; 64])
                .expect("enqueue delegated"),
            EnqueueOutcome::Accepted
        ),
        "full tx_adjudicated must not block tx_delegated (#19238)"
    );
    assert!(
        matches!(
            r.try_enqueue_host_reply_slice(&[0x45u8; 64])
                .expect("enqueue host reply"),
            EnqueueOutcome::Accepted
        ),
        "full tx_adjudicated must not block tx_host_reply (#19238)"
    );
    assert!(
        matches!(
            r.enqueue(vec![0x45u8; 64]).expect("enqueue trusted"),
            EnqueueOutcome::Accepted
        ),
        "full tx_adjudicated must not block tx (Trusted) (#19238)"
    );

    // Status isolation in the negative direction too.
    assert_eq!(r.adjudicated_status().queued_packets, DEFAULT_QUEUE_DEPTH as u64);
    assert_eq!(r.adjudicated_status().queue_full_packets, 1);
    assert_eq!(r.adjudicated_status().dropped_packets, 1);
    assert_eq!(r.delegated_status().queued_packets, 1);
    assert_eq!(r.delegated_status().queue_full_packets, 0);
    assert_eq!(r.delegated_status().dropped_packets, 0);
    assert_eq!(r.host_reply_status().queued_packets, 1);
    assert_eq!(r.host_reply_status().dropped_packets, 0);
    assert_eq!(r.status().queued_packets, 1);
    assert_eq!(r.status().dropped_packets, 0);
}

/// #19238: `Adjudicated` (q0) and `Delegated` (q1) share the `xpf-usp1` TUN
/// netdev, so a single day-2 `reconcile_mtu` ioctl on `xpf-usp1` updates BOTH
/// `status_adjudicated` and `status_delegated` in lockstep without issuing a
/// duplicate `SIOCSIFMTU` call.
#[test]
fn reconcile_mtu_syncs_adjudicated_and_delegated_with_single_usp1_ioctl_19238() {
    let r = SlowPathReinjector::new_without_worker(1500);
    *crate::sync_util::lock_tolerant(&r.status.device_name) = "xpf-usp0".to_string();
    *crate::sync_util::lock_tolerant(&r.status_delegated.device_name) =
        crate::afxdp::DELEGATED_SLOW_PATH_TUN.to_string();
    *crate::sync_util::lock_tolerant(&r.status_adjudicated.device_name) =
        crate::afxdp::DELEGATED_SLOW_PATH_TUN.to_string();

    assert!(matches!(
        r.enqueue_adjudicated(vec![0x45u8; 8000]).unwrap(),
        EnqueueOutcome::MtuExceeded
    ));

    let mut calls = Vec::new();
    let live = r.reconcile_mtu(9000, |name, mtu| {
        calls.push((name.to_string(), mtu));
        Ok(())
    });
    assert_eq!(live, 9000);
    assert_eq!(
        calls,
        vec![
            ("xpf-usp0".to_string(), 9000),
            (crate::afxdp::DELEGATED_SLOW_PATH_TUN.to_string(), 9000),
        ],
        "xpf-usp1 must be programmed once for both q0 and q1"
    );
    assert_eq!(r.adjudicated_status().live_mtu, 9000);
    assert!(!r.adjudicated_status().degraded);
    assert_eq!(r.delegated_status().live_mtu, 9000);
    assert!(!r.delegated_status().degraded);
    assert!(matches!(
        r.enqueue_adjudicated(vec![0x45u8; 8000]).unwrap(),
        EnqueueOutcome::Accepted
    ));
}

/// #19323 fail-on-revert (kernel/netns): dropping a backlogged
/// `SlowPathReinjector` G1 must synchronously join all worker threads and close
/// `xpf-usp1` before `drop(G1)` returns, so an immediate G2 recreation gets a
/// fresh `xpf-usp1` with an intact TC ingress queue-mark classifier; and
/// dropping one `QueueMarkClassifier` must detach only its own `(handle,
/// priority)` without flushing a sibling filter via `bpf_tc_hook_destroy`.
#[test]
fn netns_usp1_drop_recreate_preserves_queue_mark_and_classifier_19323() {
    if !tun_creation_usable() {
        eprintln!("SKIP: requires CAP_NET_ADMIN / TUN creation");
        return;
    }
    let handle = std::thread::Builder::new()
        .name("test-19323-netns".to_string())
        .spawn(|| {
            let rc = unsafe { libc::unshare(libc::CLONE_NEWNET) };
            assert_eq!(
                rc,
                0,
                "unshare(CLONE_NEWNET) failed: {}",
                io::Error::last_os_error()
            );

            // Part 1: QueueMarkClassifier::drop must NEVER flush a sibling
            // ingress filter on the same ifindex (no wildcard
            // bpf_tc_hook_destroy on BPF_TC_INGRESS).
            let (probe_tun, probe_name) =
                open_tun("xpf-tc19323").expect("open probe TUN in netns");
            let c1 = install_queue_mark_classifier(&probe_name).expect("install classifier 1");
            let c2 = install_queue_mark_classifier(&probe_name).expect("install classifier 2");
            let c2_ifindex = c2.ifindex;
            let c2_handle = c2.handle;
            let c2_priority = c2.priority;
            drop(c1);
            let hook = libbpf_sys::bpf_tc_hook {
                sz: std::mem::size_of::<libbpf_sys::bpf_tc_hook>() as u64,
                ifindex: c2_ifindex,
                attach_point: libbpf_sys::BPF_TC_INGRESS,
                ..Default::default()
            };
            let mut query_opts = libbpf_sys::bpf_tc_opts {
                sz: std::mem::size_of::<libbpf_sys::bpf_tc_opts>() as u64,
                handle: c2_handle,
                priority: c2_priority,
                ..Default::default()
            };
            let query_rc = unsafe { libbpf_sys::bpf_tc_query(&hook, &mut query_opts) };
            assert_eq!(
                query_rc,
                0,
                "dropping C1 must NOT flush C2's TC ingress filter (#19323): {}",
                io::Error::from_raw_os_error(-query_rc)
            );
            drop(c2);
            drop(probe_tun);

            // Part 2: drop a backlogged G1 SlowPathReinjector and verify
            // xpf-usp1 is already gone before drop(G1) returns, then
            // immediately create G2 and verify its xpf-usp1 TC classifier
            // survives intact.
            let g1 = SlowPathReinjector::new("xpf-usp0", 1500)
                .expect("create G1 SlowPathReinjector in netns");
            // Defense-in-depth (#19323): while G1 owns `xpf-usp1`, opening q0
            // with `IFF_TUN_EXCL` MUST fail closed with EBUSY instead of
            // silently attaching at queue index 2.
            let excl_err = open_tun_with_flags(
                crate::afxdp::DELEGATED_SLOW_PATH_TUN,
                true,
                true,
            )
            .expect_err("IFF_TUN_EXCL q0 open must fail while G1 holds xpf-usp1 (#19323)");
            assert!(
                excl_err.contains("Device or resource busy")
                    || excl_err.contains("EBUSY")
                    || excl_err.contains("File exists")
                    || excl_err.contains("EEXIST"),
                "expected EBUSY from IFF_TUN_EXCL on live xpf-usp1, got: {excl_err}"
            );
            // Minimal valid IPv4 header (20 bytes) to backlog delegated q1.
            let mut pkt = vec![0u8; 64];
            pkt[0] = 0x45;
            pkt[2] = 0;
            pkt[3] = 64;
            pkt[8] = 64;
            pkt[9] = 17;
            for _ in 0..4096 {
                let _ = g1.enqueue_delegated(pkt.clone());
            }
            drop(g1);

            let usp1_cstr = CString::new(crate::afxdp::DELEGATED_SLOW_PATH_TUN).unwrap();
            let ifindex_after_drop = unsafe { libc::if_nametoindex(usp1_cstr.as_ptr()) };
            assert_eq!(
                ifindex_after_drop, 0,
                "xpf-usp1 must already be destroyed when drop(G1) returns — unjoined worker still pins xpf-usp1 (#19323)"
            );

            let g2 = SlowPathReinjector::new("xpf-usp0", 1500)
                .expect("create G2 SlowPathReinjector immediately after drop(G1)");
            std::thread::sleep(Duration::from_millis(50));
            let g2_ifindex = unsafe { libc::if_nametoindex(usp1_cstr.as_ptr()) };
            assert_ne!(g2_ifindex, 0, "G2 xpf-usp1 must be live");
            let g2_hook = libbpf_sys::bpf_tc_hook {
                sz: std::mem::size_of::<libbpf_sys::bpf_tc_hook>() as u64,
                ifindex: g2_ifindex as i32,
                attach_point: libbpf_sys::BPF_TC_INGRESS,
                ..Default::default()
            };
            let mut g2_query = libbpf_sys::bpf_tc_opts {
                sz: std::mem::size_of::<libbpf_sys::bpf_tc_opts>() as u64,
                // On a freshly created `xpf-usp1` (guaranteed by G1 join +
                // IFF_TUN_EXCL), the first attached clsact ingress filter gets
                // handle 1; libbpf `bpf_tc_query` requires non-zero handle and
                // priority.
                handle: 1,
                priority: ADJUDICATED_TC_PRIORITY,
                ..Default::default()
            };
            let g2_rc = unsafe { libbpf_sys::bpf_tc_query(&g2_hook, &mut g2_query) };
            assert_eq!(
                g2_rc,
                0,
                "G2 xpf-usp1 TC ingress queue-mark classifier must remain intact (#19323): {}",
                io::Error::from_raw_os_error(-g2_rc)
            );
            drop(g2);
            let ifindex_after_g2 = unsafe { libc::if_nametoindex(usp1_cstr.as_ptr()) };
            assert_eq!(
                ifindex_after_g2, 0,
                "xpf-usp1 must already be destroyed when drop(G2) returns (#19323)"
            );

            // Part 3: genuinely pin production `SlowPathReinjector::new(...)`
            // against a pre-existing stale `xpf-usp1` — production q0 open MUST
            // fail closed with EBUSY/EEXIST via `IFF_TUN_EXCL`, AND the
            // handshake-failure path MUST synchronously stop and join sibling
            // workers (`xpf-slowpath`, `xpf-slowpath-reply`) so neither
            // `xpf-usp0` nor `xpf-usp2` leaks behind the error (#19323).
            let (stale_usp1, _stale_name) = open_tun_with_flags(
                crate::afxdp::DELEGATED_SLOW_PATH_TUN,
                true,
                true,
            )
            .expect("open stale xpf-usp1 in netns");
            let err = match SlowPathReinjector::new("xpf-usp0", 1500) {
                Ok(_) => panic!(
                    "SlowPathReinjector::new must fail closed via IFF_TUN_EXCL when stale xpf-usp1 exists (#19323)"
                ),
                Err(err) => err,
            };
            assert!(
                err.contains("Device or resource busy")
                    || err.contains("EBUSY")
                    || err.contains("File exists")
                    || err.contains("EEXIST"),
                "expected EBUSY/EEXIST from production xpf-usp1 IFF_TUN_EXCL open, got: {err}"
            );
            let usp0_cstr = CString::new("xpf-usp0").unwrap();
            let usp2_cstr = CString::new(crate::afxdp::HOST_REPLY_SLOW_PATH_TUN).unwrap();
            assert_eq!(
                unsafe { libc::if_nametoindex(usp0_cstr.as_ptr()) },
                0,
                "failed SlowPathReinjector::new must stop and join xpf-slowpath (xpf-usp0) before returning Err (#19323)"
            );
            assert_eq!(
                unsafe { libc::if_nametoindex(usp2_cstr.as_ptr()) },
                0,
                "failed SlowPathReinjector::new must stop and join xpf-slowpath-reply (xpf-usp2) before returning Err (#19323)"
            );
            drop(stale_usp1);
            assert_eq!(
                unsafe { libc::if_nametoindex(usp1_cstr.as_ptr()) },
                0,
                "dropping stale xpf-usp1 must remove the device"
            );
            let g3 = SlowPathReinjector::new("xpf-usp0", 1500)
                .expect("SlowPathReinjector::new must succeed once stale xpf-usp1 is closed");
            drop(g3);
            assert_eq!(
                unsafe { libc::if_nametoindex(usp1_cstr.as_ptr()) },
                0,
                "xpf-usp1 must be destroyed when drop(G3) returns (#19323)"
            );
        })
        .expect("spawn netns test thread");
    handle.join().expect("netns test thread panicked");
}

/// #19323 fail-on-revert: `xpf-usp1` queue 0 (adjudicated) MUST open with
/// `IFF_TUN_EXCL` (0x8000) so any stale/orphan `xpf-usp1` fails closed with
/// `EBUSY`; queue 1 (delegated) attaches to the freshly created multi-queue
/// device without `IFF_TUN_EXCL`; single-queue devices (`xpf-usp0`, `xpf-usp2`,
/// persistent `wgN`) set neither `IFF_MULTI_QUEUE` nor `IFF_TUN_EXCL`.
#[test]
fn usp1_open_flags_require_exclusive_q0_and_shared_q1_19323() {
    let q0 = tun_set_iff_flags(true, true) as u16;
    assert_eq!(
        q0,
        (IFF_TUN as u16) | (IFF_NO_PI as u16) | (IFF_MULTI_QUEUE as u16) | 0x8000,
        "adjudicated q0 must include IFF_MULTI_QUEUE and IFF_TUN_EXCL (#19323)"
    );
    let q1 = tun_set_iff_flags(true, false) as u16;
    assert_eq!(
        q1,
        (IFF_TUN as u16) | (IFF_NO_PI as u16) | (IFF_MULTI_QUEUE as u16),
        "delegated q1 must attach with IFF_MULTI_QUEUE and without IFF_TUN_EXCL (#19323)"
    );
    assert_eq!(q1 & 0x8000, 0, "q1 must not carry IFF_TUN_EXCL");

    let single = tun_set_iff_flags(false, false) as u16;
    assert_eq!(
        single,
        (IFF_TUN as u16) | (IFF_NO_PI as u16),
        "single-queue open must set only IFF_TUN | IFF_NO_PI"
    );
}

/// #19323 fail-on-revert: `QueueMarkClassifier` teardown MUST invoke per-handle
/// detach (`ifindex`, `BPF_TC_INGRESS`, `handle`, `priority`) and NEVER flush
/// all ingress filters via `bpf_tc_hook_destroy`.
#[test]
fn queue_mark_classifier_drop_detaches_only_own_handle_19323() {
    let classifier = QueueMarkClassifier {
        ifindex: 77,
        handle: 0x1234,
        priority: ADJUDICATED_TC_PRIORITY,
    };
    let mut observed = Vec::new();
    classifier.detach_with(|hook, opts| {
        observed.push((hook.ifindex, hook.attach_point, opts.handle, opts.priority));
        0
    });
    assert_eq!(
        observed,
        vec![(77, libbpf_sys::BPF_TC_INGRESS, 0x1234, ADJUDICATED_TC_PRIORITY)],
        "classifier teardown must detach only its exact (handle, priority) filter (#19323)"
    );
    // Avoid calling real libbpf_sys::bpf_tc_detach on synthetic ifindex 77 during drop.
    std::mem::forget(classifier);
}

/// #19323 fail-on-revert: `SlowPathReinjector::drop` MUST signal `stop`,
/// abandon a deep delegated backlog in milliseconds (NOT draining all queued
/// packets), terminally refuse any queued armed `#9506` leases on the
/// adjudicated channel, and synchronously join ALL 4 worker threads (including
/// `xpf-slowpath-delegated` spawned by `xpf-slowpath-adjudicated`) BEFORE
/// `drop()` returns.
#[test]
fn drop_joins_all_workers_and_abandons_backlog_19323() {
    use crate::slowpath_reinject_9506::ReinjectOutcome;
    use std::io::Read;
    use std::sync::atomic::AtomicUsize;

    let live_workers = Arc::new(AtomicUsize::new(0));
    let core = ReinjectCore::new_shared();
    let (reinjector, _trusted_r, mut adjudicated_r, mut delegated_r, _reply_r) =
        SlowPathReinjector::new_with_pipe_workers_for_test(1500, core.clone(), live_workers.clone());
    assert_eq!(
        live_workers.load(Ordering::SeqCst),
        4,
        "all 4 slow-path workers must be live before drop"
    );

    // Shrink both pipes to the minimum 4 KiB and read back the ACTUAL kernel
    // pipe capacity via `F_GETPIPE_SZ` so the backlogs are guaranteed strictly
    // larger than the pipe buffer on every kernel configuration.
    unsafe {
        let _ = libc::fcntl(delegated_r.as_raw_fd(), libc::F_SETPIPE_SZ, 4096);
        let _ = libc::fcntl(adjudicated_r.as_raw_fd(), libc::F_SETPIPE_SZ, 4096);
    }
    let del_pipe_sz = unsafe { libc::fcntl(delegated_r.as_raw_fd(), libc::F_GETPIPE_SZ) };
    let del_pipe_pkts = if del_pipe_sz > 0 {
        (del_pipe_sz as usize) / 64
    } else {
        1024
    };
    let del_total_pkts = (del_pipe_pkts + 1024).min(DEFAULT_QUEUE_DEPTH);

    let adj_pipe_sz = unsafe { libc::fcntl(adjudicated_r.as_raw_fd(), libc::F_GETPIPE_SZ) };
    let adj_pipe_pkts = if adj_pipe_sz > 0 {
        (adj_pipe_sz as usize) / 64
    } else {
        1024
    };
    let adj_filler_pkts = (adj_pipe_pkts + 128).min(DEFAULT_QUEUE_DEPTH - 2);

    // Keep BOTH read ends OPEN behind slow readers (5 ms/packet) so neither
    // writer ever sees EPIPE — the in-flight write completes cleanly within
    // ~5 ms, and the remaining backlog (including the armed #9506 lease) MUST
    // be abandoned in memory via `abandon_queued_packet_on_shutdown`.
    let reader_stop = Arc::new(AtomicBool::new(false));
    let del_reader_stop = reader_stop.clone();
    let del_reader_thread = std::thread::Builder::new()
        .name("test-19323-del-reader".to_string())
        .spawn(move || {
            let mut buf = [0u8; 64];
            while !del_reader_stop.load(Ordering::Relaxed) {
                match delegated_r.read(&mut buf) {
                    Ok(0) => break,
                    Ok(_) => std::thread::sleep(Duration::from_millis(5)),
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        })
        .expect("spawn slow delegated pipe reader");

    let adj_reader_stop = reader_stop.clone();
    let adj_reader_thread = std::thread::Builder::new()
        .name("test-19323-adj-reader".to_string())
        .spawn(move || {
            let mut buf = [0u8; 64];
            while !adj_reader_stop.load(Ordering::Relaxed) {
                match adjudicated_r.read(&mut buf) {
                    Ok(0) => break,
                    Ok(_) => std::thread::sleep(Duration::from_millis(5)),
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        })
        .expect("spawn slow adjudicated pipe reader");

    // Fill delegated backlog strictly above pipe capacity (>5 s to drain).
    let pkt = vec![0x45u8; 64];
    for _ in 0..del_total_pkts {
        assert!(matches!(
            reinjector
                .enqueue_delegated(pkt.clone())
                .expect("enqueue delegated"),
            EnqueueOutcome::Accepted
        ));
    }

    // Fill adjudicated pipe + channel filler strictly above pipe capacity, then
    // enqueue an armed #9506 lease behind it with a generous 10 s deadline so a
    // loaded KVM runner never expires it prematurely.
    reinjector.publish_reinject_epochs(7, &[(1, 11)]);
    let lease = ReinjectLease {
        permit_epoch: 7,
        queue_epoch: 11,
        queue_number: 1,
        request_id: 19323,
    };
    let future = crate::afxdp::monotonic_nanos() + 10_000_000_000;
    let permit_frame = SubmitFrame {
        lease,
        flow_tag: 1,
        flags: 0,
        origin: CaptureOrigin::inet_forward(42, "owner", "stn"),
        bytes: vec![0x45u8; 64],
        snapshot_generation: 1,
        config_generation: 1,
        fib_generation: 1,
        zone_id: 1,
        if_id: 1,
        pmech_inventory_generation: 0,
        pmech_inventory_fib_generation: 0,
        pmech_policy_identity: [0; 32],
        deadline_mono_ns: future,
        deadline_clock_id: 1,
    };
    assert!(core.admit(&permit_frame).admitted);

    for _ in 0..adj_filler_pkts {
        assert!(matches!(
            reinjector
                .enqueue_adjudicated(pkt.clone())
                .expect("enqueue adjudicated filler"),
            EnqueueOutcome::Accepted
        ));
    }
    assert!(
        reinjector.forward_ipsec_inner_permit(vec![0x45u8; 64], lease, 1, 0),
        "armed permit must enqueue onto tx_adjudicated"
    );

    // Wait briefly until both workers have started writing into their pipes.
    let wait_start = Instant::now();
    while reinjector.delegated_status().injected_packets == 0
        || reinjector.adjudicated_status().injected_packets == 0
    {
        assert!(
            wait_start.elapsed() < Duration::from_secs(2),
            "slow-path workers did not start writing"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    let delegated_status_ref = reinjector.status_delegated.clone();
    let adjudicated_status_ref = reinjector.status_adjudicated.clone();

    let drop_start = Instant::now();
    drop(reinjector);
    let drop_elapsed = drop_start.elapsed();

    assert_eq!(
        live_workers.load(Ordering::SeqCst),
        0,
        "ALL 4 slow-path workers (including xpf-slowpath-delegated) must be joined before Drop returns (#19323)"
    );
    assert!(
        drop_elapsed < Duration::from_millis(1000),
        "Drop must abandon queued backlog promptly instead of draining all {del_total_pkts} packets (elapsed={drop_elapsed:?}) (#19323)"
    );
    let del_snap = delegated_status_ref.snapshot();
    assert_eq!(
        del_snap.queued_packets, 0,
        "abandoned backlog must decrement queued_packets back to 0 (#19323)"
    );
    assert!(
        del_snap.dropped_packets >= 512,
        "shutdown must abandon deep backlog instead of draining all {del_total_pkts} packets (injected={}, dropped={}) (#19323)",
        del_snap.injected_packets,
        del_snap.dropped_packets
    );

    let adj_snap = adjudicated_status_ref.snapshot();
    assert_eq!(
        adj_snap.queued_packets, 0,
        "abandoned adjudicated backlog must decrement queued_packets back to 0 (#19323)"
    );
    assert_eq!(
        adj_snap.write_errors, 0,
        "adjudicated lease must be refused by shutdown abandonment, not an EPIPE write error (#19323)"
    );

    // Verify the queued armed #9506 lease received a definitive `Refused`
    // terminal completion from `abandon_queued_packet_on_shutdown`.
    let ready = core.drain_ready(16);
    assert_eq!(
        ready.len(),
        1,
        "expected 1 terminal completion for the armed lease on slow-path shutdown (#19323)"
    );
    assert_eq!(ready[0].request_id, lease.request_id);
    assert_eq!(
        ready[0].outcome,
        ReinjectOutcome::Refused,
        "abandoned armed #9506 lease must terminate as Refused (#19323)"
    );
    assert_eq!(
        core.live_count(),
        0,
        "draining the terminalized shutdown completion must leave 0 live entries (#19323)"
    );

    reader_stop.store(true, Ordering::Relaxed);
    let _ = del_reader_thread.join();
    let _ = adj_reader_thread.join();
}

/// #19323 fail-on-revert: `SlowPathMessage` must add zero bytes to
/// `PacketRequest` (via `PacketQueue` niche optimization), and every enqueue /
/// permit-forward entrypoint called after `shutdown()` must fail closed without
/// leaking `queued_packets` or stranding an armed `#9506` lease.
#[test]
fn slowpath_message_size_matches_packet_request_and_post_shutdown_enqueues_fail_closed_19323() {
    use crate::slowpath_reinject_9506::ReinjectOutcome;
    use std::sync::atomic::AtomicUsize;

    assert_eq!(
        std::mem::size_of::<SlowPathMessage>(),
        std::mem::size_of::<PacketRequest>(),
        "SlowPathMessage must use PacketQueue niches and add 0 bytes to PacketRequest (#19323)"
    );

    let live_workers = Arc::new(AtomicUsize::new(0));
    let core = ReinjectCore::new_shared();
    let (reinjector, _r0, _r1, _r2, _r3) =
        SlowPathReinjector::new_with_pipe_workers_for_test(1500, core.clone(), live_workers.clone());
    reinjector.publish_reinject_epochs(9, &[(2, 17)]);

    let lease = ReinjectLease {
        permit_epoch: 9,
        queue_epoch: 17,
        queue_number: 2,
        request_id: 1932302,
    };
    let permit_frame = SubmitFrame {
        lease,
        flow_tag: 1,
        flags: 0,
        origin: CaptureOrigin::inet_forward(42, "owner", "stn"),
        bytes: vec![0x45u8; 64],
        snapshot_generation: 1,
        config_generation: 1,
        fib_generation: 1,
        zone_id: 1,
        if_id: 1,
        pmech_inventory_generation: 0,
        pmech_inventory_fib_generation: 0,
        pmech_policy_identity: [0; 32],
        deadline_mono_ns: crate::afxdp::monotonic_nanos() + 10_000_000_000,
        deadline_clock_id: 1,
    };
    assert!(core.admit(&permit_frame).admitted);

    reinjector.shutdown();
    assert_eq!(live_workers.load(Ordering::SeqCst), 0);

    assert!(
        reinjector.enqueue(vec![0x45u8; 64]).is_err(),
        "post-shutdown trusted enqueue must fail closed (#19323)"
    );
    assert!(
        reinjector.enqueue_adjudicated(vec![0x45u8; 64]).is_err(),
        "post-shutdown adjudicated enqueue must fail closed (#19323)"
    );
    assert!(
        reinjector.enqueue_delegated(vec![0x45u8; 64]).is_err(),
        "post-shutdown delegated enqueue must fail closed (#19323)"
    );
    assert!(
        reinjector
            .try_enqueue_host_reply_slice(&[0x45u8; 64])
            .is_err(),
        "post-shutdown host-reply enqueue must fail closed (#19323)"
    );
    assert!(
        !reinjector.forward_ipsec_inner_permit(vec![0x45u8; 64], lease, 1, 0),
        "post-shutdown forward_ipsec_inner_permit must refuse without arming (#19323)"
    );

    assert_eq!(reinjector.status().queued_packets, 0);
    assert_eq!(reinjector.adjudicated_status().queued_packets, 0);
    assert_eq!(reinjector.delegated_status().queued_packets, 0);
    assert_eq!(reinjector.host_reply_status().queued_packets, 0);
    assert!(!reinjector.status().active);
    assert!(!reinjector.adjudicated_status().active);
    assert!(!reinjector.delegated_status().active);
    assert!(!reinjector.host_reply_status().active);

    let ready = core.drain_ready(16);
    assert_eq!(ready.len(), 1);
    assert_eq!(ready[0].request_id, lease.request_id);
    assert_eq!(
        ready[0].outcome,
        ReinjectOutcome::Refused,
        "post-shutdown forward_ipsec_inner_permit must terminate the lease as Refused (#19323)"
    );
    assert_eq!(core.live_count(), 0);
}

/// #19323 fail-on-revert: back-to-back drop + recreate across multiple
/// generations must NEVER overlap worker lifetimes (`live_workers` must return
/// to 0 before each next generation starts and never exceed 4).
#[test]
fn back_to_back_drop_and_recreate_never_overlaps_19323() {
    use std::sync::atomic::AtomicUsize;

    let live_workers = Arc::new(AtomicUsize::new(0));
    for generation in 0..5 {
        assert_eq!(
            live_workers.load(Ordering::SeqCst),
            0,
            "generation {generation} must start with 0 workers from prior generation (#19323)"
        );
        let (reinjector, _r0, _r1, _r2, _r3) = SlowPathReinjector::new_with_pipe_workers_for_test(
            1500,
            ReinjectCore::new_shared(),
            live_workers.clone(),
        );
        assert_eq!(
            live_workers.load(Ordering::SeqCst),
            4,
            "generation {generation} must have exactly 4 live workers"
        );
        for _ in 0..64 {
            let _ = reinjector.enqueue_delegated(vec![0x45u8; 64]);
        }
        drop(reinjector);
        assert_eq!(
            live_workers.load(Ordering::SeqCst),
            0,
            "generation {generation} drop must join all 4 workers before returning (#19323)"
        );
    }
}

#[test]
fn host_reply_single_source_flood_cannot_starve_other_peers_20106() {
    let mut attacker_v4 = [0u8; 64];
    attacker_v4[0] = 0x45;
    attacker_v4[12..16].copy_from_slice(&[198, 51, 100, 99]);
    attacker_v4[16..20].copy_from_slice(&[203, 0, 113, 1]);

    // Pick a legitimate peer whose source bucket differs from attacker_v4.
    let mut legit_v4 = attacker_v4;
    let attacker_bucket = host_reply_source_bucket(&attacker_v4);
    let mut octet = 1u8;
    loop {
        legit_v4[12..16].copy_from_slice(&[192, 0, 2, octet]);
        if host_reply_source_bucket(&legit_v4) != attacker_bucket {
            break;
        }
        octet = octet.wrapping_add(1);
    }
    let legit_bucket = host_reply_source_bucket(&legit_v4);

    // Pick an IPv6 /64 prefix whose bucket is disjoint from both IPv4 buckets
    // so the test cannot flake on a 1/128 seeded hash collision.
    let mut attacker_v6 = [0u8; 64];
    attacker_v6[0] = 0x60;
    let mut prefix_tail = 1u16;
    let v6_bucket = loop {
        attacker_v6[8..14].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0xde, 0xad]);
        attacker_v6[14..16].copy_from_slice(&prefix_tail.to_be_bytes());
        let b = host_reply_source_bucket(&attacker_v6);
        if b != attacker_bucket && b != legit_bucket {
            break b;
        }
        prefix_tail = prefix_tail.wrapping_add(1);
    };

    // Deterministic fixed-clock verification: immune to 1s wall-clock rollovers.
    const FIXED_SEC: u64 = 10_000;
    let lim = AtomicHostReplyRateLimiter::new_with_per_src_at(20, 1024 * 1024, 4, 1024 * 1024, FIXED_SEC);
    for _ in 0..4 {
        assert!(lim.try_admit_bucket_at(FIXED_SEC, attacker_bucket, 64).is_some());
    }
    for _ in 0..10 {
        assert!(lim.try_admit_bucket_at(FIXED_SEC, attacker_bucket, 64).is_none());
    }
    // Single-source flood cap must leave global budget intact for genuine peers.
    for _ in 0..4 {
        assert!(lim.try_admit_bucket_at(FIXED_SEC, legit_bucket, 64).is_some());
    }
    // IPv6 /64 aggregation: rotating IIDs within one /64 map to the exact same
    // source bucket and hit the 4-pps per-source cap together.
    for iid in 1u8..=4 {
        attacker_v6[23] = iid;
        assert_eq!(host_reply_source_bucket(&attacker_v6), v6_bucket);
        assert!(lim.try_admit_bucket_at(FIXED_SEC, v6_bucket, 64).is_some());
    }
    attacker_v6[23] = 5;
    assert_eq!(host_reply_source_bucket(&attacker_v6), v6_bucket);
    assert!(lim.try_admit_bucket_at(FIXED_SEC, v6_bucket, 64).is_none());

    // End-to-end reinjector wiring smoke check (large global cap, 4-pps per-source cap,
    // fresh reinjector so wall-clock window starts cleanly).
    let reinjector = SlowPathReinjector::new_without_worker(1500);
    reinjector.set_host_reply_rate_limit_for_test(100, 1024 * 1024);
    reinjector.set_host_reply_per_source_rate_limit_for_test(4, 1024 * 1024);
    let mut admitted_attacker = 0usize;
    let mut rejected_attacker = 0usize;
    for _ in 0..14 {
        match reinjector.try_enqueue_host_reply_slice(&attacker_v4) {
            Ok(EnqueueOutcome::Accepted) => admitted_attacker += 1,
            Ok(EnqueueOutcome::RateLimited) => rejected_attacker += 1,
            Ok(_) => panic!("unexpected EnqueueOutcome variant for attacker packet"),
            Err(err) => panic!("unexpected enqueue error for attacker packet: {err}"),
        }
    }
    assert!(admitted_attacker >= 4, "expected >=4 attacker accepts, got {admitted_attacker}");
    assert!(rejected_attacker >= 6, "expected attacker flood throttling, got {rejected_attacker}");
    for _ in 0..4 {
        assert!(matches!(
            reinjector.try_enqueue_host_reply_slice(&legit_v4),
            Ok(EnqueueOutcome::Accepted)
        ));
    }
}

#[test]
fn pooled_and_direct_d11_submit_map_rate_limit_to_admit_full_20318() {
    let core = ReinjectCore::new_shared();
    core.announce_epochs("run-20318", 1, 1, true, &[(1, 1)]);
    let reinjector = SlowPathReinjector::new_without_worker_with_core(1500, core.clone());
    reinjector.ipsec_inner_transport().publish_workers([0]);

    // Allow only 1 packet per second on the adjudicated limiter.
    reinjector.set_adjudicated_rate_limit_for_test(1, 1024 * 1024);

    let make_pkt = |req_id: u64| -> SubmitFrame {
        let mut bytes = vec![0u8; 40];
        bytes[0] = 0x45;
        bytes[9] = 17;
        SubmitFrame {
            lease: ReinjectLease {
                permit_epoch: 1,
                queue_epoch: 1,
                queue_number: 1,
                request_id: req_id,
            },
            flow_tag: 1,
            flags: 0,
            origin: crate::slowpath_reinject_9506::CaptureOrigin {
                family: crate::slowpath_reinject_9506::ORIGIN_INET,
                hook: crate::slowpath_reinject_9506::ORIGIN_FORWARD,
                owned_ifindex: 7,
                owner: "xpf-test".to_string(),
                stn: "st0.0".to_string(),
                valid: true,
            },
            bytes,
            snapshot_generation: 1,
            config_generation: 1,
            fib_generation: 1,
            zone_id: 1,
            if_id: 1,
            pmech_inventory_generation: 1,
            pmech_inventory_fib_generation: 1,
            pmech_policy_identity: [0x11; 32],
            deadline_mono_ns: crate::afxdp::monotonic_nanos() + 500_000_000,
            deadline_clock_id: 1,
        }
    };

    // First pooled submit consumes the 1-pps budget and succeeds.
    let pool = reinjector.ipsec_inner_transport().pool().clone();
    let encoded1 = crate::slowpath_reinject_9506::encode_submit_batch(&[make_pkt(101)]);
    let pooled1 = match crate::slowpath_reinject_9506::decode_submit_batch_into_pool(&encoded1, &pool)
        .expect("decode 1")
    {
        crate::slowpath_reinject_9506::PooledSubmitDecode::Complete(mut v) => v.remove(0),
        _ => panic!("unexpected exhaustion"),
    };
    let d1 = reinjector.submit_ipsec_inner_v1_pooled(pooled1, 1);
    assert!(d1.admitted, "first pooled submit must succeed");

    // Second pooled submit hits the rate limiter -> must return ADMIT_FULL (never ADMIT_BAD_LEASE)
    // and release its slab back to the pool.
    let free_before_p2 = pool.free_count();
    let encoded2 = crate::slowpath_reinject_9506::encode_submit_batch(&[make_pkt(102)]);
    let pooled2 = match crate::slowpath_reinject_9506::decode_submit_batch_into_pool(&encoded2, &pool)
        .expect("decode 2")
    {
        crate::slowpath_reinject_9506::PooledSubmitDecode::Complete(mut v) => v.remove(0),
        _ => panic!("unexpected exhaustion"),
    };
    assert_eq!(pool.free_count(), free_before_p2 - 1);
    let d2 = reinjector.submit_ipsec_inner_v1_pooled(pooled2, 1);
    assert!(!d2.admitted);
    assert_eq!(
        d2.reason,
        crate::slowpath_reinject_9506::ADMIT_FULL,
        "pooled limiter refusal must map through single-source table to ADMIT_FULL (#20318)"
    );
    assert_eq!(
        pool.free_count(),
        free_before_p2,
        "refused pooled slab must be released"
    );

    // Direct non-pooled twin must enforce the exact same limiter and return ADMIT_FULL too.
    let d3 = reinjector.submit_adjudicated_frame_for_connection(make_pkt(103), 1);
    assert!(!d3.admitted);
    assert_eq!(
        d3.reason,
        crate::slowpath_reinject_9506::ADMIT_FULL,
        "non-pooled V1 twin must also enforce adjudicated limiter and return ADMIT_FULL (#20318)"
    );
}

#[test]
fn pooled_d11_submit_keeps_single_slab_copy_and_matching_descriptor_20531() {
    let core = ReinjectCore::new_shared();
    core.announce_epochs("run-20531", 1, 1, true, &[(1, 1)]);
    let reinjector = SlowPathReinjector::new_without_worker_with_core(1500, core.clone());
    reinjector.ipsec_inner_transport().publish_workers([0]);

    let mut payload = vec![0u8; 1200];
    payload[0] = 0x45;
    payload[2..4].copy_from_slice(&(1200u16).to_be_bytes());
    payload[9] = 17;
    payload[20..28].copy_from_slice(&[0x12, 0x34, 0x00, 0x35, 0x04, 0x9c, 0x00, 0x00]);
    for (i, b) in payload[28..].iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(31);
    }
    let sf = SubmitFrame {
        lease: ReinjectLease {
            permit_epoch: 1,
            queue_epoch: 1,
            queue_number: 1,
            request_id: 20531,
        },
        flow_tag: 7,
        flags: 0,
        origin: crate::slowpath_reinject_9506::CaptureOrigin {
            family: crate::slowpath_reinject_9506::ORIGIN_INET,
            hook: crate::slowpath_reinject_9506::ORIGIN_FORWARD,
            owned_ifindex: 9,
            owner: "xpf-test".to_string(),
            stn: "st0.1".to_string(),
            valid: true,
        },
        bytes: payload.clone(),
        snapshot_generation: 1,
        config_generation: 1,
        fib_generation: 1,
        zone_id: 2,
        if_id: 3,
        pmech_inventory_generation: 1,
        pmech_inventory_fib_generation: 1,
        pmech_policy_identity: [0x5a; 32],
        deadline_mono_ns: crate::afxdp::monotonic_nanos() + 500_000_000,
        deadline_clock_id: 1,
    };
    let pool = reinjector.ipsec_inner_transport().pool().clone();
    let encoded = crate::slowpath_reinject_9506::encode_submit_batch(&[sf]);
    let pooled = match crate::slowpath_reinject_9506::decode_submit_batch_into_pool(&encoded, &pool)
        .expect("decode")
    {
        crate::slowpath_reinject_9506::PooledSubmitDecode::Complete(mut v) => v.remove(0),
        _ => panic!("unexpected exhaustion"),
    };
    let orig_slab_id = pooled.slab_id;
    let decision = reinjector.submit_ipsec_inner_v1_pooled(pooled, 1);
    assert!(decision.admitted);

    let mut double_batch = crate::afxdp::ipsec_inner_queue::IpsecInnerDoubleBatch::new();
    let drained_count = reinjector
        .ipsec_inner_transport()
        .drain_worker(0, &mut double_batch);
    assert_eq!(drained_count, 1);
    let drained = double_batch.current();
    assert_eq!(drained.len(), 1);
    assert_eq!(drained[0].slab_id, orig_slab_id);
    assert_eq!(drained[0].len as usize, payload.len());
    assert_eq!(drained[0].protocol, 17);
    let slab = pool.buffer(orig_slab_id).expect("slab buffer");
    assert_eq!(&slab[..payload.len()], payload.as_slice());
}
