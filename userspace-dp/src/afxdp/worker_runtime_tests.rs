// Tests for afxdp/worker_runtime.rs — relocated from inline
// `#[cfg(test)] mod tests` to keep worker_runtime.rs under the modularity-discipline
// LOC threshold. Loaded as a sibling submodule via
// `#[path = "worker_runtime_tests.rs"]` from worker_runtime.rs.

use super::*;

#[test]
fn snapshot_roundtrip() {
    let atomics = WorkerRuntimeAtomics::new();
    let c = WorkerRuntimeCounters {
        wall_ns: 10_000_000_000,
        active_ns: 9_700_000_000,
        idle_spin_ns: 250_000_000,
        idle_block_ns: 50_000_000,
        thread_cpu_ns: 9_950_000_000,
        work_loops: 1_234_567,
        idle_loops: 1_234,
        conntrack_refresh_errors: 19,
        cos_queue_lease_acquire_v8_calls: 55,
        cos_queue_lease_acquire_v8_granted_bytes: 123_456,
        cos_wheel_ticks_advanced_total: 9_000_000,
        cos_wheel_ticks_advanced_max: 8_000_000,
        cos_queue_lease_undergrant: CoSQueueLeaseUndergrantCounters {
            seqlock_give_up: 1,
            cap_zero: 2,
            epoch_rotated: 3,
            share_exhausted: 4,
            class_cap: 5,
            outstanding_cap: 6,
        },
        session_table_entries: 77,
        max_sessions: 100,
        session_gc_scanned: 1,
        session_gc_dropped_gone: 2,
        session_gc_dropped_stale: 3,
        session_gc_re_bucketed: 4,
        session_gc_held_standby: 5,
        session_gc_reaped_stale_synced: 6,
        session_gc_healed_on_promote: 7,
        session_gc_aged_owner_rg_zero_active_node: 8,
        session_gc_kept_alive_by_companion: 9,
        session_gc_expired: 10,
        nat_reverse_key_collisions: 4242,
        nat_reverse_key_collisions_distinct_src: 0,
        session_create_drops: 31,
        session_install_admission_refused: 17,
        session_install_partial: 1,
        pptp_unassociated_packets: 41,
        pptp_expired_idle: 43,
        pptp_handle_collisions: 47,
        pptp_allocator_collisions: 53,
        new_flow_installs: 9_876,
        // #7919 / #7689: this literal enumerated every field, so three new
        // counters broke it. Given a tail rather than three more lines — the
        // cell asserts a ROUNDTRIP, so fields it does not name are exactly the
        // ones it does not care about.
        ..Default::default()
    };
    atomics.publish(&c, 0);
    let s = atomics.snapshot();
    assert_eq!(s.wall_ns, c.wall_ns);
    assert_eq!(s.active_ns, c.active_ns);
    assert_eq!(s.idle_spin_ns, c.idle_spin_ns);
    assert_eq!(s.idle_block_ns, c.idle_block_ns);
    assert_eq!(s.thread_cpu_ns, c.thread_cpu_ns);
    assert_eq!(s.work_loops, c.work_loops);
    assert_eq!(s.idle_loops, c.idle_loops);
    assert_eq!(s.conntrack_refresh_errors, c.conntrack_refresh_errors);
    assert_eq!(
        s.cos_queue_lease_acquire_v8_calls,
        c.cos_queue_lease_acquire_v8_calls
    );
    assert_eq!(
        s.cos_queue_lease_acquire_v8_granted_bytes,
        c.cos_queue_lease_acquire_v8_granted_bytes
    );
    // #1782 Step-1: wheel + per-cause under-grant slots survive the
    // publish -> snapshot round trip.
    assert_eq!(
        s.cos_wheel_ticks_advanced_total,
        c.cos_wheel_ticks_advanced_total
    );
    assert_eq!(
        s.cos_wheel_ticks_advanced_max,
        c.cos_wheel_ticks_advanced_max
    );
    assert_eq!(s.cos_queue_lease_undergrant, c.cos_queue_lease_undergrant);
    assert_eq!(s.session_table_entries, c.session_table_entries);
    assert_eq!(s.max_sessions, c.max_sessions);
    assert_eq!(s.session_gc_scanned, c.session_gc_scanned);
    assert_eq!(s.session_gc_dropped_gone, c.session_gc_dropped_gone);
    assert_eq!(s.session_gc_dropped_stale, c.session_gc_dropped_stale);
    assert_eq!(s.session_gc_re_bucketed, c.session_gc_re_bucketed);
    assert_eq!(s.session_gc_held_standby, c.session_gc_held_standby);
    assert_eq!(
        s.session_gc_reaped_stale_synced,
        c.session_gc_reaped_stale_synced
    );
    assert_eq!(
        s.session_gc_healed_on_promote,
        c.session_gc_healed_on_promote
    );
    assert_eq!(
        s.session_gc_aged_owner_rg_zero_active_node,
        c.session_gc_aged_owner_rg_zero_active_node
    );
    assert_eq!(
        s.session_gc_kept_alive_by_companion,
        c.session_gc_kept_alive_by_companion
    );
    assert_eq!(s.session_gc_expired, c.session_gc_expired);
    // #1760: the displacement counter survives publish -> snapshot.
    assert_eq!(s.nat_reverse_key_collisions, c.nat_reverse_key_collisions);
    // #1861: the install-refusal trio survives publish -> snapshot.
    assert_eq!(s.session_create_drops, c.session_create_drops);
    assert_eq!(
        s.session_install_admission_refused,
        c.session_install_admission_refused
    );
    assert_eq!(s.session_install_partial, c.session_install_partial);
    assert_eq!(s.pptp_unassociated_packets, c.pptp_unassociated_packets);
    assert_eq!(s.pptp_expired_idle, c.pptp_expired_idle);
    assert_eq!(s.pptp_handle_collisions, c.pptp_handle_collisions);
    assert_eq!(s.pptp_allocator_collisions, c.pptp_allocator_collisions);
    // #4800: per-worker transit new-flow installs survive publish/snapshot.
    assert_eq!(s.new_flow_installs, c.new_flow_installs);
}

#[test]
fn counters_default_zero() {
    let c: WorkerRuntimeCounters = Default::default();
    assert_eq!(c.wall_ns, 0);
    assert_eq!(c.active_ns, 0);
    assert_eq!(c.idle_spin_ns, 0);
    assert_eq!(c.idle_block_ns, 0);
    assert_eq!(c.thread_cpu_ns, 0);
    assert_eq!(c.work_loops, 0);
    assert_eq!(c.idle_loops, 0);
    assert_eq!(c.cos_queue_lease_acquire_v8_calls, 0);
    assert_eq!(c.cos_queue_lease_acquire_v8_granted_bytes, 0);
}

#[test]
fn window_rotates_after_interval() {
    let atomics = WorkerRuntimeAtomics::new();
    let t0: u64 = 1_000_000_000;
    atomics.publish(
        &WorkerRuntimeCounters {
            wall_ns: 1_000_000_000,
            active_ns: 500_000_000,
            thread_cpu_ns: 450_000_000,
            ..Default::default()
        },
        t0,
    );
    let w0 = atomics.snapshot_window();
    assert_eq!(
        w0.window_ns, 0,
        "first publish only seeds the window base; no completed window yet"
    );

    // Publish 30s later — still inside the first window, so no rotation.
    atomics.publish(
        &WorkerRuntimeCounters {
            wall_ns: 31_000_000_000,
            active_ns: 16_000_000_000,
            thread_cpu_ns: 15_000_000_000,
            ..Default::default()
        },
        t0 + 30 * 1_000_000_000,
    );
    let w_mid = atomics.snapshot_window();
    assert_eq!(w_mid.window_ns, 0);

    // Publish ≥60s after the seed: window rotates with the delta.
    let t_rot = t0 + WR_WINDOW_INTERVAL_NS + 1_000_000_000;
    atomics.publish(
        &WorkerRuntimeCounters {
            wall_ns: 62_000_000_000,
            active_ns: 32_000_000_000,
            thread_cpu_ns: 30_000_000_000,
            ..Default::default()
        },
        t_rot,
    );
    let w = atomics.snapshot_window();
    assert_eq!(w.wall_ns, 62_000_000_000 - 1_000_000_000);
    assert_eq!(w.active_ns, 32_000_000_000 - 500_000_000);
    assert_eq!(w.thread_cpu_ns, 30_000_000_000 - 450_000_000);
    assert_eq!(w.window_ns, t_rot - t0);
}

#[test]
fn snapshot_window_returns_consistent_tuple_after_sequential_publish() {
    // Sequential sanity check: after a completed rotation, the
    // snapshot's invariants hold. This does NOT exercise the
    // concurrent-publication race that the seqlock guards against —
    // see `snapshot_window_never_observes_torn_tuple_under_concurrent_writer`
    // for that.
    let atomics = WorkerRuntimeAtomics::new();
    let t0: u64 = 1_000_000_000;
    atomics.publish(
        &WorkerRuntimeCounters {
            wall_ns: 1_000_000_000,
            active_ns: 500_000_000,
            thread_cpu_ns: 450_000_000,
            ..Default::default()
        },
        t0,
    );
    let t_rot = t0 + WR_WINDOW_INTERVAL_NS + 1_000_000_000;
    atomics.publish(
        &WorkerRuntimeCounters {
            wall_ns: 62_000_000_000,
            active_ns: 32_000_000_000,
            thread_cpu_ns: 30_000_000_000,
            ..Default::default()
        },
        t_rot,
    );
    let w = atomics.snapshot_window();
    if w.window_ns > 0 {
        assert!(
            w.thread_cpu_ns <= w.window_ns,
            "thread_cpu_ns ({}) must be <= window_ns ({}) in a consistent snapshot",
            w.thread_cpu_ns,
            w.window_ns,
        );
        assert!(
            w.active_ns <= w.window_ns,
            "active_ns ({}) must be <= window_ns ({}) in a consistent snapshot",
            w.active_ns,
            w.window_ns,
        );
    } else {
        assert_eq!(w.wall_ns, 0);
        assert_eq!(w.active_ns, 0);
        assert_eq!(w.thread_cpu_ns, 0);
    }
}

#[test]
fn snapshot_window_never_observes_torn_tuple_under_concurrent_writer() {
    // Stress test for the seqlock publication. Writer thread loops
    // publishing rotations as fast as it can (each `now_ns` is far
    // enough past the previous `base_at` to trigger the rotation
    // branch). Reader thread snapshots 100k times and asserts the
    // tuple is internally consistent: `thread_cpu_ns <= window_ns` and
    // `active_ns <= window_ns`.
    //
    // Invariant sensitivity: `now = tick² × WR_WINDOW_INTERVAL_NS` gives
    // monotonically growing window widths: window_ns(N) = (2N-1)×unit.
    // thread_cpu_ns = active_ns = wall_ns = now, so each rotation's
    // delta equals its window_ns exactly. A torn snapshot that pairs
    // thread_cpu_delta from rotation N+1 with window_ns from rotation N
    // gives (2(N+1)-1)×unit vs (2N-1)×unit, tripping the assertion.
    // With the old linear `tick×interval` schema all deltas were a
    // constant 250 ms against a 60 s window — a tear was undetectable.
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    let atomics = Arc::new(WorkerRuntimeAtomics::new());
    let stop = Arc::new(AtomicBool::new(false));

    // Seed at tick=1: now = 1²×unit = unit. Sets window_base_at_ns=unit
    // so tick=2 (now=4×unit, delta=3×unit ≥ unit) immediately rotates.
    let unit = WR_WINDOW_INTERVAL_NS;
    atomics.publish(
        &WorkerRuntimeCounters {
            wall_ns: unit,
            active_ns: unit,
            thread_cpu_ns: unit,
            ..Default::default()
        },
        unit,
    );

    let writer_atomics = atomics.clone();
    let writer_stop = stop.clone();
    let writer = std::thread::spawn(move || {
        let mut tick: u64 = 2;
        // now = tick²×unit grows quadratically; every tick triggers a
        // rotation and produces a different window_ns = (2×tick-1)×unit.
        // thread_cpu_ns = wall_ns = active_ns = now so the delta for
        // each rotation exactly equals that rotation's window_ns.
        // A torn pairing (cpu from rotation N+1, window_ns from N) gives
        // cpu_delta = (2N+1)×unit > window_ns = (2N-1)×unit, tripping
        // the reader's invariant check. u64 saturates around tick≈17 000
        // (now≈u64::MAX); on the first saturated publish window_base_at_ns
        // is also set to u64::MAX, so subsequent now-base_at deltas are 0
        // (below WR_WINDOW_INTERVAL_NS) and no further rotations occur.
        // The reader then sees the last valid snapshot indefinitely, which
        // satisfies the invariant and is harmless for the stress test.
        while !writer_stop.load(Ordering::Relaxed) {
            let now = tick.saturating_mul(tick).saturating_mul(unit);
            writer_atomics.publish(
                &WorkerRuntimeCounters {
                    wall_ns: now,
                    active_ns: now,
                    thread_cpu_ns: now,
                    ..Default::default()
                },
                now,
            );
            tick = tick.saturating_add(1);
        }
    });

    // Wait for the writer to publish at least one rotation before counting.
    // Without this guard, OS thread-spawn latency (1-5ms under load) can
    // cause the reader's 100k Relaxed-read loop (<1ms) to finish before
    // the writer publishes its first rotation, making the
    // nonzero_snapshots > 1_000 assertion below false-fail with 0
    // nonzero observations. The seed publish() at t=unit doesn't enter
    // the rotation branch, so window_ns stays 0 until the spawned
    // writer's first publish.
    //
    // Bound the spin so a future writer regression fails the test cleanly
    // instead of hanging on the CI runner timeout. 10M iterations is ~1s
    // on a typical x86_64 CPU; the writer normally publishes within a
    // few ms. Two failure paths:
    //   - writer thread exited before publishing → `is_finished()` aborts
    //   - writer alive but stuck before first publish → bounded cap fires
    // Both paths stop the writer and join() before panicking so the test
    // doesn't leave a detached spinning thread alive until process exit.
    let mut waited: u64 = 0;
    while atomics.snapshot_window().window_ns == 0 {
        waited = waited.saturating_add(1);
        if waited >= 10_000_000 {
            stop.store(true, Ordering::Relaxed);
            let _ = writer.join();
            panic!(
                "writer never published first rotation in {} iterations",
                waited,
            );
        }
        if writer.is_finished() {
            // Writer thread exited before any publish — surface the
            // writer's panic message if any, otherwise a clear failure.
            let panic_payload = writer.join();
            panic!(
                "writer thread exited before publishing first rotation: {:?}",
                panic_payload.err(),
            );
        }
        std::hint::spin_loop();
    }

    // Record the first invariant violation rather than panicking inline.
    // Panicking inside the for loop would skip the stop+join cleanup below
    // and leave the writer thread spinning for the rest of the libtest
    // process — exactly the cleanup class round-1 fixed for the bounded
    // wait, just on the actual torn-tuple regression path.
    let mut nonzero_snapshots: u64 = 0;
    let mut tear_violation: Option<String> = None;
    for _ in 0..100_000 {
        let w = atomics.snapshot_window();
        if w.window_ns > 0 {
            nonzero_snapshots = nonzero_snapshots.saturating_add(1);
            if w.thread_cpu_ns > w.window_ns {
                tear_violation = Some(format!(
                    "torn tuple: thread_cpu_ns={} > window_ns={}",
                    w.thread_cpu_ns, w.window_ns,
                ));
                break;
            }
            if w.active_ns > w.window_ns {
                tear_violation = Some(format!(
                    "torn tuple: active_ns={} > window_ns={}",
                    w.active_ns, w.window_ns,
                ));
                break;
            }
        }
    }
    stop.store(true, Ordering::Relaxed);
    writer.join().unwrap();
    if let Some(msg) = tear_violation {
        panic!("{}", msg);
    }

    // Guard against a broken reader returning all zeros (window_ns=0
    // skips the asserts above): require a non-trivial number of real
    // observations across 100k iterations.
    assert!(
        nonzero_snapshots > 1_000,
        "expected >1000 non-default snapshots in 100k iterations, got {}",
        nonzero_snapshots,
    );
}

#[test]
fn cpu_sample_is_monotonic_or_zero() {
    let a = sample_thread_cpu_ns();
    // busy wait briefly
    let until = std::time::Instant::now() + std::time::Duration::from_millis(5);
    let mut _acc = 0u64;
    while std::time::Instant::now() < until {
        _acc = _acc.wrapping_add(1);
    }
    let b = sample_thread_cpu_ns();
    // Zero is the syscall-failure sentinel; only assert monotonicity
    // when both samples succeeded.
    if a != 0 && b != 0 {
        assert!(b >= a, "thread cpu time must be monotonic: a={a} b={b}");
    }
}

#[test]
fn record_tick_phases_tracks_sums_high_water_and_1ms_threshold_18714() {
    let mut c = WorkerRuntimeCounters::default();
    // Sub-threshold tick (999_999 ns total): does not bump slow counter.
    c.record_tick_phases(300_000, 500_000, 199_999);
    assert_eq!(c.tick_pre_poll_ns, 300_000);
    assert_eq!(c.tick_poll_ns, 500_000);
    assert_eq!(c.tick_post_poll_ns, 199_999);
    assert_eq!(c.tick_pre_poll_max_ns, 300_000);
    assert_eq!(c.tick_poll_max_ns, 500_000);
    assert_eq!(c.tick_post_poll_max_ns, 199_999);
    assert_eq!(c.tick_slow_1ms_total, 0);

    // Exact 1 ms boundary split across phases: counts as slow, updates only
    // phases whose sample exceeds the prior high-water mark.
    c.record_tick_phases(200_000, 600_000, 200_000);
    assert_eq!(c.tick_pre_poll_ns, 500_000);
    assert_eq!(c.tick_poll_ns, 1_100_000);
    assert_eq!(c.tick_post_poll_ns, 399_999);
    assert_eq!(c.tick_pre_poll_max_ns, 300_000);
    assert_eq!(c.tick_poll_max_ns, 600_000);
    assert_eq!(c.tick_post_poll_max_ns, 200_000);
    assert_eq!(c.tick_slow_1ms_total, 1);

    // Multi-millisecond pre-poll spike (e.g. RG move housekeeping): captured in
    // pre-poll max and slow-tick count, survives publish -> snapshot roundtrip.
    c.record_tick_phases(12_500_000, 10_000, 5_000);
    assert_eq!(c.tick_pre_poll_max_ns, 12_500_000);
    assert_eq!(c.tick_poll_max_ns, 600_000);
    assert_eq!(c.tick_post_poll_max_ns, 200_000);
    assert_eq!(c.tick_slow_1ms_total, 2);

    let atomics = WorkerRuntimeAtomics::new();
    atomics.publish(&c, 1_000_000_000);
    let s = atomics.snapshot();
    assert_eq!(s.tick_pre_poll_ns, c.tick_pre_poll_ns);
    assert_eq!(s.tick_poll_ns, c.tick_poll_ns);
    assert_eq!(s.tick_post_poll_ns, c.tick_post_poll_ns);
    assert_eq!(s.tick_pre_poll_max_ns, c.tick_pre_poll_max_ns);
    assert_eq!(s.tick_poll_max_ns, c.tick_poll_max_ns);
    assert_eq!(s.tick_post_poll_max_ns, c.tick_post_poll_max_ns);
    assert_eq!(s.tick_slow_1ms_total, c.tick_slow_1ms_total);

    // Cache-line isolation invariant (#19032 / #18714): new diagnostic atomics
    // live past cache line 0 so hot per-tick rx_poll_epoch writes never false-share.
    assert_eq!(std::mem::align_of::<WorkerRuntimeAtomics>(), 64);
    assert_eq!(std::mem::offset_of!(WorkerRuntimeAtomics, rx_poll_epoch), 0);
    assert_eq!(std::mem::offset_of!(WorkerRuntimeAtomics, wall_ns), 64);
    assert!(std::mem::offset_of!(WorkerRuntimeAtomics, tick_pre_poll_ns) >= 64);
}

#[test]
fn worker_loop_wires_record_tick_phases_and_cached_clock_across_exits_18714() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src/afxdp/worker/loop_body/mod.rs");
    let src = std::fs::read_to_string(&path).expect("read worker/loop_body/mod.rs");
    let loop_start = src
        .find("pub(crate) fn worker_loop(")
        .expect("worker_loop fn");
    let body = &src[loop_start..];

    // 1. All 4 tick-exit sites record phase timings: housekeeping continue,
    //    delta_recovery continue, skip_export_tick continue, and the main
    //    post-poll exit before `if did_work && !passive_tx_only`.
    let record_calls = body.matches("wr_counters.record_tick_phases(").count();
    assert_eq!(
        record_calls, 4,
        "#18714: worker_loop must record tick phases at all 4 exits (housekeeping, delta_recovery, skip_export_tick, main post-poll), found {record_calls}"
    );

    // 2. Specifically pin `skip_export_tick` early continue records phases
    //    before continuing (Seat 2/3 finding).
    let skip_pos = body
        .find("if skip_export_tick {")
        .expect("skip_export_tick branch");
    let skip_window = &body[skip_pos..(skip_pos + 500).min(body.len())];
    assert!(
        skip_window.contains("wr_counters.record_tick_phases(")
            && skip_window.contains("cached_next_loop_now_ns = Some("),
        "#18714: skip_export_tick early continue must record tick phases and cache tick_end"
    );

    // 3. Cached end-of-tick timestamp is consumed at loop top to avoid
    //    back-to-back vDSO clock_gettime on busy ticks, and cleared on every
    //    IdleBlock sleep/poll branch.
    assert!(
        body.contains("cached_next_loop_now_ns\n                .take()\n                .unwrap_or_else(monotonic_nanos)")
            || body.contains("cached_next_loop_now_ns.take().unwrap_or_else(monotonic_nanos)"),
        "#18714: worker_loop top must consume cached_next_loop_now_ns on !reuse_clock ticks"
    );
    let while_start = body
        .find("while !stop.load(Ordering::Relaxed)")
        .expect("worker_loop main while loop");
    let loop_body = &body[while_start..];
    let idle_block_arms = loop_body
        .matches("wr_state = WorkerRuntimeState::IdleBlock;")
        .count();
    let idle_block_clears = loop_body
        .matches("wr_state = WorkerRuntimeState::IdleBlock;\n                    cached_next_loop_now_ns = None;")
        .count();
    assert!(
        idle_block_arms >= 3 && idle_block_clears == idle_block_arms,
        "#18714: every IdleBlock branch ({idle_block_arms}) must clear cached_next_loop_now_ns (cleared {idle_block_clears})"
    );
}

#[test]
fn record_unsampled_tick_counts_slow_ticks_without_biasing_phase_counters() {
    let mut c = WorkerRuntimeCounters::default();
    c.record_unsampled_tick(999_999);
    assert_eq!(c.tick_slow_1ms_total, 0);
    assert_eq!(c.tick_poll_ns, 0);
    assert_eq!(c.tick_poll_max_ns, 0);

    c.record_unsampled_tick(5_000_000);
    assert_eq!(c.tick_slow_1ms_total, 1);
    assert_eq!(c.tick_pre_poll_ns, 0);
    assert_eq!(c.tick_poll_ns, 0);
    assert_eq!(c.tick_post_poll_ns, 0);
    assert_eq!(c.tick_pre_poll_max_ns, 0);
    assert_eq!(c.tick_poll_max_ns, 0);
    assert_eq!(c.tick_post_poll_max_ns, 0);
}
