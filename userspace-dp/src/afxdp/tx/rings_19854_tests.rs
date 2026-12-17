use super::*;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixDatagram;

#[test]
fn maybe_wake_rx_classifies_real_fd_outcomes_and_tx_kick_19854() {
    // 1. Live empty socketpair (copy mode): poll times out (rc=0) and optional
    //    TX kick sendto(0 bytes) succeeds on the connected datagram socket.
    let (rx_sock, tx_sock) = UnixDatagram::pair().expect("create UnixDatagram pair");
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 10, 0);
    binding.xsk.device = crate::xsk_ffi::DeviceQueue::new_for_test(rx_sock.as_raw_fd(), 8);

    maybe_wake_rx(&mut binding, true, 10_000_000);
    assert_eq!(binding.telemetry.dbg_rx_wake_poll_timeout, 1);
    assert_eq!(binding.telemetry.dbg_rx_wake_poll_readable, 0);
    assert_eq!(binding.telemetry.dbg_rx_wake_poll_fault, 0);
    assert_eq!(binding.telemetry.dbg_rx_wake_poll_err, 0);
    assert_eq!(binding.telemetry.dbg_rx_wake_tx_kick_ok, 1);
    assert_eq!(binding.telemetry.dbg_rx_wake_tx_kick_err, 0);
    assert_eq!(binding.telemetry.dbg_rx_wakeups, 1);

    // 2. Readable socket (POLLIN): send 1 byte from peer -> poll returns POLLIN.
    tx_sock.send(b"x").expect("send wake byte");
    binding.telemetry.reset_rx_wake_diag();
    maybe_wake_rx(&mut binding, true, 20_000_000);
    assert_eq!(binding.telemetry.dbg_rx_wake_poll_timeout, 0);
    assert_eq!(binding.telemetry.dbg_rx_wake_poll_readable, 1);
    assert_eq!(binding.telemetry.dbg_rx_wake_poll_fault, 0);
    assert_eq!(binding.telemetry.dbg_rx_wake_tx_kick_ok, 1);
    assert_eq!(binding.telemetry.dbg_rx_wake_tx_kick_err, 0);

    // 3. Fault-only POLLHUP on pipe read-end with closed write-end:
    //    must count as fault (never timeout or readable).
    let mut pipe_fds = [-1 as libc::c_int; 2];
    assert_eq!(unsafe { libc::pipe(pipe_fds.as_mut_ptr()) }, 0);
    assert_eq!(unsafe { libc::close(pipe_fds[1]) }, 0);
    binding.xsk.device = crate::xsk_ffi::DeviceQueue::new_for_test(pipe_fds[0], 8);
    binding.telemetry.reset_rx_wake_diag();
    maybe_wake_rx(&mut binding, true, 30_000_000);
    assert_eq!(binding.telemetry.dbg_rx_wake_poll_timeout, 0);
    assert_eq!(binding.telemetry.dbg_rx_wake_poll_readable, 0);
    assert_eq!(binding.telemetry.dbg_rx_wake_poll_fault, 1);
    assert_ne!(
        binding.telemetry.dbg_rx_wake_poll_fault_revents & libc::POLLHUP,
        0,
        "closed-writer pipe must report POLLHUP fault bit"
    );
    // sendto on a non-socket pipe fd fails with ENOTSOCK and is accounted separately.
    assert_eq!(binding.telemetry.dbg_rx_wake_tx_kick_ok, 0);
    assert_eq!(binding.telemetry.dbg_rx_wake_tx_kick_err, 1);
    assert_eq!(binding.telemetry.dbg_rx_wake_tx_kick_errno, libc::ENOTSOCK);

    // 4. Fault-only POLLNVAL on a closed positive fd:
    //    poll returns rc=1 with POLLNVAL (fault, NOT readable/timeout) and
    //    sendto fails with EBADF.
    let closed_fd = pipe_fds[0];
    assert_eq!(unsafe { libc::close(closed_fd) }, 0);
    binding.xsk.device = crate::xsk_ffi::DeviceQueue::new_for_test(closed_fd, 8);
    binding.telemetry.reset_rx_wake_diag();
    maybe_wake_rx(&mut binding, true, 40_000_000);
    assert_eq!(binding.telemetry.dbg_rx_wake_poll_timeout, 0);
    assert_eq!(binding.telemetry.dbg_rx_wake_poll_readable, 0);
    assert_eq!(binding.telemetry.dbg_rx_wake_poll_fault, 1);
    assert_ne!(
        binding.telemetry.dbg_rx_wake_poll_fault_revents & libc::POLLNVAL,
        0,
        "closed positive fd must report POLLNVAL fault bit"
    );
    assert_eq!(binding.telemetry.dbg_rx_wake_tx_kick_ok, 0);
    assert_eq!(binding.telemetry.dbg_rx_wake_tx_kick_err, 1);
    assert_eq!(binding.telemetry.dbg_rx_wake_tx_kick_errno, libc::EBADF);
}

#[test]
fn tx_kick_unexpected_errno_publishes_cumulatively_across_window_resets_20528() {
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 10, 0);

    // Tick 1: mix EAGAIN, ENOBUFS, unexpected ENETDOWN, and RX-wake ENOTSOCK.
    record_tx_kick_sendto_errno(
        libc::EAGAIN,
        &mut binding.telemetry,
        &binding.live,
        &binding.tx_pipeline,
    );
    record_tx_kick_sendto_errno(
        libc::ENOBUFS,
        &mut binding.telemetry,
        &binding.live,
        &binding.tx_pipeline,
    );
    record_tx_kick_sendto_errno(
        libc::ENETDOWN,
        &mut binding.telemetry,
        &binding.live,
        &binding.tx_pipeline,
    );
    binding
        .telemetry
        .record_rx_wake_tx_kick_outcome(-1, libc::ENOTSOCK);

    assert_eq!(binding.telemetry.dbg_sendto_eagain, 1);
    assert_eq!(binding.telemetry.dbg_sendto_enobufs, 1);
    assert_eq!(binding.telemetry.dbg_sendto_err, 1);
    assert_eq!(binding.telemetry.dbg_sendto_last_errno, libc::ENETDOWN);

    // 1 Hz publish + reset sequence (mirrors worker/loop_body/mod.rs).
    binding
        .telemetry
        .publish_and_reset_tx_kick_errors(&binding.live);
    binding.telemetry.reset_rx_wake_diag();

    assert_eq!(binding.telemetry.dbg_sendto_err, 0);
    assert_eq!(binding.telemetry.dbg_sendto_last_errno, 0);
    assert_eq!(binding.telemetry.dbg_rx_wake_tx_kick_err, 0);
    assert_eq!(binding.telemetry.dbg_rx_wake_tx_kick_errno, 0);

    let snap1 = binding.live.snapshot();
    assert_eq!(snap1.dbg_sendto_err, 1);
    assert_eq!(snap1.dbg_sendto_last_errno, libc::ENETDOWN);
    assert_eq!(snap1.dbg_rx_wake_tx_kick_err, 1);
    assert_eq!(snap1.dbg_rx_wake_tx_kick_errno, libc::ENOTSOCK);
    assert_eq!(snap1.tx_kick_retry_count, 1);

    // Tick 2: quiet window must preserve cumulative counts and last errno.
    binding
        .telemetry
        .publish_and_reset_tx_kick_errors(&binding.live);
    binding.telemetry.reset_rx_wake_diag();
    let snap2 = binding.live.snapshot();
    assert_eq!(snap2.dbg_sendto_err, 1);
    assert_eq!(snap2.dbg_sendto_last_errno, libc::ENETDOWN);
    assert_eq!(snap2.dbg_rx_wake_tx_kick_err, 1);
    assert_eq!(snap2.dbg_rx_wake_tx_kick_errno, libc::ENOTSOCK);

    // Tick 3: new EINVAL and EBADF accumulate counts and update last errno.
    record_tx_kick_sendto_errno(
        libc::EINVAL,
        &mut binding.telemetry,
        &binding.live,
        &binding.tx_pipeline,
    );
    record_tx_kick_sendto_errno(
        libc::EINVAL,
        &mut binding.telemetry,
        &binding.live,
        &binding.tx_pipeline,
    );
    binding
        .telemetry
        .record_rx_wake_tx_kick_outcome(-1, libc::EBADF);
    binding
        .telemetry
        .publish_and_reset_tx_kick_errors(&binding.live);
    binding.telemetry.reset_rx_wake_diag();

    let snap3 = binding.live.snapshot();
    assert_eq!(snap3.dbg_sendto_err, 3);
    assert_eq!(snap3.dbg_sendto_last_errno, libc::EINVAL);
    assert_eq!(snap3.dbg_rx_wake_tx_kick_err, 2);
    assert_eq!(snap3.dbg_rx_wake_tx_kick_errno, libc::EBADF);
}

#[test]
fn tx_kick_preserves_sendto_errno_across_clock_failure_20817() {
    // 1. sendto fails with EAGAIN, followed by clock_gettime failing with EFAULT
    //    and clobbering thread-local errno -> must still classify as EAGAIN retry
    //    with zero unexpected errors.
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 10, 0);
    let mut clock_calls = 0u32;
    execute_tx_kick_sendto_with_clock(
        || {
            unsafe {
                *libc::__errno_location() = libc::EAGAIN;
            }
            (-1, unsafe { *libc::__errno_location() })
        },
        || {
            clock_calls += 1;
            if clock_calls == 2 {
                // Simulate a failing clock_gettime overwriting errno after sendto.
                unsafe {
                    *libc::__errno_location() = libc::EFAULT;
                }
                0
            } else {
                1000
            }
        },
        &mut binding.telemetry,
        &binding.live,
        &mut binding.tx_pipeline,
    );
    assert_eq!(binding.telemetry.dbg_sendto_eagain, 1);
    assert_eq!(
        binding.live.snapshot().tx_kick_retry_count,
        1,
        "#20817: EAGAIN from sendto must be counted as retry even if clock_gettime clobbers errno"
    );
    assert_eq!(binding.telemetry.dbg_sendto_err, 0);
    assert_eq!(binding.telemetry.dbg_sendto_last_errno, 0);

    // 2. Reversed error classes: sendto fails with ENETDOWN, then clock_gettime
    //    overwrites errno with EAGAIN -> must record unexpected ENETDOWN, NOT retry.
    let mut binding2 = BindingWorker::new_for_mirror_test(0, 0, 10, 0);
    let mut clock_calls2 = 0u32;
    execute_tx_kick_sendto_with_clock(
        || {
            unsafe {
                *libc::__errno_location() = libc::ENETDOWN;
            }
            (-1, unsafe { *libc::__errno_location() })
        },
        || {
            clock_calls2 += 1;
            if clock_calls2 == 2 {
                unsafe {
                    *libc::__errno_location() = libc::EAGAIN;
                }
                0
            } else {
                2000
            }
        },
        &mut binding2.telemetry,
        &binding2.live,
        &mut binding2.tx_pipeline,
    );
    assert_eq!(binding2.telemetry.dbg_sendto_eagain, 0);
    assert_eq!(binding2.live.snapshot().tx_kick_retry_count, 0);
    assert_eq!(binding2.telemetry.dbg_sendto_err, 1);
    assert_eq!(
        binding2.telemetry.dbg_sendto_last_errno,
        libc::ENETDOWN,
        "#20817: unexpected sendto errno must survive a subsequent clock errno overwrite"
    );
}

#[test]
fn zerocopy_maybe_wake_tx_backlog_threshold_and_rate_limit() {
    let (_rx_sock, tx_sock) = UnixDatagram::pair().expect("create UnixDatagram pair");
    let mut binding = BindingWorker::new_for_mirror_test(7, 1, 11, 0);
    binding.xsk.tx = crate::xsk_ffi::RingTx::new_for_test(tx_sock.as_raw_fd(), 64);
    binding
        .live
        .bind_mode
        .store(XskBindMode::ZeroCopy.as_u8(), Ordering::Relaxed);

    let t0 = 20_000_000u64;
    binding.timers.last_tx_wake_ns = t0;
    binding.timers.last_tx_completion_ns = t0 + TX_WAKE_MIN_INTERVAL_NS;

    // Just below threshold (255) with active completions & !needs_wakeup():
    // stays suppressed even past TX_WAKE_MIN_INTERVAL_NS and with pending descriptors.
    binding.tx_pipeline.outstanding_tx = ZEROCOPY_TX_BACKLOG_WAKE_THRESHOLD - 1;
    binding.tx_pipeline.tx_pending_kick_descriptors = 16;
    let t_past_interval = t0 + TX_WAKE_MIN_INTERVAL_NS * 2;
    maybe_wake_tx(&mut binding, false, t_past_interval);
    assert_eq!(
        binding.telemetry.dbg_sendto_calls, 0,
        "outstanding_tx below ZEROCOPY_TX_BACKLOG_WAKE_THRESHOLD must stay suppressed"
    );

    // At threshold (256) with ZERO new pending kick descriptors, even past
    // TX_WAKE_MIN_INTERVAL_NS: must stay suppressed (no zero-descriptor storm).
    binding.tx_pipeline.outstanding_tx = ZEROCOPY_TX_BACKLOG_WAKE_THRESHOLD;
    binding.tx_pipeline.tx_pending_kick_descriptors = 0;
    binding.timers.last_tx_completion_ns = t_past_interval - 1_000;
    maybe_wake_tx(&mut binding, false, t_past_interval);
    assert_eq!(
        binding.telemetry.dbg_sendto_calls, 0,
        "zero-descriptor backlog past TX_WAKE_MIN_INTERVAL_NS must not fire sendto()"
    );

    // At threshold (256) with pending descriptors > 0, still within
    // TX_WAKE_MIN_INTERVAL_NS: rate-limited.
    binding.tx_pipeline.tx_pending_kick_descriptors = 16;
    let t_too_soon = t0 + TX_WAKE_MIN_INTERVAL_NS - 1;
    maybe_wake_tx(&mut binding, false, t_too_soon);
    assert_eq!(
        binding.telemetry.dbg_sendto_calls, 0,
        "backlog wake must remain rate-limited within TX_WAKE_MIN_INTERVAL_NS"
    );

    // At threshold (256) with pending descriptors > 0 and past
    // TX_WAKE_MIN_INTERVAL_NS, even with recent completions
    // (< ZEROCOPY_TX_STALL_WAKE_NS): fires sendto() once and drains pending count.
    binding.timers.last_tx_completion_ns = t_past_interval - 1_000;
    maybe_wake_tx(&mut binding, false, t_past_interval);
    assert_eq!(
        binding.telemetry.dbg_sendto_calls, 1,
        "outstanding_tx >= ZEROCOPY_TX_BACKLOG_WAKE_THRESHOLD with pending descriptors past interval must kick"
    );
    assert_eq!(binding.timers.last_tx_wake_ns, t_past_interval);
    assert_eq!(binding.tx_pipeline.tx_pending_kick_descriptors, 0);

    // Immediately after firing, even a larger backlog with new pending
    // descriptors stays rate-limited until TX_WAKE_MIN_INTERVAL_NS elapses again.
    binding.tx_pipeline.outstanding_tx = ZEROCOPY_TX_BACKLOG_WAKE_THRESHOLD * 4;
    binding.tx_pipeline.tx_pending_kick_descriptors = 32;
    let t_still_limited = t_past_interval + TX_WAKE_MIN_INTERVAL_NS - 1;
    binding.timers.last_tx_completion_ns = t_still_limited;
    maybe_wake_tx(&mut binding, false, t_still_limited);
    assert_eq!(
        binding.telemetry.dbg_sendto_calls, 1,
        "backlog wake must stay rate-limited after firing"
    );

    // Once TX_WAKE_MIN_INTERVAL_NS elapses again with pending descriptors > 0,
    // fires a second kick.
    let t_next_kick = t_past_interval + TX_WAKE_MIN_INTERVAL_NS;
    binding.timers.last_tx_completion_ns = t_next_kick;
    maybe_wake_tx(&mut binding, false, t_next_kick);
    assert_eq!(
        binding.telemetry.dbg_sendto_calls, 2,
        "backlog wake must fire again after TX_WAKE_MIN_INTERVAL_NS with pending descriptors"
    );
}

#[test]
fn zerocopy_tx_wake_due_gates_zero_descriptor_needs_wakeup_on_interval() {
    let t0 = 40_000_000u64;

    // 1) needs_wakeup() with newly submitted descriptors (> 0) kicks immediately
    //    even 1 ns after the prior kick.
    assert!(
        zerocopy_tx_wake_due(true, 1, false, 1, t0, t0, t0 + 1),
        "needs_wakeup with pending kick descriptors > 0 must wake immediately"
    );

    // 2) needs_wakeup() with ZERO newly submitted descriptors within
    //    TX_WAKE_MIN_INTERVAL_NS suppresses redundant zero-descriptor sendto().
    assert!(
        !zerocopy_tx_wake_due(true, 0, false, 64, t0, t0, t0 + 1),
        "needs_wakeup with 0 pending kick descriptors within TX_WAKE_MIN_INTERVAL_NS must suppress sendto()"
    );
    assert!(
        !zerocopy_tx_wake_due(
            true,
            0,
            false,
            ZEROCOPY_TX_BACKLOG_WAKE_THRESHOLD * 2,
            t0,
            t0 + TX_WAKE_MIN_INTERVAL_NS - 1,
            t0 + TX_WAKE_MIN_INTERVAL_NS - 1,
        ),
        "needs_wakeup with 0 pending kick descriptors 1 ns before interval must stay suppressed"
    );

    // 3) Once TX_WAKE_MIN_INTERVAL_NS elapses, zero-descriptor needs_wakeup() wakes.
    assert!(
        zerocopy_tx_wake_due(
            true,
            0,
            false,
            64,
            t0,
            t0 + TX_WAKE_MIN_INTERVAL_NS,
            t0 + TX_WAKE_MIN_INTERVAL_NS,
        ),
        "needs_wakeup with 0 pending kick descriptors must wake once TX_WAKE_MIN_INTERVAL_NS elapses"
    );

    // 4) Safety-net periodic_stall_wake still fires for zero-descriptor
    //    outstanding_tx once completions stall >= ZEROCOPY_TX_STALL_WAKE_NS.
    assert!(
        zerocopy_tx_wake_due(
            false,
            0,
            false,
            8,
            t0,
            t0,
            t0 + ZEROCOPY_TX_STALL_WAKE_NS,
        ),
        "periodic stall safety net must still wake when completions stall"
    );
}

#[test]
fn zerocopy_tx_kick_retryable_errno_retries_next_tick_without_50us_suppression() {
    for retry_errno in [libc::EAGAIN, libc::ENOBUFS] {
        let mut binding = BindingWorker::new_for_mirror_test(7, 1, 11, 0);
        let t0 = 60_000_000u64;
        binding.timers.last_tx_wake_ns = t0;
        binding.timers.last_tx_completion_ns = t0;
        binding.tx_pipeline.outstanding_tx = 16;
        binding.tx_pipeline.tx_pending_kick_descriptors = 16;

        // First kick fails with retryable EAGAIN / ENOBUFS:
        // - returns false (so maybe_wake_tx_fields does NOT advance last_tx_wake_ns)
        // - drains tx_pending_kick_descriptors to 0
        // - arms tx_kick_retry_needed = true so the very next tick retries
        //   immediately instead of waiting TX_WAKE_MIN_INTERVAL_NS (50 us).
        let ok = execute_tx_kick_sendto_with_clock(
            || (-1, retry_errno),
            || t0 + 10,
            &mut binding.telemetry,
            &binding.live,
            &mut binding.tx_pipeline,
        );
        assert!(!ok, "retryable errno {retry_errno} must return false");
        assert_eq!(binding.timers.last_tx_wake_ns, t0);
        assert_eq!(binding.tx_pipeline.tx_pending_kick_descriptors, 0);
        assert!(
            binding.tx_pipeline.tx_kick_retry_needed,
            "retryable errno {retry_errno} must arm tx_kick_retry_needed"
        );

        // Next tick (only 1 ns after t0, 0 newly submitted descriptors, even with
        // !needs_wakeup()): MUST stay wakeup-eligible (not suppressed for 50 us).
        assert!(
            zerocopy_tx_wake_due(
                false,
                binding.tx_pipeline.tx_pending_kick_descriptors,
                binding.tx_pipeline.tx_kick_retry_needed,
                binding.tx_pipeline.outstanding_tx,
                binding.timers.last_tx_wake_ns,
                binding.timers.last_tx_completion_ns,
                t0 + 1,
            ),
            "retryable errno {retry_errno} must not suppress next-tick retry for 50 us"
        );

        // Subsequent successful sendto() clears tx_kick_retry_needed and advances
        // last_tx_wake_ns, restoring normal zero-descriptor suppression.
        let ok2 = execute_tx_kick_sendto_with_clock(
            || (0, 0),
            || t0 + 20,
            &mut binding.telemetry,
            &binding.live,
            &mut binding.tx_pipeline,
        );
        assert!(ok2);
        binding.timers.last_tx_wake_ns = binding.timers.last_tx_wake_ns.max(t0 + 20);
        assert!(!binding.tx_pipeline.tx_kick_retry_needed);
        assert!(
            !zerocopy_tx_wake_due(
                true,
                0,
                binding.tx_pipeline.tx_kick_retry_needed,
                binding.tx_pipeline.outstanding_tx,
                binding.timers.last_tx_wake_ns,
                t0 + 20,
                t0 + 21,
            ),
            "after retry succeeds, zero-descriptor suppression within 50 us resumes"
        );
    }
}
