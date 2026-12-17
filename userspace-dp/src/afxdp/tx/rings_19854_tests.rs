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
