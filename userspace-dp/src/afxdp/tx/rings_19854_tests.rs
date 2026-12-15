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
