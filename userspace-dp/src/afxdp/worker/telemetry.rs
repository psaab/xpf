//! #959 Phase 1 — extracts the `dbg_*` debug counters out of
//! `BindingWorker` into a dedicated `WorkerTelemetry` sub-struct.
//!
//! Pure structural extraction: no semantic change, no alignment hint,
//! no field reordering beyond what's necessary to hold the 23
//! counters in a coherent group. Phase 2+ may add `#[repr(align(64))]`
//! once the cache-line layout is profiled.

/// Per-worker debug telemetry counters incremented from the
/// data-plane hot path. Read sites (formatting, max-window
/// comparison) are minimal and confined to the per-second debug
/// tick; see `worker/lifecycle.rs` and `tx/rings.rs`.
///
/// Field semantics are documented at each callsite in the worker
/// implementation; this struct preserves the names verbatim so that
/// existing log lines, gRPC snapshot fields, and operator runbooks
/// continue to work.
#[derive(Debug, Default)]
pub(crate) struct WorkerTelemetry {
    pub(crate) dbg_fill_submitted: u64,
    pub(crate) dbg_fill_failed: u64,
    pub(crate) dbg_poll_cycles: u64,
    pub(crate) dbg_backpressure: u64,
    pub(crate) dbg_rx_empty: u64,
    pub(crate) dbg_rx_wakeups: u64,
    // TX pipeline debug counters
    pub(crate) dbg_tx_ring_submitted: u64,
    pub(crate) dbg_tx_ring_full: u64,
    pub(crate) dbg_completions_reaped: u64,
    pub(crate) dbg_tx_completion_ring_available: u32,
    pub(crate) dbg_tx_completion_ring_available_max: u32,
    pub(crate) dbg_sendto_calls: u64,
    pub(crate) dbg_sendto_err: u64,
    pub(crate) dbg_sendto_last_errno: i32,
    pub(crate) dbg_sendto_eagain: u64,
    pub(crate) dbg_sendto_enobufs: u64,
    // #802/#804: per-binding bound-pending / CoS overflow counters
    pub(crate) dbg_bound_pending_overflow: u64,
    pub(crate) dbg_cos_queue_overflow: u64,
    pub(crate) dbg_tx_tcp_rst: u64,
    // Ring diagnostics — raw values from xsk_ffi
    pub(crate) dbg_rx_avail_nonzero: u64,
    pub(crate) dbg_rx_avail_max: u32,
    pub(crate) dbg_fill_pending: u32,
    pub(crate) dbg_device_avail: u32,
    pub(crate) dbg_rx_wake_poll_timeout: u64,
    pub(crate) dbg_rx_wake_poll_readable: u64,
    pub(crate) dbg_rx_wake_poll_fault: u64,
    pub(crate) dbg_rx_wake_poll_fault_revents: i16,
    pub(crate) dbg_rx_wake_poll_eintr: u64,
    pub(crate) dbg_rx_wake_poll_err: u64,
    pub(crate) dbg_rx_wake_poll_errno: i32,
    pub(crate) dbg_rx_wake_tx_kick_ok: u64,
    pub(crate) dbg_rx_wake_tx_kick_err: u64,
    pub(crate) dbg_rx_wake_tx_kick_errno: i32,
    /// #19586: coordinator-shared observability hub (capture, stage trace, profiler).
    pub(in crate::afxdp) observability: Option<std::sync::Arc<crate::afxdp::ObservabilityHub>>,
    /// #19586: monotonic batch counter for power-of-two profiler stride sampling on RX.
    pub(in crate::afxdp) profile_batch_seq: u64,
    /// #19586/#19692: independent per-stage monotonic span counters for
    /// power-of-two profiler stride sampling on standalone TX/rewrite/CoS spans.
    pub(in crate::afxdp) profile_stage_span_seq:
        [u64; crate::afxdp::stage_profile::ProfileStage::COUNT],
}

/// Fault bits returned by `poll(2)` regardless of requested `events` (#19854).
pub(in crate::afxdp) const RX_WAKE_FAULT_REVENTS: libc::c_short =
    libc::POLLERR | libc::POLLHUP | libc::POLLNVAL;

/// Classified outcome of the zero-timeout RX wakeup `poll(POLLIN)` probe (#19854).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::afxdp) enum RxWakePollOutcome {
    Timeout,
    Readable,
    ReadableWithFault(libc::c_short),
    Fault(libc::c_short),
    Interrupted,
    Error(i32),
}

#[inline]
pub(in crate::afxdp) fn classify_rx_wake_poll(
    rc: libc::c_int,
    errno: i32,
    revents: libc::c_short,
) -> RxWakePollOutcome {
    if rc < 0 {
        return if errno == libc::EINTR {
            RxWakePollOutcome::Interrupted
        } else {
            RxWakePollOutcome::Error(errno)
        };
    }
    if rc == 0 {
        return RxWakePollOutcome::Timeout;
    }
    let fault_bits = revents & RX_WAKE_FAULT_REVENTS;
    if revents & libc::POLLIN != 0 {
        if fault_bits != 0 {
            RxWakePollOutcome::ReadableWithFault(fault_bits)
        } else {
            RxWakePollOutcome::Readable
        }
    } else {
        RxWakePollOutcome::Fault(fault_bits)
    }
}

impl WorkerTelemetry {
    #[inline]
    pub(in crate::afxdp) fn record_rx_wake_poll_outcome(
        &mut self,
        rc: libc::c_int,
        errno: i32,
        revents: libc::c_short,
    ) -> RxWakePollOutcome {
        let outcome = classify_rx_wake_poll(rc, errno, revents);
        match outcome {
            RxWakePollOutcome::Timeout => self.dbg_rx_wake_poll_timeout += 1,
            RxWakePollOutcome::Readable => self.dbg_rx_wake_poll_readable += 1,
            RxWakePollOutcome::ReadableWithFault(bits) => {
                self.dbg_rx_wake_poll_readable += 1;
                self.dbg_rx_wake_poll_fault += 1;
                self.dbg_rx_wake_poll_fault_revents |= bits;
            }
            RxWakePollOutcome::Fault(bits) => {
                self.dbg_rx_wake_poll_fault += 1;
                self.dbg_rx_wake_poll_fault_revents |= bits;
            }
            RxWakePollOutcome::Interrupted => self.dbg_rx_wake_poll_eintr += 1,
            RxWakePollOutcome::Error(err) => {
                self.dbg_rx_wake_poll_err += 1;
                self.dbg_rx_wake_poll_errno = err;
            }
        }
        outcome
    }

    #[inline]
    pub(in crate::afxdp) fn record_rx_wake_tx_kick_outcome(&mut self, rc: libc::ssize_t, errno: i32) {
        if rc >= 0 {
            self.dbg_rx_wake_tx_kick_ok += 1;
        } else {
            self.dbg_rx_wake_tx_kick_err += 1;
            self.dbg_rx_wake_tx_kick_errno = errno;
        }
    }

    #[inline]
    pub(in crate::afxdp) fn reset_rx_wake_diag(&mut self) {
        self.dbg_rx_wake_poll_timeout = 0;
        self.dbg_rx_wake_poll_readable = 0;
        self.dbg_rx_wake_poll_fault = 0;
        self.dbg_rx_wake_poll_fault_revents = 0;
        self.dbg_rx_wake_poll_eintr = 0;
        self.dbg_rx_wake_poll_err = 0;
        self.dbg_rx_wake_poll_errno = 0;
        self.dbg_rx_wake_tx_kick_ok = 0;
        self.dbg_rx_wake_tx_kick_err = 0;
        self.dbg_rx_wake_tx_kick_errno = 0;
    }

    /// #20528: Publish unexpected TX-kick `sendto` errors (non-EAGAIN/ENOBUFS)
    /// and RX-wake TX-kick errors into `BindingLiveState` BEFORE the 1 Hz
    /// worker-local window reset so persistent failures survive across ticks
    /// in release builds without `debug-log`.
    pub(in crate::afxdp) fn publish_and_reset_tx_kick_errors(
        &mut self,
        live: &crate::afxdp::BindingLiveState,
    ) {
        use std::sync::atomic::Ordering;
        if self.dbg_sendto_err != 0 {
            live.dbg_sendto_err
                .fetch_add(self.dbg_sendto_err, Ordering::Relaxed);
        }
        if self.dbg_sendto_last_errno != 0 {
            live.dbg_sendto_last_errno
                .store(self.dbg_sendto_last_errno, Ordering::Relaxed);
        }
        if self.dbg_rx_wake_tx_kick_err != 0 {
            live.dbg_rx_wake_tx_kick_err
                .fetch_add(self.dbg_rx_wake_tx_kick_err, Ordering::Relaxed);
        }
        if self.dbg_rx_wake_tx_kick_errno != 0 {
            live.dbg_rx_wake_tx_kick_errno
                .store(self.dbg_rx_wake_tx_kick_errno, Ordering::Relaxed);
        }
        self.dbg_sendto_err = 0;
        self.dbg_sendto_last_errno = 0;
        self.dbg_rx_wake_tx_kick_err = 0;
        self.dbg_rx_wake_tx_kick_errno = 0;
    }
}

#[cfg(test)]
mod rx_wake_telemetry_19854_tests {
    use super::*;

    #[test]
    fn rx_wake_poll_classifier_and_telemetry_accounting_cover_all_outcomes_19854() {
        // Timeout (rc == 0)
        let mut t = WorkerTelemetry::default();
        assert_eq!(
            t.record_rx_wake_poll_outcome(0, 0, 0),
            RxWakePollOutcome::Timeout
        );
        assert_eq!(t.dbg_rx_wake_poll_timeout, 1);
        assert_eq!(t.dbg_rx_wake_poll_readable, 0);
        assert_eq!(t.dbg_rx_wake_poll_fault, 0);

        // Readable (POLLIN only)
        let mut t = WorkerTelemetry::default();
        assert_eq!(
            t.record_rx_wake_poll_outcome(1, 0, libc::POLLIN),
            RxWakePollOutcome::Readable
        );
        assert_eq!(t.dbg_rx_wake_poll_timeout, 0);
        assert_eq!(t.dbg_rx_wake_poll_readable, 1);
        assert_eq!(t.dbg_rx_wake_poll_fault, 0);

        // Fault-only outcomes (POLLERR, POLLHUP, POLLNVAL, defensive zero revents)
        for rev in [libc::POLLERR, libc::POLLHUP, libc::POLLNVAL, 0] {
            let mut t = WorkerTelemetry::default();
            assert_eq!(
                t.record_rx_wake_poll_outcome(1, 0, rev),
                RxWakePollOutcome::Fault(rev)
            );
            assert_eq!(t.dbg_rx_wake_poll_timeout, 0);
            assert_eq!(t.dbg_rx_wake_poll_readable, 0);
            assert_eq!(t.dbg_rx_wake_poll_fault, 1);
            assert_eq!(t.dbg_rx_wake_poll_fault_revents, rev);
            assert_eq!(t.dbg_rx_wake_poll_err, 0);
        }

        // Mixed readable + fault (POLLIN | POLLERR)
        let mut t = WorkerTelemetry::default();
        assert_eq!(
            t.record_rx_wake_poll_outcome(1, 0, libc::POLLIN | libc::POLLERR),
            RxWakePollOutcome::ReadableWithFault(libc::POLLERR)
        );
        assert_eq!(t.dbg_rx_wake_poll_readable, 1);
        assert_eq!(t.dbg_rx_wake_poll_fault, 1);
        assert_eq!(t.dbg_rx_wake_poll_fault_revents, libc::POLLERR);

        // EINTR vs hard poll error + distinct TX kick accounting
        let mut t = WorkerTelemetry::default();
        assert_eq!(
            t.record_rx_wake_poll_outcome(-1, libc::EINTR, 0),
            RxWakePollOutcome::Interrupted
        );
        assert_eq!(t.dbg_rx_wake_poll_eintr, 1);
        assert_eq!(t.dbg_rx_wake_poll_err, 0);

        assert_eq!(
            t.record_rx_wake_poll_outcome(-1, libc::EBADF, 0),
            RxWakePollOutcome::Error(libc::EBADF)
        );
        assert_eq!(t.dbg_rx_wake_poll_err, 1);
        assert_eq!(t.dbg_rx_wake_poll_errno, libc::EBADF);

        t.record_rx_wake_tx_kick_outcome(0, 0);
        t.record_rx_wake_tx_kick_outcome(-1, libc::EAGAIN);
        assert_eq!(t.dbg_rx_wake_tx_kick_ok, 1);
        assert_eq!(t.dbg_rx_wake_tx_kick_err, 1);
        assert_eq!(t.dbg_rx_wake_tx_kick_errno, libc::EAGAIN);

        t.reset_rx_wake_diag();
        assert_eq!(t.dbg_rx_wake_poll_timeout, 0);
        assert_eq!(t.dbg_rx_wake_poll_readable, 0);
        assert_eq!(t.dbg_rx_wake_poll_fault, 0);
        assert_eq!(t.dbg_rx_wake_poll_fault_revents, 0);
        assert_eq!(t.dbg_rx_wake_poll_eintr, 0);
        assert_eq!(t.dbg_rx_wake_poll_err, 0);
        assert_eq!(t.dbg_rx_wake_poll_errno, 0);
        assert_eq!(t.dbg_rx_wake_tx_kick_ok, 0);
        assert_eq!(t.dbg_rx_wake_tx_kick_err, 0);
        assert_eq!(t.dbg_rx_wake_tx_kick_errno, 0);
    }
}
