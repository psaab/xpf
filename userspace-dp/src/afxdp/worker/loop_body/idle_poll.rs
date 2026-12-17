// #6431: classification of the Interrupt-mode idle-regulation `poll(2)`
// return in the AF_XDP worker loop.
//
// Interrupt poll-mode has exactly ONE backoff: the blocking `poll()` itself,
// with an `INTERRUPT_POLL_TIMEOUT_MS` (1 ms) timeout. Discarding its return
// conflates outcomes that need different handling:
//
//   rc == 0                    timeout — the wait waited          -> resume
//   rc  > 0, POLLIN set        a queue is readable                -> resume
//   rc == -1, EINTR            a signal cut the wait short        -> retry
//   rc == -1, any other errno  the call fails and keeps failing   -> BACK OFF
//   rc  > 0, only error bits   POLLNVAL / POLLERR / POLLHUP       -> BACK OFF
//
// The last two rows are the bug. Both return IMMEDIATELY and keep doing so, so
// the 1 ms floor disappears and the idle path becomes a hot spin on a pinned
// worker core. Measured on this kernel with the production 1 ms timeout: a
// healthy idle poll yields ~950 loops/s; the same loop over a closed fd yields
// ~2.96M loops/s — a ~3120x amplification, held for as long as the condition
// lasts. `Degraded` therefore tells the caller to substitute its own sleep,
// which restores exactly the duty cycle the healthy path has.
//
// `EINTR` deliberately does NOT back off. A signal-interrupted wait is normal
// here — the helper installs a `ctrlc` handler (`server/lifecycle.rs`), and
// `poll(2)` is one of the calls `SA_RESTART` never restarts (signal(7)) — and
// the caller re-enters the blocking poll on its next pass, so the retry costs
// one work scan, not a spin. Treating it as an error would add a sleep to
// ordinary signal delivery; treating it as readiness would busy-loop.

use crate::afxdp::worker::BindingWorker;

/// Whether any binding has locally queued TX work or active CoS queues that
/// must keep spinning/pacing without sleeping in `poll(2)`.
///
/// Safety invariant for CoS pacing (`loss` 25G fairness): whenever
/// `cos_nonempty_interfaces > 0` or any pending prepared/local/MPSC TX item
/// exists, this returns `true`, preventing passive-TX idle backoff from ever
/// delaying a paced CoS packet.
#[inline]
pub(super) fn has_active_tx_or_cos_queue(bindings: &[BindingWorker]) -> bool {
    bindings.iter().any(|b| {
        !b.tx_pipeline.pending_tx_prepared.is_empty()
            || !b.tx_pipeline.pending_tx_local.is_empty()
            || !b.live.pending_tx_empty()
            || b.cos.cos_nonempty_interfaces > 0
    })
}

/// Whether `did_work == true` is caused solely by passive TX completion wait
/// (`outstanding_tx > 0` with no real packet/fill/control/export work and no
/// queued local/prepared/MPSC/CoS packets) and should therefore fall through
/// into the `idle_iters` spin-then-block path (relieving KVM P-core spin).
#[inline]
pub(super) fn should_yield_passive_tx_wait(
    did_work: bool,
    did_real_work: bool,
    control_work_pending: bool,
    has_active_tx_or_cos: bool,
    export_did_work: bool,
) -> bool {
    did_work
        && !did_real_work
        && !control_work_pending
        && !has_active_tx_or_cos
        && !export_did_work
}

/// Shortened `Interrupt`-mode idle-spin threshold used when the worker is
/// purely waiting on passive TX completions (`passive_tx_only`) and no CoS
/// interfaces are configured (`tcp`/`udp` clusters). At ~20-25 us (comfortably
/// above `rx-usecs=8` coalescing gaps so active 50-100G streams do not thrash
/// `libc::poll(2)`/`__pollwait`/`fput`/`mlx5e_xsk_wakeup` on every coalesced
/// burst, yet 2x shorter than `IDLE_SPIN_ITERS = 256` so genuine idle gaps
/// quickly enter KVM `HLT` and free physical P-cores for NIC softirqs).
pub(super) const PASSIVE_TX_INTERRUPT_SPIN_ITERS: u32 = 128;

/// Select the `Interrupt`-mode pre-`poll(2)` spin limit.
///
/// Preserves the full `IDLE_SPIN_ITERS` (256) whenever any CoS interface is
/// configured (`loss` 25G CoS fairness/pacing untouched) or on normal idle
/// polls.
#[inline]
pub(super) fn interrupt_spin_limit(passive_tx_only: bool, has_cos_interfaces: bool) -> u32 {
    if passive_tx_only && !has_cos_interfaces {
        PASSIVE_TX_INTERRUPT_SPIN_ITERS
    } else {
        crate::afxdp::IDLE_SPIN_ITERS
    }
}

/// Pure predicate for whether a binding requires a pre-sleep TX kick before
/// entering blocking `libc::poll(POLLIN, 1)` in Interrupt mode.
///
/// Preserves Seat 3's no-sleep-with-unkicked-descriptors invariant whenever
/// `tx_pending_kick_descriptors > 0`, keeps `needs_wakeup` ungated before a
/// 1 ms sleep (so the worker never sleeps with `XDP_RING_NEED_WAKEUP` set),
/// and retries any pending retryable kick failure, while eliminating redundant
/// zero-descriptor `outstanding_tx >= 256` kicks when `!needs_wakeup`.
#[inline]
pub(super) fn idle_poll_tx_kick_due(
    outstanding_tx: u32,
    tx_pending_kick_descriptors: u32,
    needs_wakeup: bool,
    tx_kick_retry_needed: bool,
) -> bool {
    outstanding_tx > 0
        && (tx_pending_kick_descriptors > 0 || needs_wakeup || tx_kick_retry_needed)
}

/// Before entering blocking `libc::poll(POLLIN, 1)` in Interrupt mode, kick
/// any binding whose TX ring has uncommitted kick descriptors
/// (`tx_pending_kick_descriptors > 0`), `needs_wakeup()`, or a pending
/// retryable kick failure so the worker never sleeps 1 ms with an unkicked TX
/// ring while avoiding redundant zero-descriptor `outstanding_tx >= 256`
/// `sendto()` calls when `!needs_wakeup()`.
#[inline]
pub(super) fn kick_outstanding_tx_before_idle_poll(bindings: &mut [BindingWorker], now_ns: u64) {
    for b in bindings.iter_mut() {
        if idle_poll_tx_kick_due(
            b.tx_pipeline.outstanding_tx,
            b.tx_pipeline.tx_pending_kick_descriptors,
            b.xsk.tx.needs_wakeup(),
            b.tx_pipeline.tx_kick_retry_needed,
        ) {
            crate::afxdp::tx::maybe_wake_tx(b, true, now_ns);
        }
    }
}

/// What one idle-regulation `poll(2)` return means to the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum IdlePoll {
    /// The wait actually waited — a timeout, or a descriptor became readable.
    /// The caller's idle regulation held; nothing more to do.
    Waited,
    /// `EINTR`. Retry: the caller re-enters the blocking poll next pass.
    Interrupted,
    /// The call returned immediately and will keep returning immediately.
    /// The caller MUST substitute its own backoff or it will spin.
    Degraded,
}

/// Revents bits that report a fault rather than readiness. `poll(2)` sets
/// these in `revents` regardless of `events`, and each is sticky for as long
/// as its cause lasts, so a wake carrying only these bits repeats at syscall
/// rate.
const FAULT_REVENTS: libc::c_short = libc::POLLNVAL | libc::POLLERR | libc::POLLHUP;

/// Classify one `libc::poll` return.
///
/// `rc` is the value the call returned, `errno` the thread's `errno` captured
/// immediately after it (read only when `rc < 0`), and `fds` the descriptor
/// slice the call filled in.
///
/// `#[inline]` because the caller is the worker loop; this is on the idle path
/// (the caller is about to make, or has just made, a syscall), so it is not
/// subject to the per-tick no-call-boundary constraint documented in `mod.rs`,
/// but there is no reason to leave a call behind either.
#[inline]
pub(super) fn classify(rc: libc::c_int, errno: libc::c_int, fds: &[libc::pollfd]) -> IdlePoll {
    if rc < 0 {
        return if errno == libc::EINTR {
            IdlePoll::Interrupted
        } else {
            IdlePoll::Degraded
        };
    }
    if rc == 0 {
        return IdlePoll::Waited;
    }
    // rc > 0: at least one descriptor reported something. It is a genuine wake
    // only if something is actually readable. A revents set carrying nothing
    // but fault bits — or, defensively, nothing at all — is an immediate,
    // repeating return, so it takes the fail-safe `Degraded` arm.
    if fds.iter().any(|pfd| pfd.revents & libc::POLLIN != 0) {
        IdlePoll::Waited
    } else {
        IdlePoll::Degraded
    }
}

/// Render the fault bits a degraded wake reported, for the caller's one-shot
/// log. Returns an empty string when no descriptor carried a fault bit (the
/// `rc < 0` arm, where the errno is the diagnosis).
pub(super) fn fault_summary(fds: &[libc::pollfd]) -> String {
    let mut parts: Vec<String> = Vec::new();
    for (idx, pfd) in fds.iter().enumerate() {
        if pfd.revents & FAULT_REVENTS == 0 {
            continue;
        }
        let mut bits: Vec<&str> = Vec::new();
        if pfd.revents & libc::POLLNVAL != 0 {
            bits.push("POLLNVAL");
        }
        if pfd.revents & libc::POLLERR != 0 {
            bits.push("POLLERR");
        }
        if pfd.revents & libc::POLLHUP != 0 {
            bits.push("POLLHUP");
        }
        parts.push(format!("[{}] fd={} {}", idx, pfd.fd, bits.join("|")));
    }
    parts.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pfd(revents: libc::c_short) -> libc::pollfd {
        libc::pollfd {
            fd: 7,
            events: libc::POLLIN,
            revents,
        }
    }

    #[test]
    fn timeout_is_a_wait_that_waited() {
        assert_eq!(
            classify(0, 0, &[pfd(0)]),
            IdlePoll::Waited,
            "rc==0 is the ordinary 1ms timeout — the idle regulation held, so \
             the caller must NOT add a second sleep on top of it"
        );
    }

    #[test]
    fn readable_descriptor_is_a_wait_that_waited() {
        assert_eq!(
            classify(1, 0, &[pfd(libc::POLLIN)]),
            IdlePoll::Waited,
            "a POLLIN wake is real work arriving — backing off here would add \
             latency to the ACK-sensitive path the interrupt spin exists for"
        );
    }

    #[test]
    fn eintr_is_retried_not_treated_as_error_or_readiness() {
        assert_eq!(
            classify(-1, libc::EINTR, &[pfd(0)]),
            IdlePoll::Interrupted,
            "a signal-interrupted poll must be retried: as Degraded it would \
             sleep on ordinary signal delivery, as Waited it is indistinguishable \
             from a timeout and would be fine here but wrong for any caller that \
             counts completed waits"
        );
        assert_ne!(
            classify(-1, libc::EINTR, &[pfd(0)]),
            IdlePoll::Degraded,
            "EINTR must not take the backoff arm"
        );
    }

    #[test]
    fn hard_errno_is_degraded() {
        for errno in [libc::EINVAL, libc::EFAULT, libc::ENOMEM] {
            assert_eq!(
                classify(-1, errno, &[pfd(0)]),
                IdlePoll::Degraded,
                "errno {errno} makes poll return immediately and keep doing so; \
                 without a substituted backoff the idle path spins at syscall rate"
            );
        }
    }

    #[test]
    fn pollnval_only_is_degraded_not_a_wake() {
        assert_eq!(
            classify(1, 0, &[pfd(libc::POLLNVAL)]),
            IdlePoll::Degraded,
            "a closed fd sets POLLNVAL and returns rc>0 IMMEDIATELY, forever — \
             measured ~2.96M loops/s vs ~950/s healthy. Counting rc>0 as a wake \
             is exactly the unchecked-return bug"
        );
        assert_eq!(classify(1, 0, &[pfd(libc::POLLERR)]), IdlePoll::Degraded);
        assert_eq!(classify(1, 0, &[pfd(libc::POLLHUP)]), IdlePoll::Degraded);
    }

    #[test]
    fn readable_wins_over_a_sibling_fault() {
        assert_eq!(
            classify(2, 0, &[pfd(libc::POLLNVAL), pfd(libc::POLLIN)]),
            IdlePoll::Waited,
            "one bad binding must not make the worker sleep past another \
             binding's pending RX"
        );
    }

    #[test]
    fn fault_on_the_same_fd_as_readable_still_waits() {
        assert_eq!(
            classify(1, 0, &[pfd(libc::POLLIN | libc::POLLHUP)]),
            IdlePoll::Waited,
            "POLLHUP alongside POLLIN means drain the readable data first"
        );
    }

    #[test]
    fn positive_return_with_no_revents_fails_safe() {
        assert_eq!(
            classify(1, 0, &[pfd(0)]),
            IdlePoll::Degraded,
            "rc>0 with nothing set should not happen; if it does it is an \
             immediate return, so the fail-safe arm is the backoff"
        );
    }

    #[test]
    fn errno_is_ignored_on_a_non_negative_return() {
        assert_eq!(
            classify(0, libc::EINTR, &[pfd(0)]),
            IdlePoll::Waited,
            "errno is only meaningful when the call failed; a stale EINTR left \
             in errno by an earlier call must not reclassify a real timeout"
        );
    }

    #[test]
    fn fault_summary_names_the_bits_and_is_empty_when_clean() {
        let s = fault_summary(&[pfd(libc::POLLIN), pfd(libc::POLLNVAL)]);
        assert!(s.contains("POLLNVAL"), "summary must name the bit: {s}");
        assert!(s.contains("[1]"), "summary must name the index: {s}");
        assert!(
            !s.contains("POLLERR"),
            "summary must not report bits that were not set: {s}"
        );
        assert!(
            fault_summary(&[pfd(libc::POLLIN), pfd(0)]).is_empty(),
            "no fault bits must render as empty, so the errno arm's log is not \
             padded with a meaningless revents dump"
        );
    }

    #[test]
    fn interrupt_spin_limit_shortens_only_non_cos_passive_tx_wait() {
        assert_eq!(PASSIVE_TX_INTERRUPT_SPIN_ITERS, 128);
        assert_eq!(
            interrupt_spin_limit(true, false),
            PASSIVE_TX_INTERRUPT_SPIN_ITERS,
            "passive TX wait without CoS interfaces must use shortened 128-iter spin"
        );
        assert_eq!(
            interrupt_spin_limit(true, true),
            crate::afxdp::IDLE_SPIN_ITERS,
            "CoS-configured clusters must preserve full 256-iter spin"
        );
        assert_eq!(
            interrupt_spin_limit(false, false),
            crate::afxdp::IDLE_SPIN_ITERS,
            "normal idle poll without CoS must preserve full 256-iter spin"
        );
        assert_eq!(
            interrupt_spin_limit(false, true),
            crate::afxdp::IDLE_SPIN_ITERS,
            "normal idle poll with CoS must preserve full 256-iter spin"
        );
    }

    #[test]
    fn kick_outstanding_tx_before_idle_poll_forces_backlog_and_pending_kicks() {
        use crate::afxdp::tx::rings::ZEROCOPY_TX_BACKLOG_WAKE_THRESHOLD;
        use crate::afxdp::{TX_WAKE_MIN_INTERVAL_NS, XskBindMode};
        use std::sync::atomic::Ordering;

        let mut binding = BindingWorker::new_for_mirror_test(7, 1, 11, 0);
        binding
            .live
            .bind_mode
            .store(XskBindMode::ZeroCopy.as_u8(), Ordering::Relaxed);
        // Silence expected EBADF stderr from test fd = -1.
        binding.telemetry.dbg_sendto_err = 5;

        let t0 = 50_000_000u64;
        binding.timers.last_tx_wake_ns = t0;
        binding.timers.last_tx_completion_ns = t0;

        // 1) outstanding_tx >= 256 with tx_pending_kick_descriptors == 0 and
        // !needs_wakeup() must skip redundant zero-descriptor sendto().
        binding.tx_pipeline.outstanding_tx = ZEROCOPY_TX_BACKLOG_WAKE_THRESHOLD;
        binding.tx_pipeline.tx_pending_kick_descriptors = 0;
        let t1 = t0 + 1;
        assert!(t1 - t0 < TX_WAKE_MIN_INTERVAL_NS);
        kick_outstanding_tx_before_idle_poll(std::slice::from_mut(&mut binding), t1);
        assert_eq!(
            binding.telemetry.dbg_sendto_calls, 0,
            "pre-idle-poll backlog >= 256 with 0 pending kick descriptors and !needs_wakeup() must skip redundant sendto()"
        );

        // 2) tx_pending_kick_descriptors > 0 with outstanding_tx < 256 and
        // !needs_wakeup() must STILL force-kick TX immediately (preserving Seat 3's
        // no-sleep-with-unkicked-descriptors invariant) and clear pending descriptors
        // so a second call does not spam.
        binding.tx_pipeline.outstanding_tx = 4;
        binding.tx_pipeline.tx_pending_kick_descriptors = 4;
        let t2 = t1 + 1;
        kick_outstanding_tx_before_idle_poll(std::slice::from_mut(&mut binding), t2);
        assert_eq!(
            binding.telemetry.dbg_sendto_calls, 1,
            "pre-idle-poll with tx_pending_kick_descriptors > 0 must force-kick TX"
        );
        assert_eq!(
            binding.tx_pipeline.tx_pending_kick_descriptors, 0,
            "actual sendto() must clear tx_pending_kick_descriptors"
        );
        kick_outstanding_tx_before_idle_poll(std::slice::from_mut(&mut binding), t2 + 1);
        assert_eq!(
            binding.telemetry.dbg_sendto_calls, 1,
            "second pre-idle-poll call after descriptors cleared must not spam sendto()"
        );

        // 3) outstanding_tx == 0 must NOT kick even if pending descriptors is non-zero.
        binding.tx_pipeline.outstanding_tx = 0;
        binding.tx_pipeline.tx_pending_kick_descriptors = 2;
        kick_outstanding_tx_before_idle_poll(std::slice::from_mut(&mut binding), t2 + 2);
        assert_eq!(
            binding.telemetry.dbg_sendto_calls, 1,
            "outstanding_tx == 0 must not kick"
        );

        // 4) outstanding_tx < 256 with !needs_wakeup() and tx_pending_kick_descriptors == 0
        // must NOT kick.
        binding.tx_pipeline.outstanding_tx = ZEROCOPY_TX_BACKLOG_WAKE_THRESHOLD - 1;
        binding.tx_pipeline.tx_pending_kick_descriptors = 0;
        kick_outstanding_tx_before_idle_poll(std::slice::from_mut(&mut binding), t2 + 3);
        assert_eq!(
            binding.telemetry.dbg_sendto_calls, 1,
            "below-threshold outstanding_tx with !needs_wakeup() and 0 pending kick descriptors must not kick"
        );

        // 5) Predicate boundary checks:
        //    - pending kick descriptors > 0 kicks immediately even with !needs_wakeup()
        //    - needs_wakeup() stays UNGATED before a 1 ms poll(POLLIN, 1) sleep
        //    - tx_kick_retry_needed kicks immediately before sleeping
        //    - zero-descriptor !needs_wakeup() skips regardless of outstanding_tx backlog
        assert!(
            idle_poll_tx_kick_due(4, 1, false, false),
            "pending kick descriptors > 0 must kick immediately even with !needs_wakeup()"
        );
        assert!(
            idle_poll_tx_kick_due(256, 0, true, false),
            "needs_wakeup() must stay ungated before entering a 1 ms idle poll sleep"
        );
        assert!(
            idle_poll_tx_kick_due(1, 0, false, true),
            "pending retryable TX kick failure must retry before entering idle poll sleep"
        );
        assert!(
            !idle_poll_tx_kick_due(256, 0, false, false),
            "zero-descriptor !needs_wakeup() must not kick before idle poll regardless of backlog"
        );
        assert!(
            !idle_poll_tx_kick_due(0, 4, true, true),
            "outstanding_tx == 0 must never kick before idle poll"
        );
    }
}
