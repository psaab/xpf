// Per-worker 400 us real-work duty-cycle + per-queue TX dominance monitor for
// v8 CoS CPU-saturation discrimination (0 hot-path instructions, 0 atomics,
// 0 syscalls; writes 2-byte L1 TLS mask only on edge transitions).

use std::sync::atomic::Ordering;

use crate::afxdp::cos::token_bucket::set_worker_saturated_queue_mask;
use crate::afxdp::worker::BindingWorker;

/// Evaluation window length: 400 us (= 2 v8 epochs), short enough that
/// boundary jitter cannot ramp `bypass_sustained_streak` to 3.
pub(super) const CPU_SAT_WINDOW_NS: u64 = 400_000;
pub(super) const CPU_SAT_MAX_QUEUES: usize = 16;

/// RAII guard resetting this thread's per-queue CPU-saturation TLS mask to `0`
/// on entry and on any exit/unwind of `worker_loop`.
pub(super) struct WorkerCpuSatGuard;

impl WorkerCpuSatGuard {
    pub(super) fn enter() -> Self {
        set_worker_saturated_queue_mask(0);
        Self
    }
}

impl Drop for WorkerCpuSatGuard {
    fn drop(&mut self) {
        set_worker_saturated_queue_mask(0);
    }
}

/// Cumulative TX byte counters snapshotted across a worker's bindings once per
/// 400 us rollover. Exact queues (`queue_id < 16`) are tracked individually;
/// non-exact CoS queues and any unshaped interface TX bytes are folded into
/// `nonexact_tx_bytes`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct WorkerTxByteSnapshot {
    pub(super) nonexact_tx_bytes: u64,
    pub(super) exact_queue_tx_bytes: [u64; CPU_SAT_MAX_QUEUES],
}

pub(super) fn snapshot_worker_tx_bytes(bindings: &[BindingWorker]) -> WorkerTxByteSnapshot {
    let mut snap = WorkerTxByteSnapshot::default();
    let mut total_binding_tx: u64 = 0;
    let mut total_cos_tx: u64 = 0;
    for binding in bindings {
        total_binding_tx =
            total_binding_tx.saturating_add(binding.live.tx_bytes.load(Ordering::Relaxed));
        for root in binding.cos.cos_interfaces.values() {
            for queue in &root.queues {
                let sent = queue
                    .telemetry
                    .owner_profile
                    .drain_sent_bytes
                    .load(Ordering::Relaxed);
                total_cos_tx = total_cos_tx.saturating_add(sent);
                let qid = queue.config.queue_id as usize;
                if queue.config.exact && qid < CPU_SAT_MAX_QUEUES {
                    snap.exact_queue_tx_bytes[qid] =
                        snap.exact_queue_tx_bytes[qid].saturating_add(sent);
                } else {
                    snap.nonexact_tx_bytes = snap.nonexact_tx_bytes.saturating_add(sent);
                }
            }
        }
    }
    let unshaped_tx = total_binding_tx.saturating_sub(total_cos_tx);
    snap.nonexact_tx_bytes = snap.nonexact_tx_bytes.saturating_add(unshaped_tx);
    snap
}

/// Compute the per-queue `u16` saturation mask for a saturated worker window:
/// - `d_total == 0` -> `0`
/// - `d_nonexact * 5 >= d_total` (non-exact >= 20% of TX bytes) -> `0`
///   (if strict-priority exact left >= 20% CPU for lower-priority non-exact,
///   exact is provably not CPU-bound)
/// - bit `q` is set iff `d_exact[q] * 4 >= d_total` (exact queue `q` accounts
///   for >= 25% of this worker's TX bytes), preventing an unrelated busy queue
///   from poisoning a trickle exact queue.
pub(super) fn compute_saturated_queue_mask(
    prev: WorkerTxByteSnapshot,
    cur: WorkerTxByteSnapshot,
) -> u16 {
    let d_nonexact = cur.nonexact_tx_bytes.saturating_sub(prev.nonexact_tx_bytes);
    let mut d_exact = [0u64; CPU_SAT_MAX_QUEUES];
    let mut d_total = d_nonexact;
    for q in 0..CPU_SAT_MAX_QUEUES {
        let dq = cur.exact_queue_tx_bytes[q].saturating_sub(prev.exact_queue_tx_bytes[q]);
        d_exact[q] = dq;
        d_total = d_total.saturating_add(dq);
    }
    if d_total == 0 {
        return 0;
    }
    let total_128 = u128::from(d_total);
    if u128::from(d_nonexact) * 5 >= total_128 {
        return 0;
    }
    let mut mask = 0u16;
    for (q, &dq) in d_exact.iter().enumerate() {
        if u128::from(dq) * 4 >= total_128 {
            mask |= 1u16 << q;
        }
    }
    mask
}

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct WorkerCpuSatMonitor {
    win_wall_ns: u64,
    win_real_work_ns: u64,
    prev_tx: WorkerTxByteSnapshot,
    worker_saturated: bool,
    prev_mask: u16,
}

impl WorkerCpuSatMonitor {
    pub(super) fn new() -> Self {
        Self::default()
    }

    /// Evaluate one tick's `(wall_ns, real_work_ns)` against the 400 us window
    /// with asymmetric 90% assert / 80% hold hysteresis. Returns `None` while
    /// `< 400 us` has elapsed; returns `Some(mask)` on each window rollover.
    #[inline]
    pub(super) fn evaluate_window<F>(
        &mut self,
        wall_ns: u64,
        real_work_ns: u64,
        tx_snapshot_fn: F,
    ) -> Option<u16>
    where
        F: FnOnce() -> WorkerTxByteSnapshot,
    {
        let d_wall = wall_ns.wrapping_sub(self.win_wall_ns);
        if d_wall < CPU_SAT_WINDOW_NS {
            return None;
        }
        let d_real_work = real_work_ns.wrapping_sub(self.win_real_work_ns);
        self.win_wall_ns = wall_ns;
        self.win_real_work_ns = real_work_ns;

        let rw_10 = u128::from(d_real_work) * 10;
        let wall_128 = u128::from(d_wall);
        let worker_sat = if self.worker_saturated {
            rw_10 >= wall_128 * 8
        } else {
            rw_10 >= wall_128 * 9
        };
        self.worker_saturated = worker_sat;

        let cur_tx = tx_snapshot_fn();
        let prev_tx = self.prev_tx;
        self.prev_tx = cur_tx;

        let mask = if worker_sat {
            compute_saturated_queue_mask(prev_tx, cur_tx)
        } else {
            0
        };
        Some(mask)
    }

    /// Hot-loop entry point: zero work until 400 us elapses; writes L1 TLS
    /// only when the per-queue mask actually changes.
    #[inline]
    pub(super) fn maybe_update(
        &mut self,
        wall_ns: u64,
        real_work_ns: u64,
        bindings: &[BindingWorker],
    ) {
        if let Some(mask) =
            self.evaluate_window(wall_ns, real_work_ns, || snapshot_worker_tx_bytes(bindings))
            && mask != self.prev_mask
        {
            set_worker_saturated_queue_mask(mask);
            self.prev_mask = mask;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::afxdp::cos::token_bucket::is_worker_queue_cpu_saturated;

    fn exact_only_tx(qid: usize, bytes: u64) -> WorkerTxByteSnapshot {
        let mut snap = WorkerTxByteSnapshot::default();
        snap.exact_queue_tx_bytes[qid] = bytes;
        snap
    }

    #[test]
    fn window_below_400us_emits_none() {
        let mut mon = WorkerCpuSatMonitor::new();
        let mut called = false;
        assert_eq!(
            mon.evaluate_window(CPU_SAT_WINDOW_NS - 1, CPU_SAT_WINDOW_NS - 1, || {
                called = true;
                exact_only_tx(10, 100_000)
            }),
            None
        );
        assert!(
            !called,
            "tx_snapshot_fn must not run before the 400 us rollover"
        );
        assert_eq!(
            mon.evaluate_window(CPU_SAT_WINDOW_NS, CPU_SAT_WINDOW_NS, || {
                called = true;
                exact_only_tx(10, 100_000)
            }),
            Some(1u16 << 10)
        );
        assert!(called);
    }

    #[test]
    fn hysteresis_asserts_at_90_holds_at_80_deasserts_below_80() {
        let mut mon = WorkerCpuSatMonitor::new();
        let mut wall = 0u64;
        let mut rw = 0u64;
        let mut tx = 0u64;
        let mut step = |d_wall: u64, d_rw: u64| -> u16 {
            wall = wall.wrapping_add(d_wall);
            rw = rw.wrapping_add(d_rw);
            tx += 200_000;
            mon.evaluate_window(wall, rw, || exact_only_tx(10, tx))
                .expect("400 us window must roll over")
        };

        // 89% -> below 90% assert threshold -> 0.
        assert_eq!(step(400_000, 356_000), 0);
        // Exact 90% -> asserts saturated -> bit 10 set.
        assert_eq!(step(400_000, 360_000), 1u16 << 10);
        // 85% -> hysteresis holds saturated -> bit 10 stays set.
        assert_eq!(step(400_000, 340_000), 1u16 << 10);
        // Exact 80% -> hysteresis still holds saturated -> bit 10 stays set.
        assert_eq!(step(400_000, 320_000), 1u16 << 10);
        // 79% (< 80%) -> de-asserts -> 0.
        assert_eq!(step(400_000, 316_000), 0);
        // 85% after de-assert -> must not re-assert until >= 90%.
        assert_eq!(step(400_000, 340_000), 0);
        // 90% -> re-asserts.
        assert_eq!(step(400_000, 360_000), 1u16 << 10);
    }

    #[test]
    fn wrapping_sub_handles_u64_max_wraparound() {
        let start_wall = u64::MAX - 100_000;
        let start_rw = u64::MAX - 50_000;
        let mut mon = WorkerCpuSatMonitor {
            win_wall_ns: start_wall,
            win_real_work_ns: start_rw,
            prev_tx: WorkerTxByteSnapshot::default(),
            worker_saturated: false,
            prev_mask: 0,
        };
        // +399,999 ns (wraps past u64::MAX to 299,998) -> still < 400 us.
        let wall_short = start_wall.wrapping_add(399_999);
        let rw_short = start_rw.wrapping_add(399_999);
        assert_eq!(
            mon.evaluate_window(wall_short, rw_short, || exact_only_tx(10, 100_000)),
            None
        );
        // +400,000 ns (wraps past u64::MAX to 299,999) with 95% real work -> asserts.
        let wall_wrap = start_wall.wrapping_add(400_000);
        let rw_wrap = start_rw.wrapping_add(380_000);
        assert_eq!(
            mon.evaluate_window(wall_wrap, rw_wrap, || exact_only_tx(10, 100_000)),
            Some(1u16 << 10),
            "u64 wraparound must preserve exact 400 us window and duty-cycle ratio"
        );
    }

    #[test]
    fn cross_queue_v8under_non_contamination_and_exact_dominance() {
        let prev = WorkerTxByteSnapshot::default();

        // 1. Zero TX bytes -> mask 0.
        assert_eq!(compute_saturated_queue_mask(prev, prev), 0);

        // 2. Non-exact Q0 taking 20% of TX bytes (exact Q10 taking 80%) ->
        //    d_nonexact * 5 >= d_total -> mask 0 (V8UNDER safe!).
        let mut snap_q0_20 = WorkerTxByteSnapshot::default();
        snap_q0_20.nonexact_tx_bytes = 20_000;
        snap_q0_20.exact_queue_tx_bytes[10] = 80_000;
        assert_eq!(
            compute_saturated_queue_mask(prev, snap_q0_20),
            0,
            "non-exact >= 20% proves strict-priority exact is not CPU-bound"
        );

        // 3. Non-exact Q0 taking 19% (exact Q10 taking 81%) -> bit 10 set.
        let mut snap_q0_19 = WorkerTxByteSnapshot::default();
        snap_q0_19.nonexact_tx_bytes = 19_000;
        snap_q0_19.exact_queue_tx_bytes[10] = 81_000;
        assert_eq!(compute_saturated_queue_mask(prev, snap_q0_19), 1u16 << 10);

        // 4. Busy exact Q2 (95%) alongside trickle exact Q10 (5%) ->
        //    bit 2 == 1, bit 10 == 0 (trickle Q10 is never poisoned!).
        let mut snap_mixed_exact = WorkerTxByteSnapshot::default();
        snap_mixed_exact.exact_queue_tx_bytes[2] = 95_000;
        snap_mixed_exact.exact_queue_tx_bytes[10] = 5_000;
        let mask = compute_saturated_queue_mask(prev, snap_mixed_exact);
        assert_eq!(
            mask,
            1u16 << 2,
            "busy Q2 (95%) must set bit 2 while leaving trickle Q10 (5%) clear"
        );
        assert_ne!(mask & (1u16 << 2), 0);
        assert_eq!(mask & (1u16 << 10), 0);

        // 5. Two co-saturating exact queues (Q2 50% + Q10 50%) -> both bits set.
        let mut snap_two_exact = WorkerTxByteSnapshot::default();
        snap_two_exact.exact_queue_tx_bytes[2] = 50_000;
        snap_two_exact.exact_queue_tx_bytes[10] = 50_000;
        assert_eq!(
            compute_saturated_queue_mask(prev, snap_two_exact),
            (1u16 << 2) | (1u16 << 10)
        );
    }

    #[test]
    fn worker_cpu_sat_guard_resets_tls_on_drop() {
        {
            let _guard = WorkerCpuSatGuard::enter();
            assert!(!is_worker_queue_cpu_saturated(10));
            set_worker_saturated_queue_mask(1u16 << 10);
            assert!(is_worker_queue_cpu_saturated(10));
        }
        assert!(
            !is_worker_queue_cpu_saturated(10),
            "WorkerCpuSatGuard::drop must clear TLS mask to 0"
        );
    }
}
