// Per-worker 400 us real-work duty-cycle + per-(interface, queue) TX dominance
// monitor for v8 CoS CPU-saturation discrimination (0 hot-path instructions,
// 0 atomics, 0 syscalls; writes 36-byte L1 TLS set only on edge transitions).
//
// #20223: exact-queue TX dominance is keyed by `(egress_ifindex, queue_id)` so
// a busy class on interface A never poisons a same-numbered trickle class on
// interface B and blocks v8 surplus redistribution.

use std::sync::atomic::Ordering;

use crate::afxdp::cos::token_bucket::{SaturatedQueueSet, set_worker_saturated_queues};
use crate::afxdp::worker::BindingWorker;

/// Evaluation window length: 400 us (= 2 v8 epochs), short enough that
/// boundary jitter cannot ramp `bypass_sustained_streak` to 3.
pub(super) const CPU_SAT_WINDOW_NS: u64 = 400_000;

/// RAII guard resetting this thread's per-(interface, queue) CPU-saturation
/// TLS set to empty on entry and on any exit/unwind of `worker_loop`.
pub(super) struct WorkerCpuSatGuard;

impl WorkerCpuSatGuard {
    pub(super) fn enter() -> Self {
        set_worker_saturated_queues(SaturatedQueueSet::EMPTY);
        Self
    }
}

impl Drop for WorkerCpuSatGuard {
    fn drop(&mut self) {
        set_worker_saturated_queues(SaturatedQueueSet::EMPTY);
    }
}

/// Cumulative TX byte counters snapshotted across a worker's bindings once per
/// 400 us rollover. Exact queues are tracked individually by
/// `(egress_ifindex, queue_id)`; non-exact CoS queues and any unshaped
/// interface TX bytes are folded into `nonexact_tx_bytes`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct WorkerTxByteSnapshot {
    pub(super) nonexact_tx_bytes: u64,
    /// Sorted by `(egress_ifindex, queue_id)` for O(N) allocation-free diff.
    pub(super) exact_queues: Vec<((i32, u8), u64)>,
}

impl WorkerTxByteSnapshot {
    fn clear(&mut self) {
        self.nonexact_tx_bytes = 0;
        self.exact_queues.clear();
    }

    fn add_exact(&mut self, ifindex: i32, queue_id: u8, bytes: u64) {
        let key = (ifindex, queue_id);
        for (existing_key, existing_bytes) in &mut self.exact_queues {
            if *existing_key == key {
                *existing_bytes = existing_bytes.saturating_add(bytes);
                return;
            }
        }
        self.exact_queues.push((key, bytes));
    }

    fn exact_bytes(&self, key: (i32, u8)) -> u64 {
        for &(existing_key, bytes) in &self.exact_queues {
            if existing_key == key {
                return bytes;
            }
        }
        0
    }
}

pub(super) fn snapshot_worker_tx_bytes_into(
    bindings: &[BindingWorker],
    snap: &mut WorkerTxByteSnapshot,
) {
    snap.clear();
    let mut total_binding_tx: u64 = 0;
    let mut total_cos_tx: u64 = 0;
    for binding in bindings {
        total_binding_tx =
            total_binding_tx.saturating_add(binding.live.tx_bytes.load(Ordering::Relaxed));
        for (&egress_ifindex, root) in &binding.cos.cos_interfaces {
            for queue in &root.queues {
                let sent = queue
                    .telemetry
                    .owner_profile
                    .drain_sent_bytes
                    .load(Ordering::Relaxed);
                total_cos_tx = total_cos_tx.saturating_add(sent);
                if queue.config.exact {
                    snap.add_exact(egress_ifindex, queue.config.queue_id, sent);
                } else {
                    snap.nonexact_tx_bytes = snap.nonexact_tx_bytes.saturating_add(sent);
                }
            }
        }
    }
    let unshaped_tx = total_binding_tx.saturating_sub(total_cos_tx);
    snap.nonexact_tx_bytes = snap.nonexact_tx_bytes.saturating_add(unshaped_tx);
}

/// Compute the per-`(egress_ifindex, queue_id)` saturation set for a saturated
/// worker window:
/// - `d_total == 0` -> empty
/// - `d_nonexact * 5 >= d_total` (non-exact >= 20% of TX bytes) -> empty
///   (if strict-priority exact left >= 20% CPU for lower-priority non-exact,
///   exact is provably not CPU-bound)
/// - `(ifindex, q)` is included iff `d_exact[(ifindex, q)] * 4 >= d_total`
///   (accounts for >= 25% of this worker's TX bytes; at most 4 entries),
///   preventing an unrelated busy queue — even with the SAME `queue_id` on
///   another interface (#20223) — from poisoning a trickle exact queue.
pub(super) fn compute_saturated_queues(
    prev: &WorkerTxByteSnapshot,
    cur: &WorkerTxByteSnapshot,
) -> SaturatedQueueSet {
    let d_nonexact = cur.nonexact_tx_bytes.saturating_sub(prev.nonexact_tx_bytes);
    let mut d_total = d_nonexact;
    for &(key, cur_bytes) in &cur.exact_queues {
        let dq = cur_bytes.saturating_sub(prev.exact_bytes(key));
        d_total = d_total.saturating_add(dq);
    }
    if d_total == 0 {
        return SaturatedQueueSet::EMPTY;
    }
    let total_128 = u128::from(d_total);
    if u128::from(d_nonexact) * 5 >= total_128 {
        return SaturatedQueueSet::EMPTY;
    }
    let mut set = SaturatedQueueSet::EMPTY;
    for &(key, cur_bytes) in &cur.exact_queues {
        let dq = cur_bytes.saturating_sub(prev.exact_bytes(key));
        if u128::from(dq) * 4 >= total_128 {
            set.push(key.0, key.1);
        }
    }
    set
}

#[derive(Clone, Debug, Default)]
pub(super) struct WorkerCpuSatMonitor {
    win_wall_ns: u64,
    win_real_work_ns: u64,
    prev_tx: WorkerTxByteSnapshot,
    cur_tx: WorkerTxByteSnapshot,
    worker_saturated: bool,
    prev_set: SaturatedQueueSet,
}

impl WorkerCpuSatMonitor {
    pub(super) fn new() -> Self {
        Self::default()
    }

    /// Evaluate one tick's `(wall_ns, real_work_ns)` against the 400 us window
    /// with asymmetric 90% assert / 80% hold hysteresis. Returns `None` while
    /// `< 400 us` has elapsed; returns `Some(set)` on each window rollover.
    #[inline]
    pub(super) fn evaluate_window<F>(
        &mut self,
        wall_ns: u64,
        real_work_ns: u64,
        tx_snapshot_fn: F,
    ) -> Option<SaturatedQueueSet>
    where
        F: FnOnce(&mut WorkerTxByteSnapshot),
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

        tx_snapshot_fn(&mut self.cur_tx);
        let set = if worker_sat {
            compute_saturated_queues(&self.prev_tx, &self.cur_tx)
        } else {
            SaturatedQueueSet::EMPTY
        };
        std::mem::swap(&mut self.prev_tx, &mut self.cur_tx);
        Some(set)
    }

    /// Hot-loop entry point: zero work until 400 us elapses; writes L1 TLS
    /// only when the per-(interface, queue) saturation set actually changes.
    #[inline]
    pub(super) fn maybe_update(
        &mut self,
        wall_ns: u64,
        real_work_ns: u64,
        bindings: &[BindingWorker],
    ) {
        if let Some(set) = self.evaluate_window(wall_ns, real_work_ns, |snap| {
            snapshot_worker_tx_bytes_into(bindings, snap);
        }) && set != self.prev_set
        {
            set_worker_saturated_queues(set);
            self.prev_set = set;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::afxdp::cos::token_bucket::is_worker_iface_queue_cpu_saturated;

    const IF_A: i32 = 101;
    const IF_B: i32 = 202;

    fn set_of(keys: &[(i32, u8)]) -> SaturatedQueueSet {
        let mut s = SaturatedQueueSet::EMPTY;
        for &(ifindex, qid) in keys {
            s.push(ifindex, qid);
        }
        s
    }

    fn fill_exact_only(snap: &mut WorkerTxByteSnapshot, ifindex: i32, qid: u8, bytes: u64) {
        snap.clear();
        snap.add_exact(ifindex, qid, bytes);
    }

    #[test]
    fn window_below_400us_emits_none() {
        let mut mon = WorkerCpuSatMonitor::new();
        let mut called = false;
        assert_eq!(
            mon.evaluate_window(CPU_SAT_WINDOW_NS - 1, CPU_SAT_WINDOW_NS - 1, |snap| {
                called = true;
                fill_exact_only(snap, IF_A, 10, 100_000);
            }),
            None
        );
        assert!(
            !called,
            "tx_snapshot_fn must not run before the 400 us rollover"
        );
        assert_eq!(
            mon.evaluate_window(CPU_SAT_WINDOW_NS, CPU_SAT_WINDOW_NS, |snap| {
                called = true;
                fill_exact_only(snap, IF_A, 10, 100_000);
            }),
            Some(set_of(&[(IF_A, 10)]))
        );
        assert!(called);
    }

    #[test]
    fn hysteresis_asserts_at_90_holds_at_80_deasserts_below_80() {
        let mut mon = WorkerCpuSatMonitor::new();
        let mut wall = 0u64;
        let mut rw = 0u64;
        let mut tx = 0u64;
        let mut step = |d_wall: u64, d_rw: u64| -> SaturatedQueueSet {
            wall = wall.wrapping_add(d_wall);
            rw = rw.wrapping_add(d_rw);
            tx += 200_000;
            mon.evaluate_window(wall, rw, |snap| fill_exact_only(snap, IF_A, 10, tx))
                .expect("400 us window must roll over")
        };

        assert_eq!(step(400_000, 356_000), SaturatedQueueSet::EMPTY);
        assert_eq!(step(400_000, 360_000), set_of(&[(IF_A, 10)]));
        assert_eq!(step(400_000, 340_000), set_of(&[(IF_A, 10)]));
        assert_eq!(step(400_000, 320_000), set_of(&[(IF_A, 10)]));
        assert_eq!(step(400_000, 316_000), SaturatedQueueSet::EMPTY);
        assert_eq!(step(400_000, 340_000), SaturatedQueueSet::EMPTY);
        assert_eq!(step(400_000, 360_000), set_of(&[(IF_A, 10)]));
    }

    #[test]
    fn wrapping_sub_handles_u64_max_wraparound() {
        let start_wall = u64::MAX - 100_000;
        let start_rw = u64::MAX - 50_000;
        let mut mon = WorkerCpuSatMonitor {
            win_wall_ns: start_wall,
            win_real_work_ns: start_rw,
            prev_tx: WorkerTxByteSnapshot::default(),
            cur_tx: WorkerTxByteSnapshot::default(),
            worker_saturated: false,
            prev_set: SaturatedQueueSet::EMPTY,
        };
        let wall_short = start_wall.wrapping_add(399_999);
        let rw_short = start_rw.wrapping_add(399_999);
        assert_eq!(
            mon.evaluate_window(wall_short, rw_short, |snap| {
                fill_exact_only(snap, IF_A, 10, 100_000)
            }),
            None
        );
        let wall_wrap = start_wall.wrapping_add(400_000);
        let rw_wrap = start_rw.wrapping_add(380_000);
        assert_eq!(
            mon.evaluate_window(wall_wrap, rw_wrap, |snap| {
                fill_exact_only(snap, IF_A, 10, 100_000)
            }),
            Some(set_of(&[(IF_A, 10)])),
            "u64 wraparound must preserve exact 400 us window and duty-cycle ratio"
        );
    }

    #[test]
    fn cross_queue_and_cross_interface_non_contamination_20223() {
        let prev = WorkerTxByteSnapshot::default();

        // 1. Zero TX bytes -> empty.
        assert!(compute_saturated_queues(&prev, &prev).is_empty());

        // 2. Non-exact Q0 taking 20% of TX bytes (exact Q10 taking 80%) -> empty.
        let mut snap_q0_20 = WorkerTxByteSnapshot::default();
        snap_q0_20.nonexact_tx_bytes = 20_000;
        snap_q0_20.add_exact(IF_A, 10, 80_000);
        assert!(
            compute_saturated_queues(&prev, &snap_q0_20).is_empty(),
            "non-exact >= 20% proves strict-priority exact is not CPU-bound"
        );

        // 3. Non-exact Q0 taking 19% (exact Q10 taking 81%) -> (IF_A, 10) set.
        let mut snap_q0_19 = WorkerTxByteSnapshot::default();
        snap_q0_19.nonexact_tx_bytes = 19_000;
        snap_q0_19.add_exact(IF_A, 10, 81_000);
        assert_eq!(
            compute_saturated_queues(&prev, &snap_q0_19),
            set_of(&[(IF_A, 10)])
        );

        // 4. Busy exact Q2 (95%) alongside trickle exact Q10 (5%) on same interface.
        let mut snap_mixed_exact = WorkerTxByteSnapshot::default();
        snap_mixed_exact.add_exact(IF_A, 2, 95_000);
        snap_mixed_exact.add_exact(IF_A, 10, 5_000);
        let set = compute_saturated_queues(&prev, &snap_mixed_exact);
        assert!(set.contains(IF_A, 2));
        assert!(!set.contains(IF_A, 10));

        // 5. #20223: Busy exact Q10 on interface A (95%) alongside trickle exact Q10
        //    (SAME queue_id!) on interface B (5%) -> ONLY (IF_A, 10) is marked
        //    saturated; (IF_B, 10) MUST remain clear!
        let mut snap_cross_iface = WorkerTxByteSnapshot::default();
        snap_cross_iface.add_exact(IF_A, 10, 95_000);
        snap_cross_iface.add_exact(IF_B, 10, 5_000);
        let cross_set = compute_saturated_queues(&prev, &snap_cross_iface);
        assert!(
            cross_set.contains(IF_A, 10),
            "busy Q10 on interface A must be marked CPU-saturated"
        );
        assert!(
            !cross_set.contains(IF_B, 10),
            "#20223: busy Q10 on interface A must NOT poison same-numbered trickle Q10 on interface B"
        );

        // 6. Co-saturating same queue_id on BOTH interfaces (50% each) -> both marked.
        let mut snap_both_ifaces = WorkerTxByteSnapshot::default();
        snap_both_ifaces.add_exact(IF_A, 10, 50_000);
        snap_both_ifaces.add_exact(IF_B, 10, 50_000);
        let both = compute_saturated_queues(&prev, &snap_both_ifaces);
        assert!(both.contains(IF_A, 10));
        assert!(both.contains(IF_B, 10));
    }

    #[test]
    fn worker_cpu_sat_guard_resets_tls_on_drop() {
        {
            let _guard = WorkerCpuSatGuard::enter();
            assert!(!is_worker_iface_queue_cpu_saturated(IF_A, 10));
            set_worker_saturated_queues(set_of(&[(IF_A, 10)]));
            assert!(is_worker_iface_queue_cpu_saturated(IF_A, 10));
            assert!(!is_worker_iface_queue_cpu_saturated(IF_B, 10));
        }
        assert!(
            !is_worker_iface_queue_cpu_saturated(IF_A, 10),
            "WorkerCpuSatGuard::drop must clear TLS set to empty"
        );
    }
}
