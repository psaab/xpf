//! #19419: Shared-UMEM-aware per-binding UMEM inflight and debug frame-leak
//! accounting, executed ONLY on the 1 Hz slow-path report / stall-dump tick
//! (zero hot-path instructions or atomics).
//!
//! ## Physics
//!
//! In a private-UMEM binding `b`, `b.umem.total_frames()` equals
//! `b.live.umem_total_frames` (that binding's carve-out `T_b`).
//!
//! In a shared-UMEM group `G = {b_0, ..., b_{m-1}}` (`m >= 2`, default
//! `SharedUmemMode::CrossNic` on mlx5), all members clone one `WorkerUmem`
//! (`Rc<WorkerUmemInner>`, identified by `b.umem.allocation_ptr()`) sized to
//! `T_G = sum_{b in G} T_b`. Each member stores only its own carve-out `T_b`
//! into `b.live.umem_total_frames` and owns its own `free_tx_frames`,
//! `pending_fill_frames`, and kernel fill ring (`xsk.device.pending()`).
//!
//! Previously, the 1 Hz publish subtracted each binding's own idle frames
//! `idle_b` from the GROUP-WIDE region total `T_G`, producing
//! `T_G - idle_b >= T_b` even on an idle firewall (pinning `show chassis
//! forwarding` Buffer%, `show system buffers`, and
//! `xpf_forwarding_buffer_utilization_ratio` at 100%, and flooding debug logs
//! with false `FRAME_LEAK`).
//!
//! ## Conservation law
//!
//! For every distinct `WorkerUmem` allocation group `G` on a worker:
//! - `idle_b = free_tx_b + pending_fill_b + kernel_fill_b`
//! - `group_idle_G = sum_{b in G} idle_b`
//! - `group_inflight_G = T_G.saturating_sub(group_idle_G)`
//! - Raw per-binding deficit: `d_b = T_b.saturating_sub(idle_b)`
//!
//! By conservation (`sum_{b in G} T_b = T_G`):
//! - When no idle frames migrated across members (`idle_b <= T_b` for all `b`),
//!   `sum_{b in G} d_b == group_inflight_G`, so each binding publishes
//!   `u_b = d_b` (exact per-binding fill-pool depletion, `0 <= u_b <= T_b`).
//! - When idle frames migrated between members of `G` (e.g., cross-slot
//!   fallback to `free_tx_frames` or F-149 same-region backstop), the surplus
//!   on receiving members cancels raw deficit on donors (`sum d_b > group_inflight_G`).
//!   We apportion `group_inflight_G` across members in proportion to `d_b` via
//!   largest-remainder (Hamilton) apportionment so:
//!   - `sum_{b in G} u_b == group_inflight_G` EXACTLY (no double-counting in
//!     `show system buffers` or PromQL `sum(...)`),
//!   - `0 <= u_b <= d_b <= T_b` (idle group with migration reports `0` on
//!     every member, never phantom inflight).

use super::*;

/// Maximum bindings handled on the stack without heap allocation in
/// [`publish_umem_inflight_frames`]. Workers typically own 1..=8 bindings.
const STACK_BINDING_FAST_CAP: usize = 64;

/// Per-binding UMEM inventory sample taken once per 1 Hz report tick.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct BindingUmemSample {
    /// Backing `WorkerUmem` allocation identity (`allocation_ptr() as usize`).
    pub(super) allocation_id: usize,
    /// Group-wide UMEM region frame count (`b.umem.total_frames()`).
    pub(super) region_total_frames: u32,
    /// This binding's own UMEM frame carve-out (`b.live.umem_total_frames`).
    pub(super) binding_total_frames: u32,
    /// Idle frames held by this binding (`free_tx + pending_fill + kernel_fill`).
    pub(super) idle_frames: u32,
}

/// Per-binding UMEM carve-out capacity (`live.umem_total_frames`), falling back
/// to `b.umem.total_frames()` only if the live gauge was never initialized.
#[inline]
pub(super) fn binding_umem_total_frames(b: &BindingWorker) -> u32 {
    let per_binding = b.live.umem_total_frames.load(Ordering::Relaxed);
    if per_binding != 0 {
        per_binding
    } else {
        b.umem.total_frames()
    }
}

#[inline]
fn sample_binding_umem(b: &BindingWorker) -> BindingUmemSample {
    let free_tx = b.tx_pipeline.free_tx_frames.len() as u32;
    let pending_fill = b.tx_pipeline.pending_fill_frames.len() as u32;
    let kernel_fill = b.xsk.device.pending();
    BindingUmemSample {
        allocation_id: b.umem.allocation_ptr() as usize,
        region_total_frames: b.umem.total_frames(),
        binding_total_frames: binding_umem_total_frames(b),
        idle_frames: free_tx
            .saturating_add(pending_fill)
            .saturating_add(kernel_fill),
    }
}

#[cfg(test)]
pub(super) fn apportion_largest_remainder_for_test(total: u64, weights: &[u64]) -> Vec<u64> {
    let mut out = vec![0u64; weights.len()];
    apportion_largest_remainder(total, weights, &mut out);
    out
}

/// Largest-remainder (Hamilton) integer apportionment of `total` across
/// `members` proportionally to `weights`.
///
/// Guarantees:
/// - `sum_j out[j] == total` exactly (assuming `sum_j weights[j] > 0`).
/// - When `total < sum_j weights[j]`, every entry satisfies `out[j] <= weights[j]`
///   and `weights[j] == 0 => out[j] == 0`.
/// - Deterministic tie-breaking by member position (`0..weights.len()`).
fn apportion_largest_remainder(total: u64, weights: &[u64], out: &mut [u64]) {
    debug_assert_eq!(weights.len(), out.len());
    let len = weights.len();
    if len == 0 || total == 0 {
        out.fill(0);
        return;
    }
    let weight_sum: u64 = weights.iter().copied().fold(0u64, u64::saturating_add);
    if weight_sum == 0 {
        // Equal split fallback if all weights are zero.
        let base = total / (len as u64);
        let rem = (total % (len as u64)) as usize;
        for (idx, slot) in out.iter_mut().enumerate() {
            *slot = base + u64::from(idx < rem);
        }
        return;
    }

    let mut assigned = 0u64;
    let mut rem_stack = [0u64; STACK_BINDING_FAST_CAP];
    let mut rem_heap = Vec::new();
    let remainders: &mut [u64] = if len <= STACK_BINDING_FAST_CAP {
        &mut rem_stack[..len]
    } else {
        rem_heap.resize(len, 0);
        &mut rem_heap
    };

    let denom = weight_sum as u128;
    for idx in 0..len {
        let num = (total as u128) * (weights[idx] as u128);
        let q = (num / denom) as u64;
        let r = (num % denom) as u64;
        out[idx] = q;
        remainders[idx] = r;
        assigned += q;
    }

    let mut leftover = total.saturating_sub(assigned);
    while leftover > 0 {
        let mut best_idx: Option<usize> = None;
        let mut best_rem = 0u64;
        for (idx, &r) in remainders.iter().enumerate() {
            if r > best_rem {
                best_rem = r;
                best_idx = Some(idx);
            }
        }
        let Some(idx) = best_idx else {
            break;
        };
        out[idx] = out[idx].saturating_add(1);
        remainders[idx] = 0;
        leftover -= 1;
    }
}

fn compute_group_inflight(
    samples: &[BindingUmemSample],
    members: &[usize],
    out: &mut [u32],
) {
    let first = members[0];
    let group_total = u64::from(samples[first].region_total_frames);
    if members.len() == 1 {
        let inflight = group_total.saturating_sub(u64::from(samples[first].idle_frames));
        out[first] = inflight.min(u64::from(u32::MAX)) as u32;
        return;
    }

    let group_idle: u64 = members
        .iter()
        .map(|&idx| u64::from(samples[idx].idle_frames))
        .fold(0u64, u64::saturating_add);
    let group_inflight = group_total.saturating_sub(group_idle);
    if group_inflight == 0 {
        for &idx in members {
            out[idx] = 0;
        }
        return;
    }

    let m = members.len();
    let mut deficits_stack = [0u64; STACK_BINDING_FAST_CAP];
    let mut deficits_heap = Vec::new();
    let deficits: &mut [u64] = if m <= STACK_BINDING_FAST_CAP {
        &mut deficits_stack[..m]
    } else {
        deficits_heap.resize(m, 0);
        &mut deficits_heap
    };

    let mut sum_deficit = 0u64;
    for (pos, &idx) in members.iter().enumerate() {
        let d = u64::from(samples[idx].binding_total_frames)
            .saturating_sub(u64::from(samples[idx].idle_frames));
        deficits[pos] = d;
        sum_deficit = sum_deficit.saturating_add(d);
    }

    if sum_deficit == group_inflight {
        for (pos, &idx) in members.iter().enumerate() {
            out[idx] = deficits[pos].min(u64::from(u32::MAX)) as u32;
        }
        return;
    }

    let mut shares_stack = [0u64; STACK_BINDING_FAST_CAP];
    let mut shares_heap = Vec::new();
    let shares: &mut [u64] = if m <= STACK_BINDING_FAST_CAP {
        &mut shares_stack[..m]
    } else {
        shares_heap.resize(m, 0);
        &mut shares_heap
    };

    if sum_deficit > group_inflight {
        // Frame migration created idle surplus on some member(s) that offsets
        // raw deficits on others. Apportion the true group inflight across
        // deficit-holding members so sum(out) == group_inflight and out_i <= d_i.
        apportion_largest_remainder(group_inflight, deficits, shares);
        for (pos, &idx) in members.iter().enumerate() {
            out[idx] = shares[pos].min(u64::from(u32::MAX)) as u32;
        }
    } else {
        // Defensive case: backing region exceeds sum of member carve-outs.
        // Assign each member's own deficit plus a share of the excess so
        // sum(out) == group_inflight. Weight excess by remaining per-binding
        // headroom (T_b - d_b) whenever excess <= sum(T_b - d_b) so u_b <= T_b
        // holds for every member; fall back to T_b (or equal split if all 0)
        // only when pigeonhole forces overflow.
        let excess = group_inflight - sum_deficit;
        let mut weights_stack = [0u64; STACK_BINDING_FAST_CAP];
        let mut weights_heap = Vec::new();
        let weights: &mut [u64] = if m <= STACK_BINDING_FAST_CAP {
            &mut weights_stack[..m]
        } else {
            weights_heap.resize(m, 0);
            &mut weights_heap
        };
        let mut sum_headroom = 0u64;
        for (pos, &idx) in members.iter().enumerate() {
            let headroom = u64::from(samples[idx].binding_total_frames).saturating_sub(deficits[pos]);
            weights[pos] = headroom;
            sum_headroom = sum_headroom.saturating_add(headroom);
        }
        if excess > sum_headroom {
            for (pos, &idx) in members.iter().enumerate() {
                weights[pos] = u64::from(samples[idx].binding_total_frames);
            }
        }
        apportion_largest_remainder(excess, weights, shares);
        for (pos, &idx) in members.iter().enumerate() {
            out[idx] = deficits[pos]
                .saturating_add(shares[pos])
                .min(u64::from(u32::MAX)) as u32;
        }
    }
}

/// Compute per-binding `umem_inflight_frames` into `out` across private and
/// shared-UMEM groups. Pure and zero-allocation for `samples.len() <= 64`.
pub(super) fn compute_umem_inflight_frames_into(samples: &[BindingUmemSample], out: &mut [u32]) {
    assert_eq!(samples.len(), out.len());
    let n = samples.len();
    let mut members_stack = [0usize; STACK_BINDING_FAST_CAP];
    let mut members_heap = Vec::new();

    for first in 0..n {
        let alloc_id = samples[first].allocation_id;
        // Skip allocations already processed via an earlier representative.
        if samples[..first].iter().any(|s| s.allocation_id == alloc_id) {
            continue;
        }
        if n <= STACK_BINDING_FAST_CAP {
            let mut count = 0usize;
            for (idx, sample) in samples.iter().enumerate().skip(first) {
                if sample.allocation_id == alloc_id {
                    members_stack[count] = idx;
                    count += 1;
                }
            }
            compute_group_inflight(samples, &members_stack[..count], out);
        } else {
            members_heap.clear();
            for (idx, sample) in samples.iter().enumerate().skip(first) {
                if sample.allocation_id == alloc_id {
                    members_heap.push(idx);
                }
            }
            compute_group_inflight(samples, &members_heap, out);
        }
    }
}

#[cfg(test)]
pub(super) fn compute_umem_inflight_frames(samples: &[BindingUmemSample]) -> Vec<u32> {
    let mut out = vec![0u32; samples.len()];
    compute_umem_inflight_frames_into(samples, &mut out);
    out
}

/// Publish `umem_inflight_frames` for every binding on this worker on the 1 Hz
/// report tick, accounting for shared-UMEM groups without double-counting or
/// subtracting a single binding's idle frames from a group-wide region total.
///
/// Marked `#[cold] #[inline(never)]` so LLVM never hoists its ~1.8 KiB stack
/// fast-path arrays into `worker_loop`'s hot frame.
#[cold]
#[inline(never)]
pub(super) fn publish_umem_inflight_frames(bindings: &[BindingWorker]) {
    let n = bindings.len();
    if n == 0 {
        return;
    }
    if n <= STACK_BINDING_FAST_CAP {
        let mut samples = [BindingUmemSample {
            allocation_id: 0,
            region_total_frames: 0,
            binding_total_frames: 0,
            idle_frames: 0,
        }; STACK_BINDING_FAST_CAP];
        let mut inflight = [0u32; STACK_BINDING_FAST_CAP];
        for (i, b) in bindings.iter().enumerate() {
            samples[i] = sample_binding_umem(b);
        }
        compute_umem_inflight_frames_into(&samples[..n], &mut inflight[..n]);
        for (i, b) in bindings.iter().enumerate() {
            b.live
                .umem_inflight_frames
                .store(inflight[i], Ordering::Relaxed);
        }
    } else {
        let samples: Vec<BindingUmemSample> = bindings.iter().map(sample_binding_umem).collect();
        let mut inflight = vec![0u32; n];
        compute_umem_inflight_frames_into(&samples, &mut inflight);
        for (i, b) in bindings.iter().enumerate() {
            b.live
                .umem_inflight_frames
                .store(inflight[i], Ordering::Relaxed);
        }
    }
}

/// Per-binding frame-accounting snapshot for `debug-log` summary / stall dumps.
#[cfg(any(feature = "debug-log", test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct BindingDebugFrameSample {
    pub(super) allocation_id: usize,
    pub(super) region_total_frames: u32,
    pub(super) binding_total_frames: u32,
    pub(super) fill_pending: u32,
    pub(super) rx_avail: u32,
    pub(super) accounted_frames: u32,
}

/// Shared-UMEM-aware debug/stall frame-accounting verdict for one binding.
///
/// Carries the single pre-syscall snapshot of `fill_pending`, `rx_avail`, and
/// `binding_accounted` so callers format `fring=`, `rxring=`, `total=`,
/// `umem_grp=`, and `FRAME_LEAK:` from mutually consistent readings without
/// re-reading kernel ring pointers after `statistics_v2()` / `getsockopt()`.
#[cfg(any(feature = "debug-log", test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct BindingDebugFrameVerdict {
    /// Snapshot of `xsk.device.pending()` captured once before any syscalls.
    pub(super) fill_pending: u32,
    /// Snapshot of `xsk.rx.available_relaxed()` captured once before any syscalls.
    pub(super) rx_avail: u32,
    /// Accounted frames on this binding computed from the same snapshot.
    pub(super) binding_accounted: u32,
    /// This binding's own carve-out frame count (`live.umem_total_frames`).
    pub(super) binding_expected: u32,
    /// Number of bindings sharing this UMEM allocation (`1` = private UMEM).
    pub(super) group_members: usize,
    /// Sum of `binding_accounted` across all bindings sharing this UMEM.
    pub(super) group_accounted: u64,
    /// Region total frames (`b.umem.total_frames()`).
    pub(super) group_expected: u64,
    /// Signed frame-leak delta across the UMEM allocation (`group_expected - group_accounted`).
    /// Zero when all frames in a private or shared UMEM are accounted for, even
    /// while cross-NIC zero-copy frames are in flight on a peer binding.
    pub(super) group_leak: i64,
}

/// Sample ring occupancy and count all UMEM frames currently accounted for on
/// binding `b` in one pass.
///
/// `in_flight_prepared_recycles` is a subset of `outstanding_tx` (both are
/// bumped at prepared TX commit and decremented at completion reap), so we take
/// `outstanding_tx.max(inflight_recycles)` instead of adding them and
/// double-counting in-flight prepared TX frames.
#[cfg(any(feature = "debug-log", test))]
fn sample_binding_debug_frames(b: &BindingWorker) -> BindingDebugFrameSample {
    let fill_pending = b.xsk.device.pending();
    let rx_avail = b.xsk.rx.available_relaxed();
    let inflight_recycles = b.tx_pipeline.in_flight_prepared_recycles.len() as u32;
    let in_flight_tx = b.tx_pipeline.outstanding_tx.max(inflight_recycles);
    let scratch_recycle_len = b.scratch.scratch_recycle.len() as u32;
    let ptx_prepared = b.tx_pipeline.pending_tx_prepared.len() as u32;
    let pending_neigh = b.pending_neigh.len() as u32;
    let view_held = b.view_held.len() as u32;
    let accounted_frames = (b.tx_pipeline.pending_fill_frames.len() as u32)
        .saturating_add(fill_pending)
        .saturating_add(rx_avail)
        .saturating_add(b.tx_pipeline.free_tx_frames.len() as u32)
        .saturating_add(in_flight_tx)
        .saturating_add(scratch_recycle_len)
        .saturating_add(ptx_prepared)
        .saturating_add(pending_neigh)
        .saturating_add(view_held);
    BindingDebugFrameSample {
        allocation_id: b.umem.allocation_ptr() as usize,
        region_total_frames: b.umem.total_frames(),
        binding_total_frames: binding_umem_total_frames(b),
        fill_pending,
        rx_avail,
        accounted_frames,
    }
}

#[cfg(any(feature = "debug-log", test))]
pub(super) fn compute_debug_frame_verdicts(
    samples: &[BindingDebugFrameSample],
) -> Vec<BindingDebugFrameVerdict> {
    samples
        .iter()
        .map(|sample| {
            let mut group_members = 0usize;
            let mut group_accounted = 0u64;
            for other in samples {
                if other.allocation_id == sample.allocation_id {
                    group_members += 1;
                    group_accounted =
                        group_accounted.saturating_add(u64::from(other.accounted_frames));
                }
            }
            let binding_expected = if sample.binding_total_frames != 0 {
                sample.binding_total_frames
            } else {
                sample.region_total_frames
            };
            let group_expected = u64::from(sample.region_total_frames);
            let group_leak = group_expected as i64 - group_accounted as i64;
            BindingDebugFrameVerdict {
                fill_pending: sample.fill_pending,
                rx_avail: sample.rx_avail,
                binding_accounted: sample.accounted_frames,
                binding_expected,
                group_members,
                group_accounted,
                group_expected,
                group_leak,
            }
        })
        .collect()
}

#[cfg(any(feature = "debug-log", test))]
pub(super) fn debug_frame_verdicts_for_bindings(
    bindings: &[BindingWorker],
) -> Vec<BindingDebugFrameVerdict> {
    let samples: Vec<BindingDebugFrameSample> = bindings
        .iter()
        .map(sample_binding_debug_frames)
        .collect();
    compute_debug_frame_verdicts(&samples)
}
