// Lock-free 200 us flow-weighted epoch fair-share layer for non-exact traffic
// on `SharedCoSRootLease` (Phase 2).
//
// Invariants:
// - Exact-guarantee traffic NEVER consults this layer (`#18748` / `#19073`
//   preservation: exact classes remain unthrottled by non-exact shares).
// - Zero mutexes, zero RwLocks, zero fast-path heap allocations, zero `unsafe`.
// - Every per-worker shared atomic lives on its own 64-byte cache line
//   (`PaddedAtomicU32`, `PaddedAtomicU64`, `PackedEpochGrant`).
// - Single-flow FIFO non-exact queues publish `active_flows = 1` without
//   allocating `FlowFairState` (`#1183` preservation).

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering, fence};

use super::epoch::{
    EPOCH_DURATION_NS, FRAME_BYTES, MAX_SEQ_SPINS, PackedEpochGrant, PaddedAtomicU32,
    PaddedAtomicU64,
};
use super::lease::{SharedCoSRootLease, compute_shared_cos_lease_config, record_equal_flow_active_sample};

/// Lock-free per-worker epoch fair-share state for non-exact root traffic.
#[repr(align(64))]
pub(super) struct RootNonExactFairState {
    epoch_seq: PaddedAtomicU64,
    epoch_start_ns: AtomicU64,
    epoch_cap_bytes: AtomicU64,
    epoch_grace_expires_ns: AtomicU64,
    total_active_flows: AtomicU32,
    bypass_grace_active: AtomicBool,
    max_worker_id: usize,
    /// Live per-worker non-exact active flow count (0 when all non-exact queues
    /// on this worker are empty, 1 for single-flow FIFO without `FlowFairState`,
    /// or sum of `ff.active_flow_buckets.max(1)` across backlogged non-exact queues).
    worker_active_flows: Box<[PaddedAtomicU32]>,
    /// Per-worker granted bytes in the current epoch (packed `(tag, bytes)`).
    worker_grants: Box<[PackedEpochGrant]>,
    /// Per-worker sticky-max active flows observed in the current epoch
    /// (packed `(tag, max_flows)`), giving 1-epoch sticky-max at rotation.
    worker_epoch_max_flows: Box<[PackedEpochGrant]>,
    /// Published per-worker fair share for the current 200 us epoch.
    worker_fair_share: Box<[PaddedAtomicU64]>,
    /// Rotation-private scratch (written/read exclusively inside the odd
    /// seqlock critical section) holding per-worker sticky flow counts.
    worker_sticky_scratch: Box<[AtomicU32]>,
}

impl RootNonExactFairState {
    pub(super) fn new(max_worker_id: usize) -> Self {
        let len = max_worker_id.saturating_add(1).max(1);
        Self {
            epoch_seq: PaddedAtomicU64(AtomicU64::new(0)),
            epoch_start_ns: AtomicU64::new(0),
            epoch_cap_bytes: AtomicU64::new(0),
            epoch_grace_expires_ns: AtomicU64::new(0),
            total_active_flows: AtomicU32::new(0),
            bypass_grace_active: AtomicBool::new(false),
            max_worker_id,
            worker_active_flows: (0..len)
                .map(|_| PaddedAtomicU32(AtomicU32::new(0)))
                .collect::<Vec<_>>()
                .into_boxed_slice(),
            worker_grants: (0..len)
                .map(|_| PackedEpochGrant::new())
                .collect::<Vec<_>>()
                .into_boxed_slice(),
            worker_epoch_max_flows: (0..len)
                .map(|_| PackedEpochGrant::new())
                .collect::<Vec<_>>()
                .into_boxed_slice(),
            worker_fair_share: (0..len)
                .map(|_| PaddedAtomicU64(AtomicU64::new(0)))
                .collect::<Vec<_>>()
                .into_boxed_slice(),
            worker_sticky_scratch: (0..len)
                .map(|_| AtomicU32::new(0))
                .collect::<Vec<_>>()
                .into_boxed_slice(),
        }
    }

    #[inline]
    pub(super) fn max_worker_id(&self) -> usize {
        self.max_worker_id
    }

    #[inline]
    pub(super) fn publish_worker_active_flows(&self, worker_id: usize, active_flows: u32) {
        if let Some(slot) = self.worker_active_flows.get(worker_id) {
            slot.0.store(active_flows, Ordering::Relaxed);
        }
    }

    #[inline]
    pub(super) fn global_active_flows(&self) -> u32 {
        self.total_active_flows.load(Ordering::Relaxed)
    }

    /// Snapshot stable epoch fields via Boehm seqlock.
    #[inline]
    fn snapshot(&self, worker_id: usize) -> Option<(u64, u64, u64, u64, bool, u32, u32)> {
        for _ in 0..MAX_SEQ_SPINS {
            let s1 = self.epoch_seq.0.load(Ordering::Acquire);
            if (s1 & 1) != 0 {
                core::hint::spin_loop();
                continue;
            }
            let cap = self.epoch_cap_bytes.load(Ordering::Relaxed);
            let start = self.epoch_start_ns.load(Ordering::Relaxed);
            let grace = self.epoch_grace_expires_ns.load(Ordering::Relaxed);
            let bypass = self.bypass_grace_active.load(Ordering::Relaxed);
            let total_flows = self.total_active_flows.load(Ordering::Relaxed);
            let my_share = self
                .worker_fair_share
                .get(worker_id)
                .map(|a| a.0.load(Ordering::Relaxed))
                .unwrap_or(0);
            fence(Ordering::Acquire);
            let s2 = self.epoch_seq.0.load(Ordering::Relaxed);
            if s1 == s2 {
                let tag = (s1 >> 1) as u32;
                return Some((cap, my_share, grace, start, bypass, total_flows, tag));
            }
            core::hint::spin_loop();
        }
        None
    }

    #[inline]
    fn maybe_rotate(&self, shaping_rate_bytes: u64, now_ns: u64) {
        if shaping_rate_bytes == 0 {
            return;
        }
        let start = self.epoch_start_ns.load(Ordering::Relaxed);
        if start > 0 && now_ns.saturating_sub(start) < EPOCH_DURATION_NS {
            return;
        }
        let seq = self.epoch_seq.0.load(Ordering::Acquire);
        if (seq & 1) != 0 {
            return;
        }
        // Re-check after reading even seq to avoid double-rotating.
        let start_recheck = self.epoch_start_ns.load(Ordering::Relaxed);
        if start_recheck > 0 && now_ns.saturating_sub(start_recheck) < EPOCH_DURATION_NS {
            return;
        }
        if self
            .epoch_seq
            .0
            .compare_exchange(seq, seq + 1, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }

        let just_ended_tag = (seq >> 1) as u32;
        let new_tag = just_ended_tag.wrapping_add(1);
        let new_zero = PackedEpochGrant::pack(new_tag, 0);
        let prev_cap = self.epoch_cap_bytes.load(Ordering::Relaxed);
        let n_workers = self.worker_active_flows.len();

        let mut total_sticky: u64 = 0;
        let mut total_granted: u64 = 0;
        let mut any_underutilized = false;

        for id in 0..n_workers {
            let live = self.worker_active_flows[id].0.load(Ordering::Relaxed);
            let (old_max_tag, old_max) =
                PackedEpochGrant::unpack(self.worker_epoch_max_flows[id].0.swap(new_zero, Ordering::AcqRel));
            let (old_grant_tag, old_grant) =
                PackedEpochGrant::unpack(self.worker_grants[id].0.swap(new_zero, Ordering::AcqRel));

            let prior_max = if old_max_tag == just_ended_tag {
                old_max
            } else {
                0
            };
            let sticky = live.max(prior_max);
            self.worker_sticky_scratch[id].store(sticky, Ordering::Relaxed);
            total_sticky = total_sticky.saturating_add(u64::from(sticky));

            let granted = if old_grant_tag == just_ended_tag {
                u64::from(old_grant)
            } else {
                0
            };
            total_granted = total_granted.saturating_add(granted);
            let old_share = self.worker_fair_share[id].0.load(Ordering::Relaxed);
            if old_share > 0 && sticky > 0 && granted.saturating_mul(100) < old_share.saturating_mul(85) {
                any_underutilized = true;
            }
        }

        let raw_cap = ((shaping_rate_bytes as u128) * (EPOCH_DURATION_NS as u128)
            / 1_000_000_000u128)
            .min(u32::MAX as u128) as u64;
        let new_cap = raw_cap.max(FRAME_BYTES);
        let bypass_grace = prev_cap > 0
            && any_underutilized
            && total_granted.saturating_mul(100) < prev_cap.saturating_mul(90);

        let denom = total_sticky.max(1);
        for id in 0..n_workers {
            let sticky = u64::from(self.worker_sticky_scratch[id].load(Ordering::Relaxed));
            let share = if sticky > 0 {
                let proportional = ((new_cap as u128) * (sticky as u128) / (denom as u128)) as u64;
                proportional.max(FRAME_BYTES).min(new_cap)
            } else {
                0
            };
            self.worker_fair_share[id].0.store(share, Ordering::Relaxed);
        }

        self.epoch_cap_bytes.store(new_cap, Ordering::Relaxed);
        self.epoch_start_ns.store(now_ns, Ordering::Relaxed);
        self.epoch_grace_expires_ns
            .store(now_ns.saturating_add(EPOCH_DURATION_NS / 2), Ordering::Relaxed);
        self.total_active_flows
            .store(total_sticky.min(u32::MAX as u64) as u32, Ordering::Relaxed);
        self.bypass_grace_active
            .store(bypass_grace, Ordering::Relaxed);

        self.epoch_seq.0.store(seq + 2, Ordering::Release);
    }

    /// Reserve non-exact root fair-share bytes for `worker_id` in the current
    /// 200 us epoch.
    ///
    /// `effective_rate_bytes` allows ordinary surplus under exact demand to
    /// scale each worker's fair share proportionally to the residual rate
    /// (`root_rate - exact_demand_rate`) while non-exact guarantees and
    /// unbounded surplus pass `shaping_rate_bytes`.
    ///
    /// Returns:
    /// - `Ok((granted_cap, epoch_tag))`: worker may draw up to `granted_cap`
    ///   from `SharedCoSRootLease::acquire_per_batch` (and must refund any
    ///   unspent portion via `refund_nonexact_share`).
    /// - `Err(epoch_end_ns)`: worker exhausted its epoch fair share and should
    ///   park until `epoch_end_ns`.
    pub(super) fn reserve_nonexact_share(
        &self,
        shaping_rate_bytes: u64,
        effective_rate_bytes: u64,
        worker_id: usize,
        now_ns: u64,
        requested: u64,
        min_bytes: u64,
    ) -> Result<(u64, u32), u64> {
        if shaping_rate_bytes == 0 || requested == 0 {
            return Ok((requested, 0));
        }
        if worker_id >= self.worker_grants.len() {
            return Ok((requested, 0));
        }
        self.maybe_rotate(shaping_rate_bytes, now_ns);
        let Some((cap, my_share, grace, start, bypass, total_flows, tag)) =
            self.snapshot(worker_id)
        else {
            return Ok((requested, 0));
        };
        if cap == 0 || tag == 0 {
            return Ok((requested, 0));
        }

        let live_flows = self.worker_active_flows[worker_id]
            .0
            .load(Ordering::Relaxed)
            .max(1);
        record_equal_flow_active_sample(&self.worker_epoch_max_flows[worker_id], tag, live_flows);

        let effective_cap = if effective_rate_bytes > 0 && effective_rate_bytes < shaping_rate_bytes {
            (((cap as u128) * (effective_rate_bytes as u128)) / (shaping_rate_bytes as u128))
                .max(min_bytes as u128)
                .min(cap as u128) as u64
        } else {
            cap
        };

        let base_share = if my_share == 0 {
            if total_flows <= live_flows {
                effective_cap
            } else {
                min_bytes.max(FRAME_BYTES).min(effective_cap)
            }
        } else if effective_rate_bytes > 0 && effective_rate_bytes < shaping_rate_bytes {
            (((my_share as u128) * (effective_rate_bytes as u128)) / (shaping_rate_bytes as u128))
                .max(min_bytes as u128)
                .min(effective_cap as u128) as u64
        } else {
            my_share
        };

        let effective_limit = if now_ns >= grace && bypass {
            effective_cap
        } else {
            base_share
        };
        let wake_ns = if bypass && now_ns < grace {
            grace
        } else {
            start.saturating_add(EPOCH_DURATION_NS)
        };
        let slot = &self.worker_grants[worker_id];

        loop {
            let cur = slot.0.load(Ordering::Acquire);
            let (cur_tag, cur_granted) = PackedEpochGrant::unpack(cur);
            let used = if cur_tag == tag {
                u64::from(cur_granted)
            } else {
                0
            };
            let rem = effective_limit.saturating_sub(used);
            if rem < min_bytes {
                return Err(wake_ns);
            }
            let take = requested.min(rem).min(u32::MAX as u64 - used);
            if take < min_bytes {
                return Err(wake_ns);
            }
            let next = PackedEpochGrant::pack(tag, (used + take) as u32);
            if slot
                .0
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Ok((take, tag));
            }
        }
    }

    #[inline]
    pub(super) fn refund_nonexact_share(&self, worker_id: usize, tag: u32, bytes: u64) {
        if bytes == 0 || tag == 0 {
            return;
        }
        let Some(slot) = self.worker_grants.get(worker_id) else {
            return;
        };
        loop {
            let cur = slot.0.load(Ordering::Acquire);
            let (cur_tag, cur_granted) = PackedEpochGrant::unpack(cur);
            if cur_tag != tag || cur_granted == 0 {
                return;
            }
            let credit = bytes.min(u64::from(cur_granted)) as u32;
            let next = PackedEpochGrant::pack(tag, cur_granted - credit);
            if slot
                .0
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return;
            }
        }
    }
}

impl SharedCoSRootLease {
    /// Construct a `SharedCoSRootLease` with flow-weighted non-exact epoch
    /// fair-share sized for sparse worker IDs up to `max_worker_id`.
    pub(in crate::afxdp) fn new_with_workers(
        shaping_rate_bytes: u64,
        burst_bytes: u64,
        active_shards: usize,
        max_worker_id: usize,
    ) -> Self {
        let config =
            compute_shared_cos_lease_config(shaping_rate_bytes, burst_bytes, active_shards);
        let nonexact_fair = if shaping_rate_bytes > 0 && (active_shards >= 2 || max_worker_id >= 1)
        {
            Some(RootNonExactFairState::new(
                max_worker_id.max(active_shards.saturating_sub(1)),
            ))
        } else {
            None
        };
        Self::from_parts(config, nonexact_fair)
    }

    #[inline]
    pub(in crate::afxdp) fn matches_config_with_workers(
        &self,
        shaping_rate_bytes: u64,
        burst_bytes: u64,
        active_shards: usize,
        max_worker_id: usize,
    ) -> bool {
        if !self.matches_config(shaping_rate_bytes, burst_bytes, active_shards) {
            return false;
        }
        let expected_fair = shaping_rate_bytes > 0 && (active_shards >= 2 || max_worker_id >= 1);
        match (self.nonexact_fair.as_ref(), expected_fair) {
            (Some(fair), true) => {
                fair.max_worker_id() == max_worker_id.max(active_shards.saturating_sub(1))
            }
            (None, false) => true,
            _ => false,
        }
    }

    #[inline]
    pub(in crate::afxdp) fn publish_nonexact_active_flows(
        &self,
        worker_id: usize,
        active_flows: u32,
    ) {
        if let Some(fair) = self.nonexact_fair.as_ref() {
            fair.publish_worker_active_flows(worker_id, active_flows);
        }
    }

    #[inline]
    pub(in crate::afxdp) fn nonexact_global_active_flows(&self) -> u32 {
        self.nonexact_fair
            .as_ref()
            .map(RootNonExactFairState::global_active_flows)
            .unwrap_or(0)
    }

    #[inline]
    pub(in crate::afxdp) fn reserve_nonexact_share(
        &self,
        worker_id: usize,
        effective_rate_bytes: u64,
        now_ns: u64,
        requested: u64,
        min_bytes: u64,
    ) -> Result<(u64, u32), u64> {
        let Some(fair) = self.nonexact_fair.as_ref() else {
            return Ok((requested, 0));
        };
        fair.reserve_nonexact_share(
            self.shaping_rate_bytes(),
            effective_rate_bytes,
            worker_id,
            now_ns,
            requested,
            min_bytes,
        )
    }

    #[inline]
    pub(in crate::afxdp) fn refund_nonexact_share(&self, worker_id: usize, tag: u32, bytes: u64) {
        if let Some(fair) = self.nonexact_fair.as_ref() {
            fair.refund_nonexact_share(worker_id, tag, bytes);
        }
    }
}
