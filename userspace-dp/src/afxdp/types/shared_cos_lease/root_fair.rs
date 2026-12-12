// Lock-free 200 us flow-weighted epoch fair-share layer for non-exact traffic
// on `SharedCoSRootLease` (Phase 2 + Fold Cycle 1).
//
// Invariants:
// - Exact-guarantee traffic NEVER consults this layer (`#18748` / `#19073`
//   preservation: exact classes remain unthrottled by non-exact shares).
// - Zero mutexes, zero RwLocks, zero fast-path heap allocations, zero `unsafe`.
// - Every per-worker shared atomic lives on its own 64-byte cache line
//   (`PaddedAtomicU32`, `PaddedAtomicU64`, `PackedEpochGrant`).
// - Single-flow FIFO non-exact queues publish `active_flows = 1` without
//   allocating `FlowFairState` (`#1183` preservation).
// - Boehm seqlock fencing mirrors `rotate_epoch_v8.rs`: Release fence
//   immediately after winning EVEN->ODD CAS, Release store on ODD->EVEN close,
//   Acquire fence in reader snapshot; `reserve_nonexact_share` never rewinds
//   `worker_grants` backwards across a concurrent rotation.

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering, fence};

use super::epoch::{
    EPOCH_DURATION_NS, FRAME_BYTES, MAX_SEQ_SPINS, PackedEpochGrant, PaddedAtomicU32,
    PaddedAtomicU64,
};
use super::lease::{
    SharedCoSRootLease, compute_shared_cos_lease_config, record_equal_flow_active_sample,
};

/// Bounded rotation lag window (8 epochs = 1.6 ms) and stall cold-resume
/// cutoff (51.2 ms), matching v8's 3-regime rotation carry model so 50 us
/// wheel-aligned wakeups do not evaporate 20% of non-exact throughput.
const ROOT_FAIR_LAG_EPOCHS: u64 = 8;
const ROOT_FAIR_LAG_WINDOW_NS: u64 = EPOCH_DURATION_NS * ROOT_FAIR_LAG_EPOCHS;
const ROOT_FAIR_STALL_WINDOW_NS: u64 = 51_200_000;
const ROOT_FAIR_BYPASS_DECAY_ROTATIONS: u32 = 2;
const ROOT_FAIR_BYPASS_SUSTAINED_STREAK: u32 = 3;
const ROOT_FAIR_TRANSIENT_RESIDUAL_RETRY_NS: u64 = 2_000;
const ROOT_FAIR_ROTATE_RETRIES: usize = 4;
const MAX_ROLLBACK_RETRIES: usize = 16;

/// Denial reason from `reserve_nonexact_share`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::afxdp) struct NonExactShareDenied {
    pub(in crate::afxdp) wake_ns: u64,
    /// True when the worker only hit a transient residual-scaled cap while
    /// still below its full-rate share (should yield sub-tick rather than
    /// parking for a full 50-200 us epoch if exact bursts empty).
    pub(in crate::afxdp) transient_residual: bool,
}

/// Lock-free per-worker epoch fair-share state for non-exact root traffic.
#[repr(align(64))]
pub(super) struct RootNonExactFairState {
    epoch_seq: PaddedAtomicU64,
    epoch_start_ns: AtomicU64,
    pub(super) epoch_cap_bytes: AtomicU64,
    /// Highest effective non-exact cap observed by any worker in the current
    /// epoch (equals the residual cap under sustained exact saturation, or full
    /// cap when exact is idle/intermittent). Isolated on its own 64-byte cache
    /// line so hot-path `fetch_max` writes never false-share with read-mostly
    /// seqlock snapshot fields.
    epoch_effective_cap_seen: PaddedAtomicU64,
    /// Rotation-private bounded carry reservoir (written/read exclusively inside
    /// the odd seqlock section).
    nonexact_carry_bytes: AtomicU64,
    epoch_grace_expires_ns: AtomicU64,
    total_active_flows: AtomicU32,
    bypass_grace_rotations_remaining: AtomicU32,
    bypass_sustained_streak: AtomicU32,
    bypass_grace_active: AtomicBool,
    /// Stranded non-exact bytes budget (`sum(eff_share - granted)` across
    /// under-utilized peers) available during an armed bypass rotation.
    epoch_bypass_surplus_budget: AtomicU64,
    /// Fair per-claiming-worker excess cap above `base_share` during armed
    /// bypass (`surplus_budget / claiming_workers`).
    epoch_bypass_worker_excess_cap: AtomicU64,
    /// Tag-checked `(tag, used_bytes)` consumed above `base_share` from
    /// `epoch_bypass_surplus_budget` in the current epoch.
    pub(super) epoch_bypass_surplus_used: PackedEpochGrant,
    max_worker_id: usize,
    /// Live per-worker non-exact active flow count (0 when all non-exact queues
    /// on this worker are empty, 1 for single-flow FIFO without `FlowFairState`,
    /// or sum of `ff.active_flow_buckets.max(1)` across backlogged non-exact queues).
    worker_active_flows: Box<[PaddedAtomicU32]>,
    /// Per-worker granted bytes in the current epoch (packed `(tag, bytes)`).
    worker_grants: Box<[PackedEpochGrant]>,
    /// Per-worker bypass surplus bytes granted above `base_share` in the
    /// current epoch (packed `(tag, bytes)`), enabling exact LIFO refund of
    /// `epoch_bypass_surplus_used` even on batch-end `return_unspent_batch_root_credit`.
    worker_surplus_grants: Box<[PackedEpochGrant]>,
    /// Per-worker sticky-max active flows observed in the current epoch
    /// (packed `(tag, max_flows)`), giving 1-epoch sticky-max at rotation.
    worker_epoch_max_flows: Box<[PackedEpochGrant]>,
    /// Per-worker starvation signal (`ShareExhausted` hit) in the current epoch.
    worker_starvation_events: Box<[PackedEpochGrant]>,
    /// Per-worker demand signal (worker attempted `reserve_nonexact_share`) in
    /// the current epoch.
    worker_demand_events: Box<[PackedEpochGrant]>,
    /// Published per-worker fair share for the current 200 us epoch.
    pub(super) worker_fair_share: Box<[PaddedAtomicU64]>,
    /// Rotation-private scratch (written/read exclusively inside the odd
    /// seqlock critical section).
    worker_sticky_scratch: Box<[AtomicU32]>,
    worker_prev_grants_scratch: Box<[AtomicU64]>,
    worker_demanded_scratch: Box<[AtomicBool]>,
    worker_signaled_scratch: Box<[AtomicBool]>,
}

impl RootNonExactFairState {
    pub(super) fn new(max_worker_id: usize) -> Self {
        let len = max_worker_id.saturating_add(1).max(1);
        let mk_pg = || (0..len).map(|_| PackedEpochGrant::new()).collect::<Vec<_>>().into_boxed_slice();
        Self {
            epoch_seq: PaddedAtomicU64(AtomicU64::new(0)),
            epoch_start_ns: AtomicU64::new(0),
            epoch_cap_bytes: AtomicU64::new(0),
            epoch_effective_cap_seen: PaddedAtomicU64(AtomicU64::new(0)),
            nonexact_carry_bytes: AtomicU64::new(0),
            epoch_grace_expires_ns: AtomicU64::new(0),
            total_active_flows: AtomicU32::new(0),
            bypass_grace_rotations_remaining: AtomicU32::new(0),
            bypass_sustained_streak: AtomicU32::new(0),
            bypass_grace_active: AtomicBool::new(false),
            epoch_bypass_surplus_budget: AtomicU64::new(0),
            epoch_bypass_worker_excess_cap: AtomicU64::new(0),
            epoch_bypass_surplus_used: PackedEpochGrant::new(),
            max_worker_id,
            worker_active_flows: (0..len).map(|_| PaddedAtomicU32(AtomicU32::new(0))).collect::<Vec<_>>().into_boxed_slice(),
            worker_grants: mk_pg(),
            worker_surplus_grants: mk_pg(),
            worker_epoch_max_flows: mk_pg(),
            worker_starvation_events: mk_pg(),
            worker_demand_events: mk_pg(),
            worker_fair_share: (0..len).map(|_| PaddedAtomicU64(AtomicU64::new(0))).collect::<Vec<_>>().into_boxed_slice(),
            worker_sticky_scratch: (0..len).map(|_| AtomicU32::new(0)).collect::<Vec<_>>().into_boxed_slice(),
            worker_prev_grants_scratch: (0..len).map(|_| AtomicU64::new(0)).collect::<Vec<_>>().into_boxed_slice(),
            worker_demanded_scratch: (0..len).map(|_| AtomicBool::new(false)).collect::<Vec<_>>().into_boxed_slice(),
            worker_signaled_scratch: (0..len).map(|_| AtomicBool::new(false)).collect::<Vec<_>>().into_boxed_slice(),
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

    #[cfg(test)]
    #[inline]
    pub(super) fn worker_active_flows_for_test(&self, worker_id: usize) -> u32 {
        self.worker_active_flows
            .get(worker_id)
            .map(|slot| slot.0.load(Ordering::Relaxed))
            .unwrap_or(0)
    }

    #[cfg(test)]
    #[inline]
    pub(super) fn worker_grant_for_test(&self, worker_id: usize) -> (u32, u32) {
        self.worker_grants
            .get(worker_id)
            .map(|slot| PackedEpochGrant::unpack(slot.0.load(Ordering::Acquire)))
            .unwrap_or((0, 0))
    }

    #[cfg(test)]
    #[inline]
    pub(super) fn bypass_grace_active_for_test(&self) -> bool {
        self.bypass_grace_active.load(Ordering::Acquire)
    }

    #[cfg(test)]
    #[inline]
    pub(super) fn global_active_flows(&self) -> u32 {
        self.total_active_flows.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    #[inline]
    pub(super) fn nonexact_carry_bytes_for_test(&self) -> u64 {
        self.nonexact_carry_bytes.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    #[inline]
    pub(super) fn bypass_sustained_streak_for_test(&self) -> u32 {
        self.bypass_sustained_streak.load(Ordering::Relaxed)
    }

    /// Snapshot stable epoch fields via Boehm seqlock.
    #[inline]
    fn snapshot(&self, worker_id: usize) -> Option<(u64, u64, u64, u64, bool, u32, u64, u64, u32, u32)> {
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
            let bypass_streak = self.bypass_sustained_streak.load(Ordering::Relaxed);
            let surplus_budget = self.epoch_bypass_surplus_budget.load(Ordering::Relaxed);
            let worker_excess_cap = self.epoch_bypass_worker_excess_cap.load(Ordering::Relaxed);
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
                return Some((
                    cap,
                    my_share,
                    grace,
                    start,
                    bypass,
                    bypass_streak,
                    surplus_budget,
                    worker_excess_cap,
                    total_flows,
                    tag,
                ));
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
        // Boehm seqlock writer-entry fence (mirrors `rotate_epoch_v8.rs:94`):
        // orders the ODD seq publication before any Relaxed payload writes below.
        fence(Ordering::Release);

        let just_ended_tag = (seq >> 1) as u32;
        let new_tag = just_ended_tag.wrapping_add(1);
        let new_zero = PackedEpochGrant::pack(new_tag, 0);
        let prev_cap = self.epoch_cap_bytes.load(Ordering::Relaxed);
        let prev_eff_seen = self.epoch_effective_cap_seen.0.swap(0, Ordering::Relaxed);
        let prev_eff_cap = if prev_eff_seen > 0 {
            prev_eff_seen.min(prev_cap)
        } else {
            prev_cap
        };
        let n_workers = self.worker_active_flows.len();
        let raw_elapsed_ns = now_ns.saturating_sub(start_recheck);
        let clear_prior_sticky = start_recheck == 0 || raw_elapsed_ns > EPOCH_DURATION_NS * 2;

        let mut total_sticky: u64 = 0;
        let mut active_workers_count: u32 = 0;
        let mut total_granted: u64 = 0;
        let mut any_active_worker_signaled = false;

        for id in 0..n_workers {
            let live = self.worker_active_flows[id].0.load(Ordering::Relaxed);
            let (old_max_tag, old_max) = PackedEpochGrant::unpack(
                self.worker_epoch_max_flows[id]
                    .0
                    .swap(new_zero, Ordering::AcqRel),
            );
            let (old_grant_tag, old_grant) =
                PackedEpochGrant::unpack(self.worker_grants[id].0.swap(new_zero, Ordering::AcqRel));
            self.worker_surplus_grants[id]
                .0
                .store(new_zero, Ordering::Relaxed);
            let (old_starv_tag, old_starv) = PackedEpochGrant::unpack(
                self.worker_starvation_events[id]
                    .0
                    .swap(new_zero, Ordering::AcqRel),
            );
            let (old_dem_tag, old_dem) = PackedEpochGrant::unpack(
                self.worker_demand_events[id]
                    .0
                    .swap(new_zero, Ordering::AcqRel),
            );

            let prior_max = if !clear_prior_sticky && old_max_tag == just_ended_tag {
                old_max
            } else {
                0
            };
            let sticky = live.max(prior_max);
            self.worker_sticky_scratch[id].store(sticky, Ordering::Relaxed);
            if sticky > 0 {
                active_workers_count = active_workers_count.saturating_add(1);
            }
            total_sticky = total_sticky.saturating_add(u64::from(sticky));

            let granted = if old_grant_tag == just_ended_tag {
                u64::from(old_grant)
            } else {
                0
            };
            self.worker_prev_grants_scratch[id].store(granted, Ordering::Relaxed);
            total_granted = total_granted.saturating_add(granted);

            let demanded = old_dem_tag == just_ended_tag && old_dem > 0;
            let signaled = sticky > 0 && old_starv_tag == just_ended_tag && old_starv > 0;
            self.worker_demanded_scratch[id].store(demanded, Ordering::Relaxed);
            self.worker_signaled_scratch[id].store(signaled, Ordering::Relaxed);
            any_active_worker_signaled |= signaled;
        }

        // 3-condition CPU-bound peer detector (mirrors `rotate_epoch_v8.rs`):
        // 1. At least one active worker hit `ShareExhausted` (`any_active_worker_signaled`).
        // 2. At least one active, non-signaling peer that demanded credit consumed
        //    <60% (`5 * granted < 3 * eff_share`) of its effective fair share.
        // 3. Aggregate grants were <~85.7% (`total_granted + cap/7 < cap`) of the
        //    actual effective non-exact cap (`prev_eff_cap`).
        let mut any_peer_cpu_bound_under_util = false;
        let mut stranded_peer_bytes: u64 = 0;
        let mut claiming_workers: u64 = 0;
        if prev_cap > 0 && prev_eff_cap > 0 {
            for id in 0..n_workers {
                let sticky = self.worker_sticky_scratch[id].load(Ordering::Relaxed);
                let signaled = self.worker_signaled_scratch[id].load(Ordering::Relaxed);
                let demanded = self.worker_demanded_scratch[id].load(Ordering::Relaxed);
                if sticky == 0 {
                    continue;
                }
                let old_share = self.worker_fair_share[id].0.load(Ordering::Relaxed);
                let eff_share = if prev_eff_cap < prev_cap {
                    (((old_share as u128) * (prev_eff_cap as u128)) / (prev_cap as u128)) as u64
                } else {
                    old_share
                };
                let granted = self.worker_prev_grants_scratch[id].load(Ordering::Relaxed);
                let is_underutil_peer = !signaled
                    && demanded
                    && eff_share > 0
                    && granted.saturating_mul(5) < eff_share.saturating_mul(3);
                if is_underutil_peer {
                    any_peer_cpu_bound_under_util = true;
                    // Normalize stranded bytes back to full `prev_cap` units so
                    // `reserve_nonexact_share_with_flows` scales them once by
                    // `effective_rate / shaping_rate` under `is_residual`.
                    let stranded_eff = eff_share.saturating_sub(granted);
                    let stranded_full = if prev_eff_cap < prev_cap {
                        (((stranded_eff as u128) * (prev_cap as u128)) / (prev_eff_cap as u128))
                            .min(u64::MAX as u128) as u64
                    } else {
                        stranded_eff
                    };
                    stranded_peer_bytes = stranded_peer_bytes.saturating_add(stranded_full);
                } else if signaled {
                    claiming_workers = claiming_workers.saturating_add(1);
                }
            }
        }
        let underuse_slack = prev_eff_cap / 7;
        let aggregate_underuse =
            prev_eff_cap > 0 && total_granted.saturating_add(underuse_slack) < prev_eff_cap;
        let prev_rem = self
            .bypass_grace_rotations_remaining
            .load(Ordering::Relaxed);

        let (mut bypass_grace, bypass_armed) = if any_active_worker_signaled
            && any_peer_cpu_bound_under_util
            && (aggregate_underuse || prev_rem > 0)
        {
            self.bypass_grace_rotations_remaining
                .store(ROOT_FAIR_BYPASS_DECAY_ROTATIONS, Ordering::Relaxed);
            let streak = self
                .bypass_sustained_streak
                .load(Ordering::Relaxed)
                .saturating_add(1)
                .min(ROOT_FAIR_BYPASS_SUSTAINED_STREAK + 1);
            self.bypass_sustained_streak
                .store(streak, Ordering::Relaxed);
            (true, true)
        } else if prev_rem > 1 {
            self.bypass_grace_rotations_remaining
                .store(prev_rem - 1, Ordering::Relaxed);
            let streak = self
                .bypass_sustained_streak
                .load(Ordering::Relaxed)
                .saturating_sub(1);
            self.bypass_sustained_streak
                .store(streak, Ordering::Relaxed);
            (true, false)
        } else {
            self.bypass_grace_rotations_remaining
                .store(0, Ordering::Relaxed);
            self.bypass_sustained_streak.store(0, Ordering::Relaxed);
            (false, false)
        };

        // 3-regime bounded rotation lag recovery (mirrors `rotate_epoch_v8.rs`).
        let rate_u128 = shaping_rate_bytes as u128;
        let carry_max = ((rate_u128 * (ROOT_FAIR_LAG_WINDOW_NS as u128)) / 1_000_000_000u128)
            .min(u32::MAX as u128) as u64;
        let carry_drain_max = ((rate_u128
            * ((EPOCH_DURATION_NS * (ROOT_FAIR_LAG_EPOCHS - 1)) as u128))
            / 1_000_000_000u128)
            .min(u32::MAX as u128) as u64;
        let prev_unclaimed_norm = if prev_eff_cap > 0 && prev_eff_cap < prev_cap {
            let rem_eff = prev_eff_cap.saturating_sub(total_granted);
            (((rem_eff as u128) * (prev_cap as u128)) / (prev_eff_cap as u128))
                .min(u64::MAX as u128) as u64
        } else {
            prev_cap.saturating_sub(total_granted)
        };
        let one_epoch_cap =
            ((rate_u128 * (EPOCH_DURATION_NS as u128)) / 1_000_000_000u128) as u64;
        let unclaimed_carry_in =
            if !any_peer_cpu_bound_under_util && prev_eff_cap > 0 && prev_eff_cap < prev_cap {
                prev_unclaimed_norm.min(one_epoch_cap / 20)
            } else {
                0
            };
        let (elapsed_ns, carry_draw) =
            if start_recheck == 0 || raw_elapsed_ns > ROOT_FAIR_STALL_WINDOW_NS {
                self.nonexact_carry_bytes.store(0, Ordering::Relaxed);
                (EPOCH_DURATION_NS, 0u64)
            } else if raw_elapsed_ns > ROOT_FAIR_LAG_WINDOW_NS {
                let overshoot = (raw_elapsed_ns - ROOT_FAIR_LAG_WINDOW_NS) as u128;
                let owed = ((rate_u128 * overshoot) / 1_000_000_000u128) as u64;
                let prev_carry = self.nonexact_carry_bytes.load(Ordering::Relaxed);
                self.nonexact_carry_bytes.store(
                    prev_carry
                        .saturating_add(owed)
                        .saturating_add(unclaimed_carry_in)
                        .min(carry_max),
                    Ordering::Relaxed,
                );
                (ROOT_FAIR_LAG_WINDOW_NS, 0u64)
            } else {
                let prev_carry = self.nonexact_carry_bytes.load(Ordering::Relaxed);
                let banked = prev_carry.saturating_add(unclaimed_carry_in).min(carry_max);
                let effective_drain_max = if active_workers_count <= 1 {
                    carry_drain_max
                } else {
                    let base_cap_raw = ((rate_u128 * (raw_elapsed_ns as u128)) / 1_000_000_000u128)
                        .min(u32::MAX as u128) as u64;
                    if base_cap_raw < FRAME_BYTES {
                        carry_drain_max
                    } else {
                        let multi_cap = if any_peer_cpu_bound_under_util {
                            base_cap_raw / 10
                        } else {
                            base_cap_raw / 4
                        };
                        carry_drain_max.min(multi_cap)
                    }
                };
                let draw = banked.min(effective_drain_max);
                self.nonexact_carry_bytes
                    .store(banked.saturating_sub(draw), Ordering::Relaxed);
                (raw_elapsed_ns, draw)
            };

        let raw_cap = ((rate_u128 * (elapsed_ns as u128)) / 1_000_000_000u128)
            .saturating_add(carry_draw as u128)
            .min(u32::MAX as u128) as u64;
        let new_cap = raw_cap.max(FRAME_BYTES);
        let multi_worker_share_budget = new_cap;

        let denom = total_sticky.max(1);
        for id in 0..n_workers {
            let sticky = u64::from(self.worker_sticky_scratch[id].load(Ordering::Relaxed));
            let share = if sticky == 0 {
                0
            } else if sticky == denom {
                new_cap
            } else {
                let proportional = ((multi_worker_share_budget as u128) * (sticky as u128)
                    / (denom as u128)) as u64;
                proportional.max(FRAME_BYTES).min(new_cap)
            };
            self.worker_fair_share[id].0.store(share, Ordering::Relaxed);
        }

        self.epoch_cap_bytes.store(new_cap, Ordering::Relaxed);
        self.epoch_start_ns.store(now_ns, Ordering::Relaxed);
        self.epoch_grace_expires_ns
            .store(now_ns.saturating_add(EPOCH_DURATION_NS / 2), Ordering::Relaxed);
        self.total_active_flows
            .store(total_sticky.min(u32::MAX as u64) as u32, Ordering::Relaxed);
        let surplus_budget = if bypass_armed || bypass_grace {
            stranded_peer_bytes.min(new_cap)
        } else {
            0
        };
        if !bypass_armed && bypass_grace && surplus_budget == 0 {
            bypass_grace = false;
            self.bypass_grace_rotations_remaining
                .store(0, Ordering::Relaxed);
            self.bypass_sustained_streak.store(0, Ordering::Relaxed);
        }
        let worker_excess_cap = if surplus_budget == 0 || claiming_workers == 0 {
            0
        } else {
            (surplus_budget / claiming_workers)
                .max(FRAME_BYTES)
                .min(surplus_budget)
        };
        self.epoch_bypass_surplus_budget
            .store(surplus_budget, Ordering::Relaxed);
        self.epoch_bypass_worker_excess_cap
            .store(worker_excess_cap, Ordering::Relaxed);
        self.epoch_bypass_surplus_used
            .0
            .store(new_zero, Ordering::Relaxed);
        self.bypass_grace_active
            .store(bypass_grace, Ordering::Relaxed);

        self.epoch_seq.0.store(seq + 2, Ordering::Release);
    }

    /// Reserve non-exact root fair-share bytes for `worker_id` in the current
    /// 200 us epoch. Returns `(granted, epoch_tag, surplus_used)` so callers can
    /// refund `epoch_bypass_surplus_used` accurately if `acquire_per_batch`
    /// fails or grants fewer bytes than reserved.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn reserve_nonexact_share_with_flows(
        &self,
        shaping_rate_bytes: u64,
        effective_rate_bytes: u64,
        worker_id: usize,
        now_ns: u64,
        requested: u64,
        min_bytes: u64,
        observed_flows: u32,
    ) -> Result<(u64, u32, u64), NonExactShareDenied> {
        if shaping_rate_bytes == 0 || requested == 0 {
            return Ok((requested, 0, 0));
        }
        if worker_id >= self.worker_grants.len() {
            return Ok((requested, 0, 0));
        }
        'attempt: for _ in 0..ROOT_FAIR_ROTATE_RETRIES {
            self.maybe_rotate(shaping_rate_bytes, now_ns);
            let Some((
                cap,
                my_share,
                grace,
                start,
                bypass,
                bypass_streak,
                surplus_budget,
                worker_excess_cap,
                total_flows,
                tag,
            )) = self.snapshot(worker_id)
            else {
                return Ok((requested, 0, 0));
            };
            if cap == 0 || tag == 0 {
                return Ok((requested, 0, 0));
            }

            let live_flows = self.worker_active_flows[worker_id]
                .0
                .load(Ordering::Relaxed)
                .max(observed_flows)
                .max(1);
            record_equal_flow_active_sample(
                &self.worker_epoch_max_flows[worker_id],
                tag,
                live_flows,
            );
            record_equal_flow_active_sample(&self.worker_demand_events[worker_id], tag, 1);

            let is_residual = effective_rate_bytes > 0 && effective_rate_bytes < shaping_rate_bytes;
            let effective_cap = if is_residual {
                (((cap as u128) * (effective_rate_bytes as u128)) / (shaping_rate_bytes as u128))
                    .max(min_bytes as u128)
                    .min(cap as u128) as u64
            } else {
                cap
            };
            if self.epoch_effective_cap_seen.0.load(Ordering::Relaxed) < effective_cap {
                self.epoch_effective_cap_seen
                    .0
                    .fetch_max(effective_cap, Ordering::Relaxed);
            }

            let full_share = if my_share == 0 {
                if total_flows <= live_flows {
                    cap
                } else {
                    min_bytes.max(FRAME_BYTES).min(cap)
                }
            } else {
                my_share
            };
            let base_share = if is_residual {
                (((full_share as u128) * (effective_rate_bytes as u128))
                    / (shaping_rate_bytes as u128))
                    .max(min_bytes as u128)
                    .min(effective_cap as u128) as u64
            } else {
                full_share
            };

            let (scaled_surplus_budget, scaled_worker_excess_cap) = if is_residual {
                let sb = (((surplus_budget as u128) * (effective_rate_bytes as u128))
                    / (shaping_rate_bytes as u128))
                    .min(effective_cap as u128) as u64;
                let we_raw = (((worker_excess_cap as u128) * (effective_rate_bytes as u128))
                    / (shaping_rate_bytes as u128))
                    .min(effective_cap as u128) as u64;
                let we = if worker_excess_cap > 0 {
                    we_raw.max(min_bytes).min(sb)
                } else {
                    0
                };
                (sb, we)
            } else {
                (surplus_budget, worker_excess_cap)
            };
            let bypass_open = bypass && scaled_surplus_budget > 0;
            let effective_limit = if bypass_open {
                let fair_excess_cap = (base_share / 5).max(min_bytes).max(FRAME_BYTES);
                let per_worker_excess = if is_residual
                    && bypass_streak >= ROOT_FAIR_BYPASS_SUSTAINED_STREAK
                {
                    // Under sustained exact residual contention (#19073 SIM-NE1st),
                    // unlock peer-protected `scaled_worker_excess_cap` within
                    // `scaled_surplus_budget`. Pure non-exact (`!is_residual`,
                    // e.g. solo Q0/Q11) stays strictly <= 1.20x primary share ALWAYS.
                    scaled_worker_excess_cap.min(scaled_surplus_budget)
                } else {
                    scaled_worker_excess_cap
                        .min(scaled_surplus_budget)
                        .min(fair_excess_cap)
                };
                base_share
                    .saturating_add(per_worker_excess)
                    .min(effective_cap)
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
                // Never rewind `worker_grants` backwards to an older tag if a
                // concurrent rotation already advanced the slot; re-snapshot.
                if cur_tag != tag {
                    continue 'attempt;
                }
                let used = u64::from(cur_granted);
                let rem = effective_limit.saturating_sub(used);
                let primary_rem = base_share.saturating_sub(used);
                let (take, excess_take, surplus_cur, surplus_used_bytes) =
                    if bypass_open && requested > primary_rem && rem > primary_rem {
                        let sc = self.epoch_bypass_surplus_used.0.load(Ordering::Acquire);
                        let (stag, sbytes) = PackedEpochGrant::unpack(sc);
                        if stag != tag {
                            continue 'attempt;
                        }
                        let pool_rem = scaled_surplus_budget.saturating_sub(u64::from(sbytes));
                        let capped_rem = rem.min(primary_rem.saturating_add(pool_rem));
                        let t = requested.min(capped_rem).min(u32::MAX as u64 - used);
                        (t, t.saturating_sub(primary_rem), sc, sbytes)
                    } else {
                        let t = requested.min(rem).min(u32::MAX as u64 - used);
                        (t, 0, 0, 0)
                    };
                if rem < min_bytes || take < min_bytes {
                    record_equal_flow_active_sample(
                        &self.worker_starvation_events[worker_id],
                        tag,
                        1,
                    );
                    if is_residual && used < full_share {
                        return Err(NonExactShareDenied {
                            wake_ns: now_ns.saturating_add(ROOT_FAIR_TRANSIENT_RESIDUAL_RETRY_NS),
                            transient_residual: true,
                        });
                    }
                    return Err(NonExactShareDenied {
                        wake_ns,
                        transient_residual: false,
                    });
                }
                if excess_take > 0 {
                    let snext = PackedEpochGrant::pack(
                        tag,
                        surplus_used_bytes.saturating_add(excess_take as u32),
                    );
                    if self
                        .epoch_bypass_surplus_used
                        .0
                        .compare_exchange_weak(
                            surplus_cur,
                            snext,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        )
                        .is_err()
                    {
                        continue;
                    }
                }
                let next = PackedEpochGrant::pack(tag, (used + take) as u32);
                if slot
                    .0
                    .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    if excess_take > 0 {
                        let sslot = &self.worker_surplus_grants[worker_id];
                        for _ in 0..MAX_ROLLBACK_RETRIES {
                            let wcur = sslot.0.load(Ordering::Acquire);
                            let (wtag, wbytes) = PackedEpochGrant::unpack(wcur);
                            if wtag != tag {
                                break;
                            }
                            let wnext = PackedEpochGrant::pack(
                                tag,
                                wbytes.saturating_add(excess_take as u32),
                            );
                            if sslot
                                .0
                                .compare_exchange_weak(
                                    wcur,
                                    wnext,
                                    Ordering::AcqRel,
                                    Ordering::Acquire,
                                )
                                .is_ok()
                            {
                                break;
                            }
                        }
                    }
                    return Ok((take, tag, excess_take));
                }
                if excess_take > 0 {
                    // Roll back the surplus reservation on the same tag.
                    Self::cas_sub_packed_grant(&self.epoch_bypass_surplus_used, tag, excess_take);
                }
            }
        }
        Ok((requested, 0, 0))
    }

    #[inline]
    fn cas_sub_packed_grant(slot: &PackedEpochGrant, tag: u32, delta: u64) -> u64 {
        for _ in 0..MAX_ROLLBACK_RETRIES {
            let cur = slot.0.load(Ordering::Acquire);
            let (ctag, cbytes) = PackedEpochGrant::unpack(cur);
            if ctag != tag || cbytes == 0 {
                return 0;
            }
            let sub = delta.min(u64::from(cbytes)) as u32;
            if sub == 0 {
                return 0;
            }
            let next = PackedEpochGrant::pack(tag, cbytes - sub);
            if slot
                .0
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return u64::from(sub);
            }
        }
        0
    }

    #[inline]
    pub(super) fn refund_nonexact_share_with_surplus(
        &self,
        worker_id: usize,
        tag: u32,
        bytes: u64,
        surplus_bytes: u64,
    ) {
        if bytes == 0 || tag == 0 {
            return;
        }
        // Only credit `epoch_bypass_surplus_used` with the exact amount
        // atomically debited from `worker_surplus_grants` so repeated refunds
        // or CAS exhaustion never double-credit the shared surplus pool.
        let req_surplus = if surplus_bytes > 0 { surplus_bytes } else { bytes };
        let surplus_to_refund = self
            .worker_surplus_grants
            .get(worker_id)
            .map(|sslot| Self::cas_sub_packed_grant(sslot, tag, req_surplus))
            .unwrap_or(0);
        if surplus_to_refund > 0 {
            let _ = Self::cas_sub_packed_grant(&self.epoch_bypass_surplus_used, tag, surplus_to_refund);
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
    /// Single-shard interfaces (`active_shards < 2`) omit `RootNonExactFairState`
    /// so solo bursts are not capped to a 200 us epoch window.
    pub(in crate::afxdp) fn new_with_workers(
        shaping_rate_bytes: u64,
        burst_bytes: u64,
        active_shards: usize,
        max_worker_id: usize,
    ) -> Self {
        let config =
            compute_shared_cos_lease_config(shaping_rate_bytes, burst_bytes, active_shards);
        let nonexact_fair = if shaping_rate_bytes > 0 && active_shards >= 2 {
            Some(RootNonExactFairState::new(
                max_worker_id.max(active_shards.saturating_sub(1)),
            ))
        } else {
            None
        };
        let exact_fair = if shaping_rate_bytes > 0 {
            Some(super::exact_fair::ExactOversubFairState::new())
        } else {
            None
        };
        Self::from_parts(config, nonexact_fair, exact_fair)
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
        let expected_fair = shaping_rate_bytes > 0 && active_shards >= 2;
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

    #[cfg(test)]
    #[inline]
    pub(in crate::afxdp) fn nonexact_worker_active_flows_for_test(&self, worker_id: usize) -> u32 {
        self.nonexact_fair
            .as_ref()
            .map(|fair| fair.worker_active_flows_for_test(worker_id))
            .unwrap_or(0)
    }

    #[cfg(test)]
    #[inline]
    pub(in crate::afxdp) fn nonexact_worker_grant_for_test(&self, worker_id: usize) -> (u32, u32) {
        self.nonexact_fair
            .as_ref()
            .map(|fair| fair.worker_grant_for_test(worker_id))
            .unwrap_or((0, 0))
    }

    #[cfg(test)]
    #[inline]
    pub(in crate::afxdp) fn nonexact_bypass_grace_active_for_test(&self) -> bool {
        self.nonexact_fair
            .as_ref()
            .is_some_and(RootNonExactFairState::bypass_grace_active_for_test)
    }

    #[cfg(test)]
    #[inline]
    pub(in crate::afxdp) fn has_nonexact_fair_for_test(&self) -> bool {
        self.nonexact_fair.is_some()
    }

    #[cfg(test)]
    #[inline]
    pub(in crate::afxdp) fn nonexact_global_active_flows(&self) -> u32 {
        self.nonexact_fair
            .as_ref()
            .map(RootNonExactFairState::global_active_flows)
            .unwrap_or(0)
    }

    #[cfg(test)]
    #[inline]
    pub(in crate::afxdp) fn reserve_nonexact_share(
        &self,
        worker_id: usize,
        effective_rate_bytes: u64,
        now_ns: u64,
        requested: u64,
        min_bytes: u64,
    ) -> Result<(u64, u32), NonExactShareDenied> {
        self.reserve_nonexact_share_with_flows(
            worker_id,
            effective_rate_bytes,
            now_ns,
            requested,
            min_bytes,
            0,
        )
        .map(|(take, tag, _surplus)| (take, tag))
    }

    #[inline]
    pub(in crate::afxdp) fn reserve_nonexact_share_with_flows(
        &self,
        worker_id: usize,
        effective_rate_bytes: u64,
        now_ns: u64,
        requested: u64,
        min_bytes: u64,
        observed_flows: u32,
    ) -> Result<(u64, u32, u64), NonExactShareDenied> {
        let Some(fair) = self.nonexact_fair.as_ref() else {
            return Ok((requested, 0, 0));
        };
        fair.reserve_nonexact_share_with_flows(
            self.shaping_rate_bytes(),
            effective_rate_bytes,
            worker_id,
            now_ns,
            requested,
            min_bytes,
            observed_flows,
        )
    }

    #[inline]
    pub(in crate::afxdp) fn refund_nonexact_share(&self, worker_id: usize, tag: u32, bytes: u64) {
        if let Some(fair) = self.nonexact_fair.as_ref() {
            fair.refund_nonexact_share_with_surplus(worker_id, tag, bytes, 0);
        }
    }

    #[inline]
    pub(in crate::afxdp) fn refund_nonexact_share_with_surplus(
        &self,
        worker_id: usize,
        tag: u32,
        bytes: u64,
        surplus_bytes: u64,
    ) {
        if let Some(fair) = self.nonexact_fair.as_ref() {
            fair.refund_nonexact_share_with_surplus(worker_id, tag, bytes, surplus_bytes);
        }
    }
}
