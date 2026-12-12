// #19091: Congestion-gated cross-worker exact-class WFQ state attached to
// `SharedCoSRootLease` when `shaping_rate_bytes > 0`.
//
// Each exact class (`queue_idx < EXACT_OVERSUB_FAIR_SLOTS`) owns one isolated
// 64-byte cache line (`PaddedExactClassVtime`) holding:
//   * `vtime_ns`       — primary-tier virtual time (`sent_bytes * 1e9 / rate_bytes`)
//   * `spare_vtime_ns` — waiting-tier spare-root virtual time (isolated from
//                        `vtime_ns` so TX-capped peer recovery takes < 40 us)
//   * `last_active_ns` — debounced (50 us) activity stamp for 2 ms stale exclusion
//   * `last_spare_ns`  — debounced (50 us) spare-tier activity stamp
//
// A separate 64-byte cache line (`PaddedSpareRootState`) holds the Schmitt-
// trigger `spare_since_ns` timestamp, written ONLY on congested <-> spare
// transitions (0 steady-state writes).
//
// Zero locks, zero hot-path heap allocations, zero C2C when inactive.

use std::sync::atomic::{AtomicU64, Ordering};

use super::backlog::ExactDemandQueueMask;

/// Fixed per-root slot count indexed by `queue_idx` (`0..64`). Allocated once
/// per shaped `SharedCoSRootLease` (`64 * 64 B = 4 KiB`), zero hot-path allocs.
pub(in crate::afxdp) const EXACT_OVERSUB_FAIR_SLOTS: usize = 64;

/// #19091: staleness horizon (2 ms) beyond which an inactive class is excluded
/// from `global_v_min` / `waiting_spare_v_min` and rebased on wake-up.
pub(in crate::afxdp) const EXACT_WFQ_STALE_NS: u64 = 2_000_000;

/// #19091: debounce interval (50 us) for `last_active_ns` / `last_spare_ns`
/// writes on active slots.
pub(in crate::afxdp) const EXACT_WFQ_ACTIVE_DEBOUNCE_NS: u64 = 50_000;

/// #19091: cross-worker lag window (20 us) above `global_v_min` (primary tier)
/// and `waiting_spare_v_min` (spare tier).
pub(in crate::afxdp) const EXACT_WFQ_LAG_NS: u64 = 20_000;

/// #19091: sustained-spare Schmitt-trigger hold (100 us) — immune to 50 us
/// poll refills while reacting promptly when a peer worker is TX-capped.
pub(in crate::afxdp) const EXACT_WFQ_SPARE_HOLD_NS: u64 = 100_000;

/// #19091: sustained-congestion debounce (30 us) before clearing an already
/// active `sustained_spare` mode. Brief (< 15 us) synchronous 200 us epoch
/// bursts from Phase-1 small classes or non-exact guarantees pause spare
/// batches immediately via `spare_floor` without imposing a 100 us re-arm
/// dead zone, while genuine cap-lift congestion clears within 30 us.
pub(in crate::afxdp) const EXACT_WFQ_CONGESTED_CLEAR_NS: u64 = 30_000;

#[repr(align(64))]
pub(super) struct PaddedExactClassVtime {
    vtime_ns: AtomicU64,
    spare_vtime_ns: AtomicU64,
    last_active_ns: AtomicU64,
    last_spare_ns: AtomicU64,
}

const _: () = assert!(
    std::mem::size_of::<PaddedExactClassVtime>() == 64
        && std::mem::align_of::<PaddedExactClassVtime>() == 64
);

impl PaddedExactClassVtime {
    #[inline]
    fn new() -> Self {
        Self {
            vtime_ns: AtomicU64::new(0),
            spare_vtime_ns: AtomicU64::new(0),
            last_active_ns: AtomicU64::new(0),
            last_spare_ns: AtomicU64::new(0),
        }
    }
}

#[repr(align(64))]
pub(super) struct PaddedSpareRootState {
    spare_since_ns: AtomicU64,
    congested_since_ns: AtomicU64,
}

const _: () = assert!(
    std::mem::size_of::<PaddedSpareRootState>() == 64
        && std::mem::align_of::<PaddedSpareRootState>() == 64
);

impl PaddedSpareRootState {
    #[inline]
    fn new() -> Self {
        Self {
            spare_since_ns: AtomicU64::new(0),
            congested_since_ns: AtomicU64::new(0),
        }
    }
}

pub(in crate::afxdp) struct ExactOversubFairState {
    classes: Box<[PaddedExactClassVtime]>,
    spare_root: PaddedSpareRootState,
}

impl ExactOversubFairState {
    pub(in crate::afxdp) fn new() -> Self {
        let classes = (0..EXACT_OVERSUB_FAIR_SLOTS)
            .map(|_| PaddedExactClassVtime::new())
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Self {
            classes,
            spare_root: PaddedSpareRootState::new(),
        }
    }

    #[inline]
    pub(in crate::afxdp) fn vtime_snapshot(&self, queue_idx: usize) -> (u64, u64) {
        let Some(slot) = self.classes.get(queue_idx) else {
            return (0, 0);
        };
        (
            slot.vtime_ns.load(Ordering::Acquire),
            slot.last_active_ns.load(Ordering::Acquire),
        )
    }

    #[inline]
    pub(in crate::afxdp) fn spare_vtime_snapshot(&self, queue_idx: usize) -> (u64, u64) {
        let Some(slot) = self.classes.get(queue_idx) else {
            return (0, 0);
        };
        (
            slot.spare_vtime_ns.load(Ordering::Acquire),
            slot.last_spare_ns.load(Ordering::Acquire),
        )
    }

    /// Minimum primary `vtime_ns` across fresh (`<= 2 ms`, `v > 0`) classes in
    /// `phase2_mask` (`queue_idx < 64`).
    #[inline]
    pub(in crate::afxdp) fn global_v_min(
        &self,
        phase2_mask: ExactDemandQueueMask,
        now_ns: u64,
    ) -> Option<u64> {
        let mut bits = phase2_mask.low64();
        let mut min_v: Option<u64> = None;
        while bits != 0 {
            let q = bits.trailing_zeros() as usize;
            bits &= bits - 1;
            let slot = &self.classes[q];
            let v = slot.vtime_ns.load(Ordering::Acquire);
            if v == 0 {
                continue;
            }
            let last = slot.last_active_ns.load(Ordering::Acquire);
            if last == 0 || now_ns.saturating_sub(last) > EXACT_WFQ_STALE_NS {
                continue;
            }
            min_v = Some(match min_v {
                Some(cur) => cur.min(v),
                None => v,
            });
        }
        min_v
    }

    /// Minimum `spare_vtime_ns` across fresh waiting-tier classes
    /// (`v_k > global_v_min + EXACT_WFQ_LAG_NS`) in `phase2_mask`.
    #[inline]
    pub(in crate::afxdp) fn waiting_spare_v_min(
        &self,
        phase2_mask: ExactDemandQueueMask,
        global_v_min: u64,
        now_ns: u64,
    ) -> Option<u64> {
        let wait_threshold = global_v_min.saturating_add(EXACT_WFQ_LAG_NS);
        let mut bits = phase2_mask.low64();
        let mut min_sv: Option<u64> = None;
        while bits != 0 {
            let q = bits.trailing_zeros() as usize;
            bits &= bits - 1;
            let slot = &self.classes[q];
            let v = slot.vtime_ns.load(Ordering::Acquire);
            let last = slot.last_active_ns.load(Ordering::Acquire);
            if v == 0
                || last == 0
                || now_ns.saturating_sub(last) > EXACT_WFQ_STALE_NS
                || v <= wait_threshold
            {
                continue;
            }
            let sv = slot.spare_vtime_ns.load(Ordering::Acquire);
            if sv == 0 {
                continue;
            }
            let last_spare = slot.last_spare_ns.load(Ordering::Acquire);
            if last_spare == 0 || now_ns.saturating_sub(last_spare) > EXACT_WFQ_STALE_NS {
                continue;
            }
            min_sv = Some(match min_sv {
                Some(cur) => cur.min(sv),
                None => sv,
            });
        }
        min_sv
    }

    /// Schmitt-trigger spare-root detector:
    /// - Before `sustained_spare` is established (`elapsed < 100 us`): clears
    ///   `spare_since_ns` immediately whenever `proj_avail < low_water`
    ///   (100% immune to 50 us poll refills).
    /// - Arms `spare_since_ns` when `proj_avail >= high_water`.
    /// - Once `sustained_spare` is established (`elapsed >= 100 us`): clears
    ///   `spare_since_ns` after `proj_avail` stays `< low_water` for
    ///   `EXACT_WFQ_CONGESTED_CLEAR_NS` (30 us), so brief synchronous 200 us
    ///   Phase-1 / guarantee bursts pause spare draws via `spare_floor`
    ///   without resetting the 100 us arm timer, while a real TX-cap lift
    ///   exits spare mode in <= 30 us.
    /// - Zero writes in steady state (both congested and sustained-spare).
    #[inline]
    pub(in crate::afxdp) fn observe_spare_root(
        &self,
        proj_avail: u64,
        high_water: u64,
        low_water: u64,
        now_ns: u64,
    ) -> bool {
        let since = self.spare_root.spare_since_ns.load(Ordering::Acquire);
        if proj_avail < low_water {
            if since == 0 {
                return false;
            }
            if now_ns.saturating_sub(since) < EXACT_WFQ_SPARE_HOLD_NS {
                self.spare_root.spare_since_ns.store(0, Ordering::Release);
                if self.spare_root.congested_since_ns.load(Ordering::Relaxed) != 0 {
                    self.spare_root
                        .congested_since_ns
                        .store(0, Ordering::Release);
                }
                return false;
            }
            let cong = self.spare_root.congested_since_ns.load(Ordering::Acquire);
            if cong == 0 {
                let stamp = now_ns.max(1);
                let _ = self.spare_root.congested_since_ns.compare_exchange(
                    0,
                    stamp,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                );
                return true;
            }
            if now_ns.saturating_sub(cong) >= EXACT_WFQ_CONGESTED_CLEAR_NS {
                self.spare_root.spare_since_ns.store(0, Ordering::Release);
                self.spare_root
                    .congested_since_ns
                    .store(0, Ordering::Release);
                return false;
            }
            return true;
        }
        if self.spare_root.congested_since_ns.load(Ordering::Relaxed) != 0 {
            self.spare_root
                .congested_since_ns
                .store(0, Ordering::Release);
        }
        if proj_avail >= high_water {
            if since == 0 {
                let stamp = now_ns.max(1);
                let _ = self.spare_root.spare_since_ns.compare_exchange(
                    0,
                    stamp,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                );
                return false;
            }
            return now_ns.saturating_sub(since) >= EXACT_WFQ_SPARE_HOLD_NS;
        }
        since != 0 && now_ns.saturating_sub(since) >= EXACT_WFQ_SPARE_HOLD_NS
    }

    /// Cheap single-load check whether the Schmitt trigger is currently armed.
    #[inline]
    pub(in crate::afxdp) fn spare_armed(&self) -> bool {
        self.spare_root.spare_since_ns.load(Ordering::Relaxed) != 0
    }

    /// Observe a post-acquire low-pool state when `spare_armed()` is true,
    /// using the same pre-hold immediate clear / post-hold 30 us congestion
    /// debounce as `observe_spare_root`.
    #[inline]
    pub(in crate::afxdp) fn clear_spare_if_below(&self, proj_avail: u64, low_water: u64, now_ns: u64) {
        if proj_avail < low_water {
            let since = self.spare_root.spare_since_ns.load(Ordering::Acquire);
            if since == 0 {
                return;
            }
            if now_ns.saturating_sub(since) < EXACT_WFQ_SPARE_HOLD_NS {
                self.spare_root.spare_since_ns.store(0, Ordering::Release);
                if self.spare_root.congested_since_ns.load(Ordering::Relaxed) != 0 {
                    self.spare_root
                        .congested_since_ns
                        .store(0, Ordering::Release);
                }
            } else {
                let cong = self.spare_root.congested_since_ns.load(Ordering::Acquire);
                if cong == 0 {
                    let _ = self.spare_root.congested_since_ns.compare_exchange(
                        0,
                        now_ns.max(1),
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    );
                } else if now_ns.saturating_sub(cong) >= EXACT_WFQ_CONGESTED_CLEAR_NS {
                    self.spare_root.spare_since_ns.store(0, Ordering::Release);
                    self.spare_root
                        .congested_since_ns
                        .store(0, Ordering::Release);
                }
            }
        }
    }

    /// Advance primary (`wfq_spare == false`) or spare (`wfq_spare == true`)
    /// virtual time for `queue_idx` after committing `sent_bytes` at `now_ns`.
    ///
    /// - Delta: `((sent_bytes * 1e9) / rate_bytes).max(1)`.
    /// - Stale/zero rebase: lock-free `fetch_max(floor, AcqRel)` when behind
    ///   `floor` (and a single CAS down-reset only when stale-high above
    ///   `floor`, never rewinding a sibling's fresh update).
    /// - Advance: lock-free `fetch_add(delta_ns, AcqRel)` (handles multi-worker
    ///   classes cleanly).
    /// - Spare mode NEVER mutates `vtime_ns`, preserving `< 40 us` recovery
    ///   when a TX-capped peer uncorks; it refreshes `last_active_ns` (debounced
    ///   50 us) when `vtime_ns > 0` so active waiting-tier classes stay fresh
    ///   in `waiting_spare_v_min` without flickering every 2 ms.
    #[inline]
    pub(in crate::afxdp) fn record_commit(
        &self,
        queue_idx: usize,
        sent_bytes: u64,
        rate_bytes: u64,
        wfq_spare: bool,
        rebase_floor_ns: u64,
        now_ns: u64,
    ) {
        if sent_bytes == 0 || rate_bytes == 0 {
            return;
        }
        let Some(slot) = self.classes.get(queue_idx) else {
            return;
        };
        let delta_ns = ((sent_bytes as u128).saturating_mul(1_000_000_000u128)
            / (rate_bytes as u128))
            .max(1)
            .min(u64::MAX as u128) as u64;
        let floor = rebase_floor_ns.max(1);
        let stamp = now_ns.max(1);

        if wfq_spare {
            let cur_sv = slot.spare_vtime_ns.load(Ordering::Acquire);
            let cur_sts = slot.last_spare_ns.load(Ordering::Acquire);
            let spare_stale =
                cur_sv == 0 || cur_sts == 0 || now_ns.saturating_sub(cur_sts) > EXACT_WFQ_STALE_NS;
            if spare_stale {
                if cur_sv < floor {
                    slot.spare_vtime_ns.fetch_max(floor, Ordering::AcqRel);
                } else if cur_sv > floor {
                    let _ = slot.spare_vtime_ns.compare_exchange(
                        cur_sv,
                        floor,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    );
                }
            }
            slot.spare_vtime_ns.fetch_add(delta_ns, Ordering::AcqRel);
            if cur_sts == 0 || now_ns.saturating_sub(cur_sts) >= EXACT_WFQ_ACTIVE_DEBOUNCE_NS {
                slot.last_spare_ns.store(stamp, Ordering::Release);
            }
            // Keep `last_active_ns` fresh while actively sending in spare mode
            // without touching `vtime_ns`, so waiting-tier membership never
            // expires at 2 ms.
            if slot.vtime_ns.load(Ordering::Relaxed) > 0 {
                let cur_ts = slot.last_active_ns.load(Ordering::Relaxed);
                if cur_ts == 0 || now_ns.saturating_sub(cur_ts) >= EXACT_WFQ_ACTIVE_DEBOUNCE_NS {
                    slot.last_active_ns.store(stamp, Ordering::Release);
                }
            }
        } else {
            let cur_v = slot.vtime_ns.load(Ordering::Acquire);
            let cur_ts = slot.last_active_ns.load(Ordering::Acquire);
            let stale =
                cur_v == 0 || cur_ts == 0 || now_ns.saturating_sub(cur_ts) > EXACT_WFQ_STALE_NS;
            if stale {
                if cur_v < floor {
                    slot.vtime_ns.fetch_max(floor, Ordering::AcqRel);
                } else if cur_v > floor {
                    let _ = slot.vtime_ns.compare_exchange(
                        cur_v,
                        floor,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    );
                }
            }
            slot.vtime_ns.fetch_add(delta_ns, Ordering::AcqRel);
            if cur_ts == 0 || now_ns.saturating_sub(cur_ts) >= EXACT_WFQ_ACTIVE_DEBOUNCE_NS {
                slot.last_active_ns.store(stamp, Ordering::Release);
            }
        }
    }
}

impl super::lease::SharedCoSRootLease {
    /// #19091: read-only projection of available root tokens at `now_ns`
    /// (2 plain Acquire loads, zero CASes, zero cache-line writes).
    #[inline]
    pub(in crate::afxdp) fn projected_available_tokens(&self, now_ns: u64) -> u64 {
        let credits = self.state.credits.load(Ordering::Acquire);
        let (available_tokens, outstanding_leased_tokens) =
            super::lease::unpack_shared_cos_lease_credits(credits);
        let cap = self
            .config
            .burst_bytes
            .saturating_sub(outstanding_leased_tokens);
        let last_refill_ns = self.state.last_refill_ns.load(Ordering::Acquire);
        if last_refill_ns == 0 || now_ns <= last_refill_ns || self.config.rate_bytes == 0 {
            return available_tokens.min(cap);
        }
        let elapsed_ns = now_ns - last_refill_ns;
        let added =
            ((elapsed_ns as u128) * (self.config.rate_bytes as u128) / 1_000_000_000u128) as u64;
        available_tokens.saturating_add(added).min(cap)
    }

    #[inline]
    pub(in crate::afxdp) fn exact_oversub_fair(&self) -> Option<&ExactOversubFairState> {
        self.exact_fair.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::afxdp::types::shared_cos_lease::backlog::{RecentExactActivity, SharedCoSExactBacklog};
    use crate::afxdp::types::shared_cos_lease::lease::{SharedCoSRootLease, lease_cas_probe};

    const GBIT: u64 = 1_000_000_000 / 8;

    #[test]
    fn exact_fair_cache_line_layout_pins_19091() {
        assert_eq!(std::mem::size_of::<PaddedExactClassVtime>(), 64);
        assert_eq!(std::mem::align_of::<PaddedExactClassVtime>(), 64);
        assert_eq!(std::mem::size_of::<PaddedSpareRootState>(), 64);
        assert_eq!(std::mem::align_of::<PaddedSpareRootState>(), 64);
        let state = ExactOversubFairState::new();
        assert_eq!(state.classes.len(), EXACT_OVERSUB_FAIR_SLOTS);
    }

    #[test]
    fn exact_fair_idle_wakeup_rebase_and_2ms_stale_exclusion_19091() {
        let state = ExactOversubFairState::new();
        let mask = ExactDemandQueueMask::EMPTY.with_queue(0).with_queue(1);
        let t0 = 10_000_000u64;

        // Class 0 commits at t0: advances from 1 by 12000 * 1e9 / 24G = 4000 ns.
        state.record_commit(0, 12_000, 24 * GBIT, false, 1, t0);
        assert_eq!(state.vtime_snapshot(0), (4_001, t0));
        assert_eq!(state.global_v_min(mask, t0 + 100_000), Some(4_001));

        // Class 1 wakes up from 0 while class 0 is at 500_001: rebases via
        // fetch_max to floor (500_001) instead of starting from 0.
        state.record_commit(0, 1_500_000, 24 * GBIT, false, 1, t0 + 100_000);
        let (v0, _) = state.vtime_snapshot(0);
        assert_eq!(v0, 504_001);
        state.record_commit(1, 10_500, 21 * GBIT, false, v0, t0 + 100_000);
        let (v1, _) = state.vtime_snapshot(1);
        assert_eq!(v1, v0 + 4_000);

        // Class 0 goes idle for > 2 ms (EXACT_WFQ_STALE_NS) while class 1 keeps
        // advancing: class 0 is excluded from global_v_min.
        let t_stale = t0 + 100_000 + EXACT_WFQ_STALE_NS + 1_000;
        state.record_commit(1, 21_000, 21 * GBIT, false, v1, t_stale);
        let (v1_now, _) = state.vtime_snapshot(1);
        assert_eq!(state.global_v_min(mask, t_stale), Some(v1_now));

        // Class 0 wakes up after > 2 ms idle: rebases to v1_now (no burst credit).
        state.record_commit(0, 12_000, 24 * GBIT, false, v1_now, t_stale);
        let (v0_rebased, ts0_rebased) = state.vtime_snapshot(0);
        assert_eq!(v0_rebased, v1_now + 4_000);
        assert_eq!(ts0_rebased, t_stale);
    }

    #[test]
    fn exact_fair_spare_vtime_isolation_preserves_primary_vtime_19091() {
        let state = ExactOversubFairState::new();
        let mask = ExactDemandQueueMask::EMPTY
            .with_queue(0)
            .with_queue(1)
            .with_queue(2);
        let t0 = 50_000_000u64;

        // Class 0 (TX-capped) sits at v=100_001; classes 1 & 2 are in waiting tier (> v0 + 20 us).
        state.record_commit(0, 300_000, 24 * GBIT, false, 1, t0);
        state.record_commit(1, 105_000, 21 * GBIT, false, 100_001, t0);
        state.record_commit(2, 90_000, 18 * GBIT, false, 100_001, t0);
        let (v1_before, _) = state.vtime_snapshot(1);
        let (v2_before, _) = state.vtime_snapshot(2);
        assert!(v1_before > 100_001 + EXACT_WFQ_LAG_NS);
        assert!(v2_before > 100_001 + EXACT_WFQ_LAG_NS);

        // Repeated spare commits advance ONLY spare_vtime_ns; primary vtime_ns
        // never drifts even over 10 ms of spare traffic.
        for step in 1..=200u64 {
            let now = t0 + step * 50_000;
            let gv = state.global_v_min(mask, now).unwrap_or(1);
            let sv_min = state.waiting_spare_v_min(mask, gv, now).unwrap_or(1);
            state.record_commit(1, 21_000, 21 * GBIT, true, sv_min, now);
            state.record_commit(2, 18_000, 18 * GBIT, true, sv_min, now);
        }
        assert_eq!(state.vtime_snapshot(1).0, v1_before);
        assert_eq!(state.vtime_snapshot(2).0, v2_before);
        assert!(state.spare_vtime_snapshot(1).0 > 1_000_000);
        assert_eq!(
            state.spare_vtime_snapshot(1).0,
            state.spare_vtime_snapshot(2).0
        );
    }

    #[test]
    fn exact_fair_schmitt_trigger_50us_poll_immunity_and_projected_tokens_zero_cas_19091() {
        let lease = SharedCoSRootLease::new(25 * GBIT, 96_000, 6);
        let fair = lease.exact_oversub_fair().expect("shaped root has exact_fair");

        // Drain root completely and verify projected_available_tokens does ZERO CASes.
        let t0 = 1_000_000_000u64;
        loop {
            let granted = lease.acquire(t0, u64::MAX);
            if granted == 0 {
                break;
            }
            lease.consume(granted);
        }
        let _ = lease_cas_probe::take();
        assert_eq!(lease.projected_available_tokens(t0), 0);
        assert_eq!(lease.projected_available_tokens(t0 + 16_000), 50_000);
        assert_eq!(lease.projected_available_tokens(t0 + 50_000), 96_000);
        assert_eq!(
            lease_cas_probe::take(),
            0,
            "projected_available_tokens must perform zero CASes"
        );

        // 50 us poll refills briefly reach high_water=72_000 then drain < low_water=24_000:
        // must NEVER trip sustained_spare.
        for poll in 0..10u64 {
            let t = t0 + poll * 50_000;
            assert!(!fair.observe_spare_root(96_000, 72_000, 24_000, t));
            assert!(!fair.observe_spare_root(0, 72_000, 24_000, t + 1_000));
        }

        // Sustained spare (>= high_water then staying >= low_water for 100 us) trips,
        // survives a brief 10 us dip below low_water, and clears after 30 us sustained congestion.
        let t_arm = t0 + 1_000_000;
        assert!(!fair.observe_spare_root(80_000, 72_000, 24_000, t_arm));
        assert!(!fair.observe_spare_root(60_000, 72_000, 24_000, t_arm + 50_000));
        assert!(fair.observe_spare_root(60_000, 72_000, 24_000, t_arm + EXACT_WFQ_SPARE_HOLD_NS));
        // Brief 10 us dip below low_water pauses spare via spare_floor without disarming.
        assert!(fair.observe_spare_root(10_000, 72_000, 24_000, t_arm + 110_000));
        assert!(fair.observe_spare_root(75_000, 72_000, 24_000, t_arm + 120_000));
        // Sustained 30 us congestion clears spare mode cleanly.
        assert!(fair.observe_spare_root(10_000, 72_000, 24_000, t_arm + 130_000));
        assert!(!fair.observe_spare_root(
            10_000,
            72_000,
            24_000,
            t_arm + 130_000 + EXACT_WFQ_CONGESTED_CLEAR_NS
        ));
    }

    #[test]
    fn peer_exact_demand_and_recent_masks_reads_both_in_one_pass_19091() {
        let backlog = SharedCoSExactBacklog::new(3);
        let now = 10_000_000u64;
        backlog.publish_demand(1, 3000, ExactDemandQueueMask::EMPTY.with_queue(0));
        backlog.publish_recent_exact_activity(
            2,
            RecentExactActivity {
                rate_bytes: 3 * GBIT,
                single_queue_idx: Some(3),
                multi_mask_lo16: 1 << 3,
            },
            now,
        );
        // Slot 3 has both active demand (q1) and multi-queue recent activity (q1 + q2).
        backlog.publish_demand(3, 3000, ExactDemandQueueMask::EMPTY.with_queue(1));
        backlog.publish_recent_exact_activity(
            3,
            RecentExactActivity {
                rate_bytes: 10 * GBIT,
                single_queue_idx: None,
                multi_mask_lo16: (1 << 1) | (1 << 2),
            },
            now,
        );
        let (demand, recent) = backlog.peer_exact_demand_and_recent_masks(0, now + 500_000);
        assert!(demand.counts(0) && demand.counts(1) && !demand.counts(2) && !demand.counts(3));
        assert!(recent.counts(3) && recent.counts(1) && recent.counts(2) && !recent.counts(0));
    }
}
