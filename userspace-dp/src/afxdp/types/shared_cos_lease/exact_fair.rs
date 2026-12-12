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
// A separate 64-byte cache line (`PaddedSpareRootState`) holds the two-stage
// Schmitt-trigger state (`spare_since_ns`, `congested_since_ns`,
// `overflow_since_ns`, `last_obs_ns`): zero steady-state writes when congested
// (`spare_since_ns == 0`), debounced 50 us `last_obs_ns` refresh while armed,
// and CAS-guarded state transitions.
//
// Memory-ordering protocol:
//   * Writers update `vtime_ns` before publishing `last_active_ns` (Release)
//     on cold-start / behind-floor wakeups, and claim unique stale->fresh
//     ownership via `last_active_ns.compare_exchange(cur_ts, stamp)` before
//     any stale-high down-reset (eliminating stale-thread ABA clobber).
//   * Readers ALWAYS load `last_active_ns` (`Acquire`) FIRST (rejecting
//     0/stale before reading `vtime_ns`), then load `vtime_ns` (`Acquire`).
//     Identical protocol for `last_spare_ns` -> `spare_vtime_ns`.
//   * All vtime increments use saturating CAS add (never wrapping `u64::MAX`).
//
// Zero locks, zero hot-path heap allocations, zero C2C when inactive.

use std::sync::atomic::{AtomicU64, Ordering};

use super::backlog::ExactDemandQueueMask;

/// Fixed per-root slot count indexed by `queue_idx` (`0..64`). Allocated once
/// per shaped `SharedCoSRootLease` (`64 * 64 B = 4 KiB`), zero hot-path allocs.
pub(in crate::afxdp) const EXACT_OVERSUB_FAIR_SLOTS: usize = 64;
const _: () = assert!(EXACT_OVERSUB_FAIR_SLOTS == u64::BITS as usize);

/// #19091: staleness horizon (2 ms) beyond which an inactive class is excluded
/// from `global_v_min` / `waiting_spare_v_min` and rebased on wake-up, and
/// beyond which an idle armed Schmitt trigger resets before a new episode.
pub(in crate::afxdp) const EXACT_WFQ_STALE_NS: u64 = 2_000_000;

/// #19091: debounce interval (50 us) for `last_active_ns` / `last_spare_ns` /
/// `last_obs_ns` writes on active slots.
pub(in crate::afxdp) const EXACT_WFQ_ACTIVE_DEBOUNCE_NS: u64 = 50_000;

/// #19091: cross-worker lag window (20 us) above `global_v_min` (primary tier),
/// `waiting_spare_v_min` (tier-1 spare), and `tier2_spare_v_min` (tier-2 spare).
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

#[inline]
fn atomic_saturating_add(atom: &AtomicU64, delta: u64) {
    let mut cur = atom.load(Ordering::Acquire);
    loop {
        let next = cur.saturating_add(delta);
        if next == cur {
            return;
        }
        match atom.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return,
            Err(observed) => cur = observed,
        }
    }
}

#[inline]
fn record_vtime_slot(
    v_atom: &AtomicU64,
    ts_atom: &AtomicU64,
    delta_ns: u64,
    floor: u64,
    now_ns: u64,
    stamp: u64,
) {
    // Load timestamp FIRST (Acquire), then vtime (Acquire) — matching readers.
    let cur_ts = ts_atom.load(Ordering::Acquire);
    let cur_v = v_atom.load(Ordering::Acquire);
    let ts_stale = cur_ts == 0 || now_ns.saturating_sub(cur_ts) > EXACT_WFQ_STALE_NS;

    if cur_v == 0 || (ts_stale && cur_v < floor) {
        // Cold start or stale-behind wakeup: monotonic fetch_max + saturating
        // add BEFORE publishing `stamp` via Release `fetch_max`, so readers
        // loading `ts` (Acquire) -> `v` (Acquire) never observe an un-rebased
        // low vtime.
        v_atom.fetch_max(floor, Ordering::AcqRel);
        atomic_saturating_add(v_atom, delta_ns);
        ts_atom.fetch_max(stamp, Ordering::Release);
    } else if ts_stale && cur_v > floor {
        // Rare stale-high wakeup: claim unique stale->fresh ownership on
        // `ts_atom` via CAS (`cur_ts -> stamp`) so a delayed worker can never
        // ABA-clobber a sibling's fresh commits.
        if ts_atom
            .compare_exchange(cur_ts, stamp, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            let _ = v_atom.compare_exchange(cur_v, floor, Ordering::AcqRel, Ordering::Acquire);
            atomic_saturating_add(v_atom, delta_ns);
        } else {
            // Another worker already transitioned this slot fresh.
            v_atom.fetch_max(floor, Ordering::AcqRel);
            atomic_saturating_add(v_atom, delta_ns);
            ts_atom.fetch_max(stamp, Ordering::Release);
        }
    } else {
        // Fresh commit (or stale with `cur_v == floor`).
        atomic_saturating_add(v_atom, delta_ns);
        if ts_stale || now_ns.saturating_sub(cur_ts) >= EXACT_WFQ_ACTIVE_DEBOUNCE_NS {
            ts_atom.fetch_max(stamp, Ordering::Release);
        }
    }
}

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

/// Two-stage Schmitt-trigger state for work-conserving spare-root detection
/// (4 × `AtomicU64` = 32 B, padded to 1 isolated 64-byte cache line):
/// - `spare_since_ns`: Tier-1 spare arming timestamp (`>= high_water` for 100 us).
/// - `congested_since_ns`: post-hold low-pool debounce (`< low_water` for 30 us).
/// - `overflow_since_ns`: Tier-2 overflow-spare timestamp (`>= overflow_water`
///   for 100 us while Tier-1 spare is active, unlocking uncapped peers behind
///   >= 2 TX-capped Phase-2 classes and allowing `#19023` BE surplus when all
///   exact classes are TX-capped).
/// - `last_obs_ns`: debounced (50 us) last observation timestamp while armed so
///   an idle gap > `EXACT_WFQ_STALE_NS` resets stale armed triggers cleanly.
#[repr(align(64))]
pub(super) struct PaddedSpareRootState {
    spare_since_ns: AtomicU64,
    congested_since_ns: AtomicU64,
    overflow_since_ns: AtomicU64,
    overflow_below_since_ns: AtomicU64,
    last_obs_ns: AtomicU64,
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
            overflow_since_ns: AtomicU64::new(0),
            overflow_below_since_ns: AtomicU64::new(0),
            last_obs_ns: AtomicU64::new(0),
        }
    }
}

/// Result of observing the root pool's two-stage Schmitt trigger.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(in crate::afxdp) struct SpareRootMode {
    /// Tier-1 spare mode active (at least one primary Phase-2 class is capped).
    pub(in crate::afxdp) sustained_spare: bool,
    /// Tier-2 overflow-spare active (root still overflowing even under Tier-1
    /// spare, e.g. >= 2 TX-capped Phase-2 classes or all exact classes capped).
    pub(in crate::afxdp) sustained_tier2_spare: bool,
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

    /// Snapshot `(vtime_ns, last_active_ns)` loading `last_active_ns` (Acquire)
    /// FIRST to pair with writers' Release publication.
    #[inline]
    pub(in crate::afxdp) fn vtime_snapshot(&self, queue_idx: usize) -> (u64, u64) {
        let Some(slot) = self.classes.get(queue_idx) else {
            return (0, 0);
        };
        let last = slot.last_active_ns.load(Ordering::Acquire);
        let v = slot.vtime_ns.load(Ordering::Acquire);
        (v, last)
    }

    /// Snapshot `(spare_vtime_ns, last_spare_ns)` loading `last_spare_ns`
    /// (Acquire) FIRST to pair with writers' Release publication.
    #[inline]
    pub(in crate::afxdp) fn spare_vtime_snapshot(&self, queue_idx: usize) -> (u64, u64) {
        let Some(slot) = self.classes.get(queue_idx) else {
            return (0, 0);
        };
        let last = slot.last_spare_ns.load(Ordering::Acquire);
        let sv = slot.spare_vtime_ns.load(Ordering::Acquire);
        (sv, last)
    }

    /// Minimum primary `vtime_ns` across fresh (`<= 2 ms`, `v > 0`) classes in
    /// `phase2_mask` (`queue_idx < 64`). Loads `last_active_ns` (Acquire)
    /// before `vtime_ns` (Acquire).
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
            let last = slot.last_active_ns.load(Ordering::Acquire);
            if last == 0 || now_ns.saturating_sub(last) > EXACT_WFQ_STALE_NS {
                continue;
            }
            let v = slot.vtime_ns.load(Ordering::Acquire);
            if v == 0 {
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
    /// (`v_k > global_v_min + EXACT_WFQ_LAG_NS`) in `phase2_mask`. Loads
    /// timestamps (Acquire) before their corresponding vtime words (Acquire).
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
            let last = slot.last_active_ns.load(Ordering::Acquire);
            if last == 0 || now_ns.saturating_sub(last) > EXACT_WFQ_STALE_NS {
                continue;
            }
            let v = slot.vtime_ns.load(Ordering::Acquire);
            if v == 0 || v <= wait_threshold {
                continue;
            }
            let last_spare = slot.last_spare_ns.load(Ordering::Acquire);
            if last_spare == 0 || now_ns.saturating_sub(last_spare) > EXACT_WFQ_STALE_NS {
                continue;
            }
            let sv = slot.spare_vtime_ns.load(Ordering::Acquire);
            if sv == 0 {
                continue;
            }
            min_sv = Some(match min_sv {
                Some(cur) => cur.min(sv),
                None => sv,
            });
        }
        min_sv
    }

    /// Minimum `spare_vtime_ns` across fresh Tier-2 waiting-tier classes
    /// (`v_k > global_v_min + LAG` AND `sv_k > waiting_spare_v_min + LAG`),
    /// so multiple uncapped peers behind >= 2 TX-capped Phase-2 classes still
    /// share overflow spare root proportionally.
    #[inline]
    pub(in crate::afxdp) fn tier2_spare_v_min(
        &self,
        phase2_mask: ExactDemandQueueMask,
        global_v_min: u64,
        waiting_spare_v_min: u64,
        now_ns: u64,
    ) -> Option<u64> {
        let wait_threshold = global_v_min.saturating_add(EXACT_WFQ_LAG_NS);
        let tier2_threshold = waiting_spare_v_min.saturating_add(EXACT_WFQ_LAG_NS);
        let mut bits = phase2_mask.low64();
        let mut min_t2: Option<u64> = None;
        while bits != 0 {
            let q = bits.trailing_zeros() as usize;
            bits &= bits - 1;
            let slot = &self.classes[q];
            let last = slot.last_active_ns.load(Ordering::Acquire);
            if last == 0 || now_ns.saturating_sub(last) > EXACT_WFQ_STALE_NS {
                continue;
            }
            let v = slot.vtime_ns.load(Ordering::Acquire);
            if v == 0 || v <= wait_threshold {
                continue;
            }
            let last_spare = slot.last_spare_ns.load(Ordering::Acquire);
            if last_spare == 0 || now_ns.saturating_sub(last_spare) > EXACT_WFQ_STALE_NS {
                continue;
            }
            let sv = slot.spare_vtime_ns.load(Ordering::Acquire);
            if sv == 0 || sv <= tier2_threshold {
                continue;
            }
            min_t2 = Some(match min_t2 {
                Some(cur) => cur.min(sv),
                None => sv,
            });
        }
        min_t2
    }

    #[inline]
    fn clear_u64_cas(atom: &AtomicU64, expected: u64) {
        if expected != 0 {
            let _ = atom.compare_exchange(expected, 0, Ordering::AcqRel, Ordering::Acquire);
        }
    }

    #[inline]
    fn clear_overflow_state(&self) {
        let ovf = self.spare_root.overflow_since_ns.load(Ordering::Acquire);
        Self::clear_u64_cas(&self.spare_root.overflow_since_ns, ovf);
        let ovf_below = self
            .spare_root
            .overflow_below_since_ns
            .load(Ordering::Acquire);
        Self::clear_u64_cas(&self.spare_root.overflow_below_since_ns, ovf_below);
    }

    #[inline]
    fn maybe_reset_stale_spare(&self, since: u64, now_ns: u64) -> u64 {
        if since == 0 {
            return 0;
        }
        let last_obs = self.spare_root.last_obs_ns.load(Ordering::Acquire);
        if last_obs != 0 && now_ns.saturating_sub(last_obs) > EXACT_WFQ_STALE_NS {
            Self::clear_u64_cas(&self.spare_root.spare_since_ns, since);
            let cong = self.spare_root.congested_since_ns.load(Ordering::Acquire);
            Self::clear_u64_cas(&self.spare_root.congested_since_ns, cong);
            self.clear_overflow_state();
            return 0;
        }
        since
    }

    /// Two-stage Schmitt-trigger spare-root detector:
    /// - Resets any stale armed trigger after `EXACT_WFQ_STALE_NS` (2 ms) idle
    ///   so a new episode cannot bypass the 100 us hold on packet 1.
    /// - Before `sustained_spare` is established (`elapsed < 100 us`): clears
    ///   `spare_since_ns` immediately via CAS whenever `proj_avail < low_water`
    ///   (100% immune to 50 us poll refills).
    /// - Once `sustained_spare` is established: clears via CAS after `30 us`
    ///   sustained `< low_water` (`EXACT_WFQ_CONGESTED_CLEAR_NS`), and tracks
    ///   Tier-2 overflow (`proj_avail >= overflow_water` for `100 us`; clears
    ///   on `30 us` sustained `< high_water` while arming so brief synchronous
    ///   bursts cannot starve Tier-2 arming, and on `30 us` sustained
    ///   `< tier1_floor` once armed so Tier-2 drains cleanly to `tier2_floor`
    ///   without oscillating while disarming promptly if Tier-1 uncorks).
    /// - Zero writes when congested (`spare_since_ns == 0`); debounced 50 us
    ///   `last_obs_ns` refresh while armed.
    #[inline]
    pub(in crate::afxdp) fn observe_spare_root(
        &self,
        proj_avail: u64,
        high_water: u64,
        low_water: u64,
        overflow_water: u64,
        now_ns: u64,
    ) -> SpareRootMode {
        let stamp = now_ns.max(1);
        let raw_since = self.spare_root.spare_since_ns.load(Ordering::Acquire);
        let since = self.maybe_reset_stale_spare(raw_since, now_ns);

        if proj_avail < low_water {
            if since == 0 {
                return SpareRootMode::default();
            }
            if now_ns.saturating_sub(since) < EXACT_WFQ_SPARE_HOLD_NS {
                Self::clear_u64_cas(&self.spare_root.spare_since_ns, since);
                let cong = self.spare_root.congested_since_ns.load(Ordering::Acquire);
                Self::clear_u64_cas(&self.spare_root.congested_since_ns, cong);
                self.clear_overflow_state();
                return SpareRootMode::default();
            }
            let cong = self.spare_root.congested_since_ns.load(Ordering::Acquire);
            if cong == 0 {
                let _ = self.spare_root.congested_since_ns.compare_exchange(
                    0,
                    stamp,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                );
                let ovf = self.spare_root.overflow_since_ns.load(Ordering::Acquire);
                return SpareRootMode {
                    sustained_spare: true,
                    sustained_tier2_spare: ovf != 0
                        && now_ns.saturating_sub(ovf) >= EXACT_WFQ_SPARE_HOLD_NS,
                };
            }
            if now_ns.saturating_sub(cong) >= EXACT_WFQ_CONGESTED_CLEAR_NS {
                Self::clear_u64_cas(&self.spare_root.spare_since_ns, since);
                Self::clear_u64_cas(&self.spare_root.congested_since_ns, cong);
                self.clear_overflow_state();
                return SpareRootMode::default();
            }
            let ovf = self.spare_root.overflow_since_ns.load(Ordering::Acquire);
            return SpareRootMode {
                sustained_spare: true,
                sustained_tier2_spare: ovf != 0
                    && now_ns.saturating_sub(ovf) >= EXACT_WFQ_SPARE_HOLD_NS,
            };
        }

        // `proj_avail >= low_water`: clear any in-flight congestion debounce.
        let cong = self.spare_root.congested_since_ns.load(Ordering::Acquire);
        if cong != 0 {
            Self::clear_u64_cas(&self.spare_root.congested_since_ns, cong);
        }

        let sustained_spare = if proj_avail >= high_water {
            if since == 0 {
                let _ = self.spare_root.spare_since_ns.compare_exchange(
                    0,
                    stamp,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                );
                self.spare_root.last_obs_ns.fetch_max(stamp, Ordering::Release);
                false
            } else {
                let last_obs = self.spare_root.last_obs_ns.load(Ordering::Relaxed);
                if last_obs == 0 || now_ns.saturating_sub(last_obs) >= EXACT_WFQ_ACTIVE_DEBOUNCE_NS
                {
                    self.spare_root.last_obs_ns.fetch_max(stamp, Ordering::Release);
                }
                now_ns.saturating_sub(since) >= EXACT_WFQ_SPARE_HOLD_NS
            }
        } else if since != 0 {
            let last_obs = self.spare_root.last_obs_ns.load(Ordering::Relaxed);
            if last_obs == 0 || now_ns.saturating_sub(last_obs) >= EXACT_WFQ_ACTIVE_DEBOUNCE_NS {
                self.spare_root.last_obs_ns.fetch_max(stamp, Ordering::Release);
            }
            now_ns.saturating_sub(since) >= EXACT_WFQ_SPARE_HOLD_NS
        } else {
            false
        };

        if !sustained_spare {
            self.clear_overflow_state();
            return SpareRootMode::default();
        }

        // Tier-2 overflow-spare stage:
        // - Arms when `proj_avail >= overflow_water` holds for `100 us`.
        // - While arming (`elapsed < 100 us`), tolerates brief (< 30 us)
        //   synchronous Phase-1/capped-worker bursts dipping `< high_water`
        //   while clearing promptly if Tier-1 saturates `< high_water` for
        //   `>= 30 us` (e.g. Shape 5).
        // - Once armed, stays armed until `sustained_spare` clears (`>= 30 us`
        //   sustained `< low_water`), so Tier-2 peers draining to `tier1_floor`
        //   or BE reclaiming idle surplus never self-disarm into 100 us dead
        //   zones.
        let ovf = self.spare_root.overflow_since_ns.load(Ordering::Acquire);
        let tier2_armed = ovf != 0 && now_ns.saturating_sub(ovf) >= EXACT_WFQ_SPARE_HOLD_NS;
        let sustained_tier2_spare = if !tier2_armed {
            if proj_avail >= overflow_water {
                if ovf == 0 {
                    let _ = self.spare_root.overflow_since_ns.compare_exchange(
                        0,
                        stamp,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    );
                }
                let ob = self
                    .spare_root
                    .overflow_below_since_ns
                    .load(Ordering::Acquire);
                Self::clear_u64_cas(&self.spare_root.overflow_below_since_ns, ob);
                false
            } else if proj_avail < high_water {
                if ovf != 0 {
                    let ob = self
                        .spare_root
                        .overflow_below_since_ns
                        .load(Ordering::Acquire);
                    if ob == 0 {
                        let _ = self.spare_root.overflow_below_since_ns.compare_exchange(
                            0,
                            stamp,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        );
                    } else if now_ns.saturating_sub(ob) >= EXACT_WFQ_CONGESTED_CLEAR_NS {
                        Self::clear_u64_cas(&self.spare_root.overflow_since_ns, ovf);
                        Self::clear_u64_cas(&self.spare_root.overflow_below_since_ns, ob);
                    }
                }
                false
            } else {
                let ob = self
                    .spare_root
                    .overflow_below_since_ns
                    .load(Ordering::Acquire);
                Self::clear_u64_cas(&self.spare_root.overflow_below_since_ns, ob);
                false
            }
        } else {
            let ob = self
                .spare_root
                .overflow_below_since_ns
                .load(Ordering::Acquire);
            Self::clear_u64_cas(&self.spare_root.overflow_below_since_ns, ob);
            true
        };

        SpareRootMode {
            sustained_spare: true,
            sustained_tier2_spare,
        }
    }

    /// Cheap single-load check whether the Schmitt trigger is currently armed.
    #[inline]
    pub(in crate::afxdp) fn spare_armed(&self) -> bool {
        self.spare_root.spare_since_ns.load(Ordering::Relaxed) != 0
    }

    /// Observe a post-acquire pool state when `spare_armed()` is true, using
    /// CAS-guarded transitions and clearing `congested_since_ns` when
    /// `proj_avail >= low_water`.
    #[inline]
    pub(in crate::afxdp) fn clear_spare_if_below(&self, proj_avail: u64, low_water: u64, now_ns: u64) {
        if proj_avail >= low_water {
            let cong = self.spare_root.congested_since_ns.load(Ordering::Acquire);
            if cong != 0 {
                Self::clear_u64_cas(&self.spare_root.congested_since_ns, cong);
            }
            return;
        }
        let since = self.spare_root.spare_since_ns.load(Ordering::Acquire);
        if since == 0 {
            return;
        }
        if now_ns.saturating_sub(since) < EXACT_WFQ_SPARE_HOLD_NS {
            Self::clear_u64_cas(&self.spare_root.spare_since_ns, since);
            let cong = self.spare_root.congested_since_ns.load(Ordering::Acquire);
            Self::clear_u64_cas(&self.spare_root.congested_since_ns, cong);
            self.clear_overflow_state();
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
                Self::clear_u64_cas(&self.spare_root.spare_since_ns, since);
                Self::clear_u64_cas(&self.spare_root.congested_since_ns, cong);
                self.clear_overflow_state();
            }
        }
    }

    /// Advance primary (`wfq_spare == false`) or spare (`wfq_spare == true`)
    /// virtual time for `queue_idx` after committing `sent_bytes` at `now_ns`.
    ///
    /// - Delta: `((sent_bytes * 1e9) / rate_bytes).max(1)`.
    /// - Uses saturating CAS add (never wraps `u64::MAX`) and debounced
    ///   `fetch_max` timestamp updates.
    /// - Spare mode NEVER mutates `vtime_ns`, preserving `< 40 us` recovery
    ///   when a TX-capped peer uncorks; refreshes `last_active_ns` via
    ///   `fetch_max` (debounced 50 us) when `vtime_ns > 0` so active
    ///   waiting-tier classes stay fresh without flickering every 2 ms.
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
            record_vtime_slot(
                &slot.spare_vtime_ns,
                &slot.last_spare_ns,
                delta_ns,
                floor,
                now_ns,
                stamp,
            );
            // Keep `last_active_ns` fresh while actively sending in spare mode
            // without touching `vtime_ns`, so waiting-tier membership never
            // expires at 2 ms.
            let cur_ts = slot.last_active_ns.load(Ordering::Acquire);
            if slot.vtime_ns.load(Ordering::Acquire) > 0
                && (cur_ts == 0 || now_ns.saturating_sub(cur_ts) >= EXACT_WFQ_ACTIVE_DEBOUNCE_NS)
            {
                slot.last_active_ns.fetch_max(stamp, Ordering::Release);
            }
        } else {
            record_vtime_slot(
                &slot.vtime_ns,
                &slot.last_active_ns,
                delta_ns,
                floor,
                now_ns,
                stamp,
            );
        }
    }
}

impl super::lease::SharedCoSRootLease {
    /// #19091: read-only projection of available root tokens at `now_ns`
    /// (2 plain Acquire loads, zero CASes, zero cache-line writes).
    /// Loads `last_refill_ns` BEFORE `credits` (matching
    /// `refill_shared_cos_lease_state` write order) and clamps the u128 refill
    /// term to `cap` before casting to `u64`.
    #[inline]
    pub(in crate::afxdp) fn projected_available_tokens(&self, now_ns: u64) -> u64 {
        let last_refill_ns = self.state.last_refill_ns.load(Ordering::Acquire);
        let credits = self.state.credits.load(Ordering::Acquire);
        let (available_tokens, outstanding_leased_tokens) =
            super::lease::unpack_shared_cos_lease_credits(credits);
        let cap = self
            .config
            .burst_bytes
            .saturating_sub(outstanding_leased_tokens);
        if last_refill_ns == 0 || now_ns <= last_refill_ns || self.config.rate_bytes == 0 {
            return available_tokens.min(cap);
        }
        let elapsed_ns = now_ns - last_refill_ns;
        let added = ((elapsed_ns as u128).saturating_mul(self.config.rate_bytes as u128)
            / 1_000_000_000u128)
            .min(cap as u128) as u64;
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
    use crate::afxdp::types::shared_cos_lease::backlog::{
        RecentExactActivity, SharedCoSExactBacklog,
    };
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
    fn exact_fair_idle_wakeup_rebase_stale_high_and_saturation_19091() {
        let state = ExactOversubFairState::new();
        let mask = ExactDemandQueueMask::EMPTY.with_queue(0).with_queue(1);
        let t0 = 10_000_000u64;

        // Class 0 commits at t0: advances from 1 by 12000 * 1e9 / 24G = 4000 ns.
        state.record_commit(0, 12_000, 24 * GBIT, false, 1, t0);
        assert_eq!(state.vtime_snapshot(0), (4_001, t0));
        assert_eq!(state.global_v_min(mask, t0 + 100_000), Some(4_001));

        // Class 1 wakes up from 0 while class 0 is at 504_001: rebases via
        // fetch_max to floor (504_001) instead of starting from 0.
        state.record_commit(0, 1_500_000, 24 * GBIT, false, 1, t0 + 100_000);
        let (v0, _) = state.vtime_snapshot(0);
        assert_eq!(v0, 504_001);
        state.record_commit(1, 10_500, 21 * GBIT, false, v0, t0 + 100_000);
        let (v1, _) = state.vtime_snapshot(1);
        assert_eq!(v1, v0 + 4_000);

        // Class 0 goes idle for > 2 ms while class 1 keeps advancing: class 0
        // is excluded from global_v_min.
        let t_stale = t0 + 100_000 + EXACT_WFQ_STALE_NS + 1_000;
        state.record_commit(1, 21_000, 21 * GBIT, false, v1, t_stale);
        let (v1_now, _) = state.vtime_snapshot(1);
        assert_eq!(state.global_v_min(mask, t_stale), Some(v1_now));

        // Class 0 wakes up stale-behind: rebases to v1_now (no burst credit).
        state.record_commit(0, 12_000, 24 * GBIT, false, v1_now, t_stale);
        assert_eq!(state.vtime_snapshot(0), (v1_now + 4_000, t_stale));

        // Stale-high down-reset: class 0 sits at v > floor and goes stale (> 2 ms),
        // then wakes up against a lower floor -> resets cleanly to floor + delta.
        let t_stale_high = t_stale + EXACT_WFQ_STALE_NS + 5_000;
        state.record_commit(0, 12_000, 24 * GBIT, false, 100_000, t_stale_high);
        assert_eq!(state.vtime_snapshot(0), (104_000, t_stale_high));

        // Saturating add near u64::MAX: never wraps back to 0.
        let slot = &state.classes[2];
        slot.vtime_ns.store(u64::MAX - 10, Ordering::Release);
        slot.last_active_ns.store(t_stale_high, Ordering::Release);
        state.record_commit(2, 12_000, 24 * GBIT, false, 1, t_stale_high + 100);
        assert_eq!(state.vtime_snapshot(2).0, u64::MAX);
    }

    #[test]
    fn exact_fair_spare_vtime_isolation_preserves_primary_vtime_19091() {
        let state = ExactOversubFairState::new();
        let mask = ExactDemandQueueMask::EMPTY
            .with_queue(0)
            .with_queue(1)
            .with_queue(2);
        let t0 = 50_000_000u64;

        state.record_commit(0, 300_000, 24 * GBIT, false, 1, t0);
        state.record_commit(1, 105_000, 21 * GBIT, false, 100_001, t0);
        state.record_commit(2, 90_000, 18 * GBIT, false, 100_001, t0);
        let (v1_before, _) = state.vtime_snapshot(1);
        let (v2_before, _) = state.vtime_snapshot(2);
        assert!(v1_before > 100_001 + EXACT_WFQ_LAG_NS);
        assert!(v2_before > 100_001 + EXACT_WFQ_LAG_NS);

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
    fn exact_fair_schmitt_trigger_two_stage_stale_reset_and_zero_cas_19091() {
        let lease = SharedCoSRootLease::new(25 * GBIT, 96_000, 6);
        let fair = lease.exact_oversub_fair().expect("shaped root has exact_fair");

        // Drain root completely and verify projected_available_tokens does ZERO CASes
        // and never overflows on multi-year elapsed gaps.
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
        assert_eq!(lease.projected_available_tokens(u64::MAX), 96_000);
        assert_eq!(
            lease_cas_probe::take(),
            0,
            "projected_available_tokens must perform zero CASes"
        );

        // 50 us poll refills briefly reach high_water=72_000 then drain < low_water=24_000:
        // must NEVER trip sustained_spare.
        for poll in 0..10u64 {
            let t = t0 + poll * 50_000;
            assert!(
                !fair
                    .observe_spare_root(96_000, 72_000, 24_000, 84_000, t)
                    .sustained_spare
            );
            assert!(
                !fair
                    .observe_spare_root(0, 72_000, 24_000, 84_000, t + 1_000)
                    .sustained_spare
            );
        }

        // Sustained Tier-1 spare -> Tier-2 overflow (surviving a brief 10 us
        // synchronous burst dip < high_water) -> brief dip recovery ->
        // 30 us congestion clear -> stale-gap reset after > 2 ms idle.
        let t_arm = t0 + 1_000_000;
        assert!(
            !fair
                .observe_spare_root(80_000, 72_000, 24_000, 84_000, t_arm)
                .sustained_spare
        );
        assert!(
            !fair
                .observe_spare_root(60_000, 72_000, 24_000, 84_000, t_arm + 50_000)
                .sustained_spare
        );
        let m1 = fair.observe_spare_root(
            88_000,
            72_000,
            24_000,
            84_000,
            t_arm + EXACT_WFQ_SPARE_HOLD_NS,
        );
        assert!(m1.sustained_spare && !m1.sustained_tier2_spare);
        // Brief 10 us dip to 48 KB while arming Tier 2 must NOT reset Tier 2.
        assert!(
            !fair
                .observe_spare_root(
                    48_000,
                    72_000,
                    24_000,
                    84_000,
                    t_arm + EXACT_WFQ_SPARE_HOLD_NS + 20_000,
                )
                .sustained_tier2_spare
        );
        assert!(
            !fair
                .observe_spare_root(
                    90_000,
                    72_000,
                    24_000,
                    84_000,
                    t_arm + EXACT_WFQ_SPARE_HOLD_NS + 30_000,
                )
                .sustained_tier2_spare
        );
        let m2 = fair.observe_spare_root(
            90_000,
            72_000,
            24_000,
            84_000,
            t_arm + 2 * EXACT_WFQ_SPARE_HOLD_NS,
        );
        assert!(m2.sustained_spare && m2.sustained_tier2_spare);

        // Brief 10 us dip below low_water pauses spare without disarming, and
        // `clear_spare_if_below(>= low_water)` clears congestion debounce.
        fair.clear_spare_if_below(10_000, 24_000, t_arm + 210_000);
        fair.clear_spare_if_below(75_000, 24_000, t_arm + 220_000);
        assert!(
            fair.observe_spare_root(75_000, 72_000, 24_000, 84_000, t_arm + 225_000)
                .sustained_spare
        );

        // Idle gap > EXACT_WFQ_STALE_NS resets stale armed trigger so packet 1
        // of a new episode cannot bypass the 100 us hold.
        let t_new_ep = t_arm + 225_000 + EXACT_WFQ_STALE_NS + 10_000;
        assert!(
            !fair
                .observe_spare_root(96_000, 72_000, 24_000, 84_000, t_new_ep)
                .sustained_spare
        );

        // Sustained 30 us congestion clears spare mode cleanly.
        let t_c = t_new_ep + EXACT_WFQ_SPARE_HOLD_NS;
        assert!(
            fair.observe_spare_root(80_000, 72_000, 24_000, 84_000, t_c)
                .sustained_spare
        );
        assert!(
            fair.observe_spare_root(10_000, 72_000, 24_000, 84_000, t_c + 1_000)
                .sustained_spare
        );
        assert!(
            !fair
                .observe_spare_root(
                    10_000,
                    72_000,
                    24_000,
                    84_000,
                    t_c + 1_000 + EXACT_WFQ_CONGESTED_CLEAR_NS
                )
                .sustained_spare
        );
    }

    #[test]
    fn peer_exact_demand_and_recent_masks_handles_overflow_sentinel_19091() {
        let backlog = SharedCoSExactBacklog::new(4);
        let now = 10_000_000u64;
        backlog.publish_demand(1, 3000, ExactDemandQueueMask::EMPTY.with_queue(0));
        backlog.publish_recent_exact_activity(
            2,
            RecentExactActivity {
                rate_bytes: 3 * GBIT,
                single_queue_idx: Some(20),
                multi_mask_lo16: u16::MAX,
            },
            now,
        );
        // Slot 3 has valid low-16 multi-queue mask (q1 + q2).
        backlog.publish_recent_exact_activity(
            3,
            RecentExactActivity {
                rate_bytes: 10 * GBIT,
                single_queue_idx: None,
                multi_mask_lo16: (1 << 1) | (1 << 2),
            },
            now,
        );
        // Slot 4 carries the u16::MAX overflow sentinel (queue >= 16 participated
        // in a multi-queue slot): must NOT fabricate idle bits 0..15.
        backlog.publish_recent_exact_activity(
            4,
            RecentExactActivity {
                rate_bytes: 10 * GBIT,
                single_queue_idx: None,
                multi_mask_lo16: u16::MAX,
            },
            now,
        );
        let (demand, recent) = backlog.peer_exact_demand_and_recent_masks(0, now + 500_000);
        assert!(demand.counts(0) && !demand.counts(1));
        assert!(recent.counts(20), "single_queue_idx >= 16 stays exact");
        assert!(recent.counts(1) && recent.counts(2));
        assert!(!recent.counts(0) && !recent.counts(3) && !recent.counts(15));
    }
}
