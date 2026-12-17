//! Armable per-stage RDTSCP cycle profiler and unified `ObservabilityHub` (`#19586`).
//!
//! Hot-path invariants:
//! - `ObservabilityHub::any_armed_mask()` executes a single relaxed `AtomicU8`
//!   load directly from cache-line 0 (inline `#[repr(C, align(64))]`, zero
//!   pointer chase) shared read-only (MESI S) across all workers. When all
//!   three tools (capture, trace, profiler) are disarmed, every worker takes
//!   one predicted-not-taken branch -> 0ns regression.
//! - Uses `cold_path_hist::{sample_tsc_start, sample_tsc_end}` (`LFENCE; RDTSCP`
//!   and `RDTSCP; LFENCE`) on x86_64 when invariant TSC + RDTSCP are attested,
//!   with monotonic nanosecond fallback on non-x86_64 or non-invariant hosts.
//!   Adds zero `unsafe` blocks.
//! - Sampled stride (power-of-two mask, e.g. 1-in-16 batches/spans) applies
//!   consistently across both RX batch spans and TX/rewrite/CoS spans.
//! - Auto-disarms via session-guarded CAS (`armed_session`) so an expiring
//!   worker from session N can never clear session N+1's armed state or mask.

use super::capture::{
    CaptureDrainResult, CaptureHub, CaptureSessionConfig, CaptureStatusSnapshot,
    sync_observability_mask_bit,
};
use super::cold_path_hist::{
    ClockSource, calibrate_ns_per_tsc_q32, probe_clock_source, sample_tsc_end, sample_tsc_start,
};
use super::neighbor::monotonic_nanos;
use super::trace::{PacketTraceBuilder, TraceHub, TraceSessionConfig, TraceSnapshot};
use arc_swap::ArcSwap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

pub(crate) const OBS_BIT_CAPTURE: u8 = 1 << 0;
pub(crate) const OBS_BIT_TRACE: u8 = 1 << 1;
pub(crate) const OBS_BIT_PROFILE: u8 = 1 << 2;

/// Aligned with `crate::nat::MAX_NAT_HOLDER_WORKERS` (128) so no valid worker
/// ever aliases another worker's cache line.
pub(crate) const MAX_PROFILE_WORKERS: usize = crate::nat::MAX_NAT_HOLDER_WORKERS as usize;
pub(crate) const DEFAULT_PROFILE_STRIDE: u32 = 16;
pub(crate) const MAX_PROFILE_STRIDE: u32 = 1024;
pub(crate) const DEFAULT_PROFILE_TIMEOUT_SECS: u64 = 60;
pub(crate) const MAX_PROFILE_TIMEOUT_SECS: u64 = 600;

/// Process-wide one-shot hardware timer calibration so calibration never runs
/// repeatedly or sleeps while holding the `ServerState` mutex.
static PROCESS_TIMER_CALIBRATION: OnceLock<TimerCalibration> = OnceLock::new();

/// Hot-path forwarding pipeline stages attributed by the cycle profiler.
#[repr(usize)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProfileStage {
    RxPoll = 0,
    Parse = 1,
    SessionLookup = 2,
    Filter = 3,
    Nat = 4,
    Fib = 5,
    Rewrite = 6,
    CosTx = 7,
}

impl ProfileStage {
    pub(crate) const COUNT: usize = 8;

    pub(crate) const ALL: [Self; Self::COUNT] = [
        Self::RxPoll,
        Self::Parse,
        Self::SessionLookup,
        Self::Filter,
        Self::Nat,
        Self::Fib,
        Self::Rewrite,
        Self::CosTx,
    ];

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::RxPoll => "rx_poll",
            Self::Parse => "parse",
            Self::SessionLookup => "session_lookup",
            Self::Filter => "filter",
            Self::Nat => "nat",
            Self::Fib => "fib",
            Self::Rewrite => "rewrite",
            Self::CosTx => "cos_tx",
        }
    }
}

/// Calibrated timer parameters captured once per process.
#[derive(Clone, Copy, Debug)]
pub(in crate::afxdp) struct TimerCalibration {
    pub(in crate::afxdp) clock_source: ClockSource,
    /// Q32 fixed-point nanoseconds per raw tick (`(ticks * ns_per_tick_q32) >> 32`).
    /// For `ClockSource::ClockGettime`, 1 tick = 1 ns so `ns_per_tick_q32 = 1 << 32`.
    pub(in crate::afxdp) ns_per_tick_q32: u64,
    /// Median empty-bracket `end - start` cost in raw ticks (matching `cold_path_hist.rs`).
    pub(in crate::afxdp) bracket_overhead_ticks: u64,
}

impl Default for TimerCalibration {
    fn default() -> Self {
        Self {
            clock_source: ClockSource::ClockGettime,
            ns_per_tick_q32: 1u64 << 32,
            bracket_overhead_ticks: 0,
        }
    }
}

impl TimerCalibration {
    /// Probe hardware clock source, calibrate TSC->ns multiplier once, and
    /// measure the median empty-bracket overhead.
    pub(crate) fn calibrate() -> Self {
        let clock_source = probe_clock_source();
        if clock_source == ClockSource::Tsc {
            let q32 = calibrate_ns_per_tsc_q32();
            if q32 > 0 {
                let overhead = calibrate_bracket_ticks(ClockSource::Tsc);
                return Self {
                    clock_source: ClockSource::Tsc,
                    ns_per_tick_q32: q32,
                    bracket_overhead_ticks: overhead,
                };
            }
        }
        let overhead = calibrate_bracket_ticks(ClockSource::ClockGettime);
        Self {
            clock_source: ClockSource::ClockGettime,
            ns_per_tick_q32: 1u64 << 32,
            bracket_overhead_ticks: overhead,
        }
    }

    /// Return the process-wide cached calibration, computing it at most once.
    /// Call outside any mutex before arming the profiler.
    pub(crate) fn cached() -> Self {
        *PROCESS_TIMER_CALIBRATION.get_or_init(Self::calibrate)
    }

    pub(in crate::afxdp) fn from_worker_calibration(
        clock_source: ClockSource,
        ns_per_tsc_q32: u64,
    ) -> Self {
        if clock_source == ClockSource::Tsc && ns_per_tsc_q32 > 0 {
            let overhead = calibrate_bracket_ticks(ClockSource::Tsc);
            Self {
                clock_source: ClockSource::Tsc,
                ns_per_tick_q32: ns_per_tsc_q32,
                bracket_overhead_ticks: overhead,
            }
        } else {
            let overhead = calibrate_bracket_ticks(ClockSource::ClockGettime);
            Self {
                clock_source: ClockSource::ClockGettime,
                ns_per_tick_q32: 1u64 << 32,
                bracket_overhead_ticks: overhead,
            }
        }
    }

    #[inline]
    pub(crate) fn ticks_to_ns(&self, ticks: f64) -> f64 {
        let factor = (self.ns_per_tick_q32 as f64) / ((1u64 << 32) as f64);
        ticks * factor
    }

    pub(crate) fn tsc_ghz(&self) -> f64 {
        if self.clock_source != ClockSource::Tsc || self.ns_per_tick_q32 == 0 {
            return 0.0;
        }
        let ns_per_cycle = (self.ns_per_tick_q32 as f64) / ((1u64 << 32) as f64);
        if ns_per_cycle <= 0.0 {
            0.0
        } else {
            1.0 / ns_per_cycle
        }
    }
}

/// Ensure process-wide timer calibration has completed without holding locks.
pub(crate) fn ensure_process_timer_calibrated() {
    let _ = TimerCalibration::cached();
}

/// Read the calibrated profiling clock at the START of a stage span.
///
/// Outlined (`#[cold] #[inline(never)]`) so disarmed hot-path call sites in
/// `poll_binding_process_descriptor_in_view` and `stage_flow_cache_hit` never
/// inline `clock_gettime` / `timespec` stack slots or `lfence; rdtscp`.
#[cold]
#[inline(never)]
pub(in crate::afxdp) fn stage_timer_start(source: ClockSource) -> u64 {
    if source == ClockSource::Tsc {
        sample_tsc_start()
    } else {
        monotonic_nanos()
    }
}

/// Read the calibrated profiling clock at the END of a stage span.
///
/// Outlined (`#[cold] #[inline(never)]`) for the same stack-frame and I-cache
/// reasons as [`stage_timer_start`].
#[cold]
#[inline(never)]
pub(in crate::afxdp) fn stage_timer_end(source: ClockSource) -> u64 {
    if source == ClockSource::Tsc {
        sample_tsc_end()
    } else {
        monotonic_nanos()
    }
}

/// Calibrate the median back-to-back empty bracket cost (rejecting both
/// interrupt spikes and zero-delta anomalies, matching `cold_path_hist.rs`).
pub(in crate::afxdp) fn calibrate_bracket_ticks(source: ClockSource) -> u64 {
    const TRIALS: usize = 1024;
    let mut samples = [0u64; TRIALS];
    for slot in &mut samples {
        let t0 = stage_timer_start(source);
        let t1 = stage_timer_end(source);
        *slot = t1.saturating_sub(t0);
    }
    samples.sort_unstable();
    samples[TRIALS / 2]
}

/// Single stage counter triplet (written only by the owning worker thread).
struct AtomicStageCounter {
    calls: AtomicU64,
    packets: AtomicU64,
    raw_ticks: AtomicU64,
}

impl AtomicStageCounter {
    fn new() -> Self {
        Self {
            calls: AtomicU64::new(0),
            packets: AtomicU64::new(0),
            raw_ticks: AtomicU64::new(0),
        }
    }

    #[inline]
    fn add(&self, calls: u64, packets: u64, raw_ticks: u64) {
        self.calls.fetch_add(calls, Ordering::Relaxed);
        self.packets.fetch_add(packets, Ordering::Relaxed);
        self.raw_ticks.fetch_add(raw_ticks, Ordering::Relaxed);
    }

    fn load(&self) -> (u64, u64, u64) {
        (
            self.calls.load(Ordering::Relaxed),
            self.packets.load(Ordering::Relaxed),
            self.raw_ticks.load(Ordering::Relaxed),
        )
    }
}

/// Cache-line-isolated per-worker stage counters so sibling workers never
/// share a cache line when recording samples.
#[repr(C, align(64))]
struct WorkerStageCounters {
    stages: [AtomicStageCounter; ProfileStage::COUNT],
}

impl WorkerStageCounters {
    fn new() -> Self {
        Self {
            stages: std::array::from_fn(|_| AtomicStageCounter::new()),
        }
    }
}

/// Epoch-tagged bank of cache-line-isolated per-worker stage counters.
///
/// `StageProfileHub::reset()` swaps in a fresh zeroed `ProfileCounterBank`
/// under a strictly newer `epoch` via `ArcSwap::store` so paused workers
/// holding pre-reset `BatchStageAccumulator` or `BindingStageSpan` tokens
/// cannot flush pre-reset cycles into the new epoch (and any concurrent
/// in-flight atomic adds only touch the discarded prior bank).
struct ProfileCounterBank {
    epoch: u64,
    workers: Box<[WorkerStageCounters]>,
}

impl ProfileCounterBank {
    fn new(epoch: u64) -> Self {
        let mut workers = Vec::with_capacity(MAX_PROFILE_WORKERS);
        for _ in 0..MAX_PROFILE_WORKERS {
            workers.push(WorkerStageCounters::new());
        }
        Self {
            epoch,
            workers: workers.into_boxed_slice(),
        }
    }
}

/// Opaque span token for standalone TX / rewrite / CoS stage timing.
#[derive(Clone, Copy, Debug)]
pub(in crate::afxdp) struct BindingStageSpan {
    clock_source: ClockSource,
    start_tick: u64,
    epoch: u64,
}

impl BindingStageSpan {
    /// Restart the start timestamp on a fallback rewrite attempt for the SAME
    /// packet without re-advancing `profile_stage_span_seq` (#19692/#19693).
    #[inline]
    pub(in crate::afxdp) fn restart(&mut self) {
        self.start_tick = stage_timer_start(self.clock_source);
    }
}

/// Aggregated per-stage profile statistics returned to control/CLI/REST.
#[derive(Clone, Debug, Default)]
pub(crate) struct StageProfileRow {
    pub stage: &'static str,
    pub calls: u64,
    pub packets: u64,
    pub raw_cycles: u64,
    pub corrected_cycles: u64,
    pub cycles_per_pkt: f64,
    pub ns_per_pkt: f64,
    pub cpu_share_pct: f64,
}

/// Complete profiler snapshot returned by `show dataplane profile`.
#[derive(Clone, Debug, Default)]
pub(crate) struct StageProfileSnapshot {
    pub armed: bool,
    pub generation: u64,
    pub stride: u32,
    pub clock_source: String,
    pub unit: String,
    pub tsc_ghz: f64,
    pub bracket_overhead_cycles: u64,
    pub remaining_ms: u64,
    pub total_cycles_per_pkt: f64,
    pub total_ns_per_pkt: f64,
    pub stages: Vec<StageProfileRow>,
}

/// Stack-local batch accumulator constructed ONLY when a batch is actively
/// sampled (`Option<BatchStageAccumulator>` is `None` when disarmed so zero
/// stack initialization happens on idle batches).
pub(crate) struct BatchStageAccumulator {
    clock_source: ClockSource,
    epoch: u64,
    calls: [u64; ProfileStage::COUNT],
    packets: [u64; ProfileStage::COUNT],
    raw_ticks: [u64; ProfileStage::COUNT],
}

impl BatchStageAccumulator {
    #[inline]
    pub(in crate::afxdp) fn begin(clock_source: ClockSource, epoch: u64) -> Self {
        Self {
            clock_source,
            epoch,
            calls: [0; ProfileStage::COUNT],
            packets: [0; ProfileStage::COUNT],
            raw_ticks: [0; ProfileStage::COUNT],
        }
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn start_span(&self) -> u64 {
        stage_timer_start(self.clock_source)
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn end_span(&mut self, stage: ProfileStage, start_tick: u64, packets: u64) {
        if packets == 0 {
            return;
        }
        let end_tick = stage_timer_end(self.clock_source);
        let idx = stage as usize;
        self.calls[idx] = self.calls[idx].saturating_add(1);
        self.packets[idx] = self.packets[idx].saturating_add(packets);
        self.raw_ticks[idx] =
            self.raw_ticks[idx].saturating_add(end_tick.saturating_sub(start_tick));
    }

    #[inline]
    pub(crate) fn flush(self, hub: &StageProfileHub, worker_id: u32) {
        let bank = hub.bank.load();
        if bank.epoch != self.epoch {
            return;
        }
        let Some(slot) = bank.workers.get(worker_id as usize) else {
            return;
        };
        for i in 0..ProfileStage::COUNT {
            if self.calls[i] > 0 {
                slot.stages[i].add(self.calls[i], self.packets[i], self.raw_ticks[i]);
            }
        }
    }
}

/// Shared coordinator-owned per-stage cycle profiler hub.
#[repr(C, align(64))]
pub(crate) struct StageProfileHub {
    /// `0` when disarmed; active `generation` (> 0) when armed.
    armed_session: AtomicU64,
    generation: AtomicU64,
    reset_epoch: AtomicU64,
    stride_mask: AtomicU32,
    deadline_ns: AtomicU64,
    clock_source: AtomicU8,
    calibration_published: AtomicBool,
    ns_per_tick_q32: AtomicU64,
    bracket_overhead_ticks: AtomicU64,
    bank: ArcSwap<ProfileCounterBank>,
}

impl std::fmt::Debug for StageProfileHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StageProfileHub")
            .field("armed_session", &self.armed_session.load(Ordering::Relaxed))
            .field("generation", &self.generation.load(Ordering::Relaxed))
            .field("reset_epoch", &self.reset_epoch.load(Ordering::Relaxed))
            .field("stride", &(self.stride_mask.load(Ordering::Relaxed) + 1))
            .finish()
    }
}

impl StageProfileHub {
    pub(crate) fn new() -> Self {
        Self {
            armed_session: AtomicU64::new(0),
            generation: AtomicU64::new(0),
            reset_epoch: AtomicU64::new(1),
            stride_mask: AtomicU32::new(DEFAULT_PROFILE_STRIDE - 1),
            deadline_ns: AtomicU64::new(0),
            clock_source: AtomicU8::new(ClockSource::Unset as u8),
            calibration_published: AtomicBool::new(false),
            ns_per_tick_q32: AtomicU64::new(1u64 << 32),
            bracket_overhead_ticks: AtomicU64::new(0),
            bank: ArcSwap::from_pointee(ProfileCounterBank::new(1)),
        }
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn is_armed(&self) -> bool {
        self.armed_session.load(Ordering::Relaxed) != 0
    }

    #[inline]
    fn disarm_if_session(&self, expected_sid: u64, shared_mask: Option<&AtomicU8>) -> bool {
        if expected_sid == 0 {
            return false;
        }
        let won = self
            .armed_session
            .compare_exchange(expected_sid, 0, Ordering::SeqCst, Ordering::Acquire)
            .is_ok();
        if won {
            sync_observability_mask_bit(&self.armed_session, shared_mask, OBS_BIT_PROFILE);
        }
        won
    }

    /// Record calibrated TSC/clock parameters exactly once (coordinated via
    /// `calibration_published` CAS so concurrent workers never overwrite).
    pub(in crate::afxdp) fn publish_calibration_once(&self, cal: TimerCalibration) {
        if self
            .calibration_published
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        self.ns_per_tick_q32
            .store(cal.ns_per_tick_q32, Ordering::Relaxed);
        self.bracket_overhead_ticks
            .store(cal.bracket_overhead_ticks, Ordering::Relaxed);
        self.clock_source
            .store(cal.clock_source.as_u8(), Ordering::Release);
    }

    #[cfg(test)]
    pub(in crate::afxdp) fn publish_calibration(&self, cal: TimerCalibration) {
        self.ns_per_tick_q32
            .store(cal.ns_per_tick_q32, Ordering::Relaxed);
        self.bracket_overhead_ticks
            .store(cal.bracket_overhead_ticks, Ordering::Relaxed);
        self.clock_source
            .store(cal.clock_source.as_u8(), Ordering::Release);
        self.calibration_published.store(true, Ordering::Release);
    }

    pub(in crate::afxdp) fn calibration(&self) -> TimerCalibration {
        let cs = match self.clock_source.load(Ordering::Acquire) {
            1 => ClockSource::Tsc,
            2 => ClockSource::ClockGettime,
            _ => ClockSource::Unset,
        };
        if cs == ClockSource::Unset {
            return TimerCalibration::default();
        }
        TimerCalibration {
            clock_source: cs,
            ns_per_tick_q32: self.ns_per_tick_q32.load(Ordering::Relaxed),
            bracket_overhead_ticks: self.bracket_overhead_ticks.load(Ordering::Relaxed),
        }
    }

    /// Arm the profiler with power-of-two sampling stride and auto-disarm timeout.
    pub(crate) fn arm_with_mask(
        &self,
        stride: u32,
        timeout_secs: u64,
        reset_counters: bool,
        now_ns: u64,
        shared_mask: Option<&AtomicU8>,
    ) -> u64 {
        if self.clock_source.load(Ordering::Acquire) == ClockSource::Unset as u8 {
            self.publish_calibration_once(TimerCalibration::cached());
        }
        if reset_counters {
            self.reset();
        }
        let eff_stride = if stride == 0 {
            DEFAULT_PROFILE_STRIDE
        } else {
            stride.clamp(1, MAX_PROFILE_STRIDE).next_power_of_two()
        };
        let eff_timeout = if timeout_secs == 0 {
            DEFAULT_PROFILE_TIMEOUT_SECS
        } else {
            timeout_secs.min(MAX_PROFILE_TIMEOUT_SECS)
        };
        self.stride_mask.store(eff_stride - 1, Ordering::Release);
        self.deadline_ns.store(
            now_ns.saturating_add(eff_timeout.saturating_mul(1_000_000_000)),
            Ordering::Release,
        );
        let mut generation = self
            .generation
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1);
        if generation == 0 {
            generation = self
                .generation
                .fetch_add(1, Ordering::AcqRel)
                .wrapping_add(1);
        }
        self.armed_session.store(generation, Ordering::SeqCst);
        sync_observability_mask_bit(&self.armed_session, shared_mask, OBS_BIT_PROFILE);
        generation
    }

    #[cfg(test)]
    pub(crate) fn arm(
        &self,
        stride: u32,
        timeout_secs: u64,
        reset_counters: bool,
        now_ns: u64,
    ) -> u64 {
        self.arm_with_mask(stride, timeout_secs, reset_counters, now_ns, None)
    }

    pub(crate) fn disarm_with_mask(&self, shared_mask: Option<&AtomicU8>) {
        let cur = self.armed_session.load(Ordering::Acquire);
        if cur != 0 {
            self.disarm_if_session(cur, shared_mask);
        }
    }

    pub(crate) fn reset(&self) {
        let mut new_epoch = self
            .reset_epoch
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1);
        if new_epoch == 0 {
            new_epoch = self
                .reset_epoch
                .fetch_add(1, Ordering::AcqRel)
                .wrapping_add(1);
        }
        let fresh = Arc::new(ProfileCounterBank::new(new_epoch));
        // Guard against out-of-order concurrent reset() calls replacing a newer
        // bank with an older epoch.
        self.bank.rcu(|cur| {
            if new_epoch != cur.epoch && new_epoch.wrapping_sub(cur.epoch) < (1u64 << 63) {
                Arc::clone(&fresh)
            } else {
                Arc::clone(cur)
            }
        });
    }

    #[inline]
    pub(crate) fn check_expiry_with_mask(
        &self,
        now_ns: u64,
        shared_mask: Option<&AtomicU8>,
    ) -> bool {
        let sid = self.armed_session.load(Ordering::Acquire);
        if sid == 0 {
            return false;
        }
        if now_ns >= self.deadline_ns.load(Ordering::Acquire) {
            self.disarm_if_session(sid, shared_mask);
            return false;
        }
        true
    }

    /// Begin a batch profiler accumulator if armed, unexpired, and selected by
    /// the power-of-two batch stride mask. Returns `None` without initializing
    /// any stack accumulator arrays on disarmed/unsampled batches.
    #[inline]
    pub(crate) fn maybe_begin_batch_with_mask(
        &self,
        batch_seq: u64,
        now_ns: u64,
        shared_mask: Option<&AtomicU8>,
    ) -> Option<BatchStageAccumulator> {
        let sid = self.armed_session.load(Ordering::Acquire);
        if sid == 0 {
            return None;
        }
        if now_ns >= self.deadline_ns.load(Ordering::Acquire) {
            self.disarm_if_session(sid, shared_mask);
            return None;
        }
        let mask = self.stride_mask.load(Ordering::Acquire) as u64;
        if (batch_seq & mask) != 0 {
            return None;
        }
        let cs = match self.clock_source.load(Ordering::Acquire) {
            1 => ClockSource::Tsc,
            _ => ClockSource::ClockGettime,
        };
        let epoch = self.bank.load().epoch;
        Some(BatchStageAccumulator::begin(cs, epoch))
    }

    #[cfg(test)]
    pub(crate) fn maybe_begin_batch(
        &self,
        batch_seq: u64,
        now_ns: u64,
    ) -> Option<BatchStageAccumulator> {
        self.maybe_begin_batch_with_mask(batch_seq, now_ns, None)
    }

    /// Directly record a single sampled stage span into the current counter bank.
    #[cfg(test)]
    #[inline]
    pub(crate) fn record_stage(
        &self,
        worker_id: u32,
        stage: ProfileStage,
        packets: u64,
        raw_ticks: u64,
    ) {
        if packets == 0 {
            return;
        }
        let bank = self.bank.load();
        let Some(slot) = bank.workers.get(worker_id as usize) else {
            return;
        };
        slot.stages[stage as usize].add(1, packets, raw_ticks);
    }

    /// Directly record a single sampled stage span only if `epoch` still matches
    /// the active counter bank (discarding pre-reset TX/CoS spans lock-free).
    #[inline]
    pub(crate) fn record_stage_for_epoch(
        &self,
        worker_id: u32,
        stage: ProfileStage,
        packets: u64,
        raw_ticks: u64,
        epoch: u64,
    ) {
        if packets == 0 {
            return;
        }
        let bank = self.bank.load();
        if bank.epoch != epoch {
            return;
        }
        let Some(slot) = bank.workers.get(worker_id as usize) else {
            return;
        };
        slot.stages[stage as usize].add(1, packets, raw_ticks);
    }

    /// Aggregate per-stage stats across all workers with calibrated overhead
    /// subtraction, total-CPU share weighted by `corrected_cycles`, and
    /// ingress-normalized total cycles/ns per packet.
    pub(crate) fn snapshot_with_mask(
        &self,
        now_ns: u64,
        shared_mask: Option<&AtomicU8>,
    ) -> StageProfileSnapshot {
        let armed = self.check_expiry_with_mask(now_ns, shared_mask);
        let cal = self.calibration();
        let overhead = cal.bracket_overhead_ticks;

        let bank = self.bank.load();
        let mut rows = Vec::with_capacity(ProfileStage::COUNT);
        let mut total_corrected: u128 = 0;
        let mut parse_packets: u64 = 0;
        let mut rx_poll_packets: u64 = 0;
        let mut max_stage_packets: u64 = 0;

        for stage in ProfileStage::ALL {
            let idx = stage as usize;
            let mut calls = 0u64;
            let mut packets = 0u64;
            let mut raw = 0u64;
            for w in bank.workers.iter() {
                let (c, p, r) = w.stages[idx].load();
                calls = calls.saturating_add(c);
                packets = packets.saturating_add(p);
                raw = raw.saturating_add(r);
            }
            let corrected = raw.saturating_sub(overhead.saturating_mul(calls));
            let cycles_per_pkt = if packets > 0 {
                (corrected as f64) / (packets as f64)
            } else {
                0.0
            };
            let ns_per_pkt = cal.ticks_to_ns(cycles_per_pkt);
            total_corrected = total_corrected.saturating_add(u128::from(corrected));
            if stage == ProfileStage::Parse {
                parse_packets = packets;
            } else if stage == ProfileStage::RxPoll {
                rx_poll_packets = packets;
            }
            if packets > max_stage_packets {
                max_stage_packets = packets;
            }
            rows.push(StageProfileRow {
                stage: stage.as_str(),
                calls,
                packets,
                raw_cycles: raw,
                corrected_cycles: corrected,
                cycles_per_pkt,
                ns_per_pkt,
                cpu_share_pct: 0.0,
            });
        }

        if total_corrected > 0 {
            let denom = total_corrected as f64;
            for row in &mut rows {
                row.cpu_share_pct = ((row.corrected_cycles as f64) * 100.0) / denom;
            }
        }
        let base_packets = if parse_packets > 0 {
            parse_packets
        } else if rx_poll_packets > 0 {
            rx_poll_packets
        } else {
            max_stage_packets
        };
        let total_cycles_per_pkt = if base_packets > 0 {
            (total_corrected as f64) / (base_packets as f64)
        } else {
            0.0
        };
        let total_ns_per_pkt = cal.ticks_to_ns(total_cycles_per_pkt);
        rows.sort_by(|a, b| {
            b.corrected_cycles.cmp(&a.corrected_cycles).then_with(|| {
                b.cycles_per_pkt
                    .partial_cmp(&a.cycles_per_pkt)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
        });

        let unit = if cal.clock_source == ClockSource::Tsc {
            "tsc-cycles"
        } else {
            "nanoseconds"
        };
        let deadline = self.deadline_ns.load(Ordering::Acquire);
        StageProfileSnapshot {
            armed,
            generation: self.generation.load(Ordering::Relaxed),
            stride: self.stride_mask.load(Ordering::Acquire) + 1,
            clock_source: cal.clock_source.as_str().to_string(),
            unit: unit.to_string(),
            tsc_ghz: cal.tsc_ghz(),
            bracket_overhead_cycles: overhead,
            remaining_ms: if armed {
                deadline.saturating_sub(now_ns) / 1_000_000
            } else {
                0
            },
            total_cycles_per_pkt,
            total_ns_per_pkt,
            stages: rows,
        }
    }

    #[cfg(test)]
    pub(crate) fn snapshot(&self, now_ns: u64) -> StageProfileSnapshot {
        self.snapshot_with_mask(now_ns, None)
    }
}

/// Cache-line-isolated inline atomic byte for `ObservabilityHub::any_armed`.
#[repr(C, align(64))]
struct PaddedAtomicU8(AtomicU8);

/// Unified observability hub shared by the `Coordinator` and all worker threads.
///
/// Cache-line 0 holds `any_armed` INLINE (zero pointer chase) so the hot packet
/// path executes ONE single relaxed `AtomicU8` load when capture, trace, and
/// profiler are all disarmed.
#[repr(C, align(64))]
pub(crate) struct ObservabilityHub {
    any_armed: PaddedAtomicU8,
    capture: CaptureHub,
    trace: TraceHub,
    profile: StageProfileHub,
}

impl std::fmt::Debug for ObservabilityHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ObservabilityHub")
            .field("any_armed", &self.any_armed.0.load(Ordering::Relaxed))
            .field("capture", &self.capture)
            .field("trace", &self.trace)
            .field("profile", &self.profile)
            .finish()
    }
}

impl ObservabilityHub {
    pub(crate) fn new() -> Self {
        Self {
            any_armed: PaddedAtomicU8(AtomicU8::new(0)),
            capture: CaptureHub::new(),
            trace: TraceHub::new(),
            profile: StageProfileHub::new(),
        }
    }

    /// Single relaxed inline cache-line-0 atomic load checking whether ANY
    /// observability tool is armed.
    #[inline]
    pub(crate) fn any_armed_mask(&self) -> u8 {
        self.any_armed.0.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn is_any_armed(&self) -> bool {
        self.any_armed_mask() != 0
    }

    // ── Capture facade (coherent with inline `any_armed`) ─────────────────

    pub(crate) fn arm_capture(
        &self,
        cfg: CaptureSessionConfig,
        worker_count: usize,
        now_ns: u64,
    ) -> Result<u64, String> {
        self.capture
            .arm_with_mask(cfg, worker_count, now_ns, Some(&self.any_armed.0))
    }

    pub(crate) fn disarm_capture(&self, session_id: Option<u64>) -> bool {
        self.capture
            .disarm_with_mask(session_id, Some(&self.any_armed.0))
    }

    #[inline]
    pub(crate) fn capture_packet(
        &self,
        worker_id: u32,
        ifindex: i32,
        queue_id: u32,
        direction: u8,
        link_type: u16,
        data: &[u8],
        now_ns: u64,
    ) -> bool {
        self.capture.capture_packet_with_mask(
            worker_id,
            ifindex,
            queue_id,
            direction,
            link_type,
            data,
            now_ns,
            Some(&self.any_armed.0),
        )
    }

    pub(crate) fn drain_capture(
        &self,
        expected_session_id: Option<u64>,
        max_packets: usize,
        now_ns: u64,
    ) -> Result<CaptureDrainResult, String> {
        self.capture.drain_with_mask(
            expected_session_id,
            max_packets,
            now_ns,
            Some(&self.any_armed.0),
        )
    }

    pub(crate) fn capture_status(&self, now_ns: u64) -> CaptureStatusSnapshot {
        self.capture
            .status_with_mask(now_ns, Some(&self.any_armed.0))
    }

    // ── Trace facade (coherent with inline `any_armed`) ───────────────────

    pub(crate) fn arm_trace(&self, cfg: TraceSessionConfig, now_ns: u64) -> u64 {
        self.trace
            .arm_with_mask(cfg, now_ns, Some(&self.any_armed.0))
    }

    pub(crate) fn disarm_trace(&self) {
        self.trace.disarm_with_mask(Some(&self.any_armed.0));
    }

    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn maybe_start_trace_packet(
        &self,
        now_ns: u64,
        worker_id: u32,
        ingress_ifindex: i32,
        physical_ingress_ifindex: i32,
        ingress_queue: u32,
        vlan_id: u16,
        ingress_zone_id: u32,
        protocol: u8,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        src_port: u16,
        dst_port: u16,
        pkt_len: u16,
    ) -> Option<PacketTraceBuilder> {
        self.trace.maybe_start_packet_with_mask(
            now_ns,
            worker_id,
            ingress_ifindex,
            physical_ingress_ifindex,
            ingress_queue,
            vlan_id,
            ingress_zone_id,
            protocol,
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            pkt_len,
            Some(&self.any_armed.0),
        )
    }

    #[inline]
    pub(crate) fn commit_trace(&self, builder: PacketTraceBuilder, now_ns: u64) -> bool {
        builder.commit_with_mask(&self.trace, now_ns, Some(&self.any_armed.0))
    }

    pub(crate) fn trace_snapshot(&self, now_ns: u64) -> TraceSnapshot {
        self.trace
            .snapshot_with_mask(now_ns, Some(&self.any_armed.0))
    }

    // ── Profiler facade (coherent with inline `any_armed`) ────────────────

    pub(crate) fn arm_profile(
        &self,
        stride: u32,
        timeout_secs: u64,
        reset_counters: bool,
        now_ns: u64,
    ) -> u64 {
        self.profile.arm_with_mask(
            stride,
            timeout_secs,
            reset_counters,
            now_ns,
            Some(&self.any_armed.0),
        )
    }

    pub(crate) fn disarm_profile(&self) {
        self.profile.disarm_with_mask(Some(&self.any_armed.0));
    }

    pub(crate) fn reset_profile(&self) {
        self.profile.reset();
    }

    #[inline]
    pub(crate) fn maybe_begin_profile_batch(
        &self,
        batch_seq: u64,
        now_ns: u64,
    ) -> Option<BatchStageAccumulator> {
        self.profile
            .maybe_begin_batch_with_mask(batch_seq, now_ns, Some(&self.any_armed.0))
    }

    #[inline]
    pub(crate) fn flush_profile_batch(&self, acc: BatchStageAccumulator, worker_id: u32) {
        acc.flush(&self.profile, worker_id);
    }

    #[inline]
    pub(crate) fn record_profile_stage_for_epoch(
        &self,
        worker_id: u32,
        stage: ProfileStage,
        packets: u64,
        raw_ticks: u64,
        epoch: u64,
    ) {
        self.profile
            .record_stage_for_epoch(worker_id, stage, packets, raw_ticks, epoch);
    }

    pub(crate) fn profile_snapshot(&self, now_ns: u64) -> StageProfileSnapshot {
        self.profile
            .snapshot_with_mask(now_ns, Some(&self.any_armed.0))
    }

    /// Periodic housekeeping check to auto-disarm any expired sessions even on
    /// idle links where no packets arrive.
    pub(crate) fn tick_expiry(&self, now_ns: u64) {
        let mask = self.any_armed_mask();
        if mask == 0 {
            return;
        }
        if (mask & OBS_BIT_CAPTURE) != 0 {
            self.capture
                .check_expiry_with_mask(now_ns, Some(&self.any_armed.0));
        }
        if (mask & OBS_BIT_TRACE) != 0 {
            self.trace
                .check_expiry_with_mask(now_ns, Some(&self.any_armed.0));
        }
        if (mask & OBS_BIT_PROFILE) != 0 {
            self.profile
                .check_expiry_with_mask(now_ns, Some(&self.any_armed.0));
        }
    }
}

/// Attach the coordinator's shared `ObservabilityHub` to every worker binding
/// and publish the worker's already-calibrated TSC parameters once.
pub(in crate::afxdp) fn attach_worker_observability(
    observability: &Arc<ObservabilityHub>,
    cold_path_atomics: &super::cold_path_hist::WorkerColdPathAtomics,
    bindings: &mut [super::worker::BindingWorker],
) {
    let cs = match cold_path_atomics.clock_source.load(Ordering::Acquire) {
        1 => ClockSource::Tsc,
        2 => ClockSource::ClockGettime,
        _ => ClockSource::Unset,
    };
    let q32 = cold_path_atomics.ns_per_tsc_q32.load(Ordering::Relaxed);
    if cs != ClockSource::Unset {
        observability
            .profile
            .publish_calibration_once(TimerCalibration::from_worker_calibration(cs, q32));
    }
    for b in bindings.iter_mut() {
        b.telemetry.observability = Some(Arc::clone(observability));
    }
}

/// Sample a single TX/rewrite/CoS span on a binding if the profiler is armed,
/// unexpired, and selected by `stride_mask`.
///
/// Disarmed fast path executes ONE relaxed inline cache-line-0 byte load on
/// `ObservabilityHub::any_armed`.
#[inline]
pub(in crate::afxdp) fn start_binding_stage_span(
    binding: &mut super::worker::BindingWorker,
    stage: ProfileStage,
    now_ns: u64,
) -> Option<BindingStageSpan> {
    let obs = binding.telemetry.observability.as_ref()?;
    if (obs.any_armed_mask() & OBS_BIT_PROFILE) == 0 {
        return None;
    }
    start_binding_stage_span_cold(
        obs,
        &mut binding.telemetry.profile_stage_span_seq[stage as usize],
        now_ns,
    )
}

#[inline(never)]
fn start_binding_stage_span_cold(
    obs: &ObservabilityHub,
    span_seq: &mut u64,
    now_ns: u64,
) -> Option<BindingStageSpan> {
    let sid = obs.profile.armed_session.load(Ordering::Acquire);
    if sid == 0 {
        return None;
    }
    let now = if now_ns == 0 {
        monotonic_nanos()
    } else {
        now_ns
    };
    if now >= obs.profile.deadline_ns.load(Ordering::Acquire) {
        obs.profile.disarm_if_session(sid, Some(&obs.any_armed.0));
        return None;
    }
    let seq = *span_seq;
    *span_seq = seq.wrapping_add(1);
    let mask = obs.profile.stride_mask.load(Ordering::Acquire) as u64;
    if (seq & mask) != 0 {
        return None;
    }
    let cs = match obs.profile.clock_source.load(Ordering::Acquire) {
        1 => ClockSource::Tsc,
        _ => ClockSource::ClockGettime,
    };
    let epoch = obs.profile.bank.load().epoch;
    Some(BindingStageSpan {
        clock_source: cs,
        start_tick: stage_timer_start(cs),
        epoch,
    })
}

#[inline]
pub(in crate::afxdp) fn end_binding_stage_span(
    binding: &super::worker::BindingWorker,
    stage: ProfileStage,
    started: Option<BindingStageSpan>,
    packets: u64,
) {
    let Some(span) = started else {
        return;
    };
    if packets == 0 {
        return;
    }
    let Some(obs) = binding.telemetry.observability.as_ref() else {
        return;
    };
    let dt = stage_timer_end(span.clock_source).saturating_sub(span.start_tick);
    obs.record_profile_stage_for_epoch(binding.worker_id, stage, packets, dt, span.epoch);
}

#[cfg(test)]
#[path = "stage_profile_tests.rs"]
mod tests;
