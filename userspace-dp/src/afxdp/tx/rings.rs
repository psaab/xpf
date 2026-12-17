// XSK kernel-ring discipline: completion drain, fill submit, RX/TX
// kernel wake. Single-writer (owner worker); atomic ops use
// `Ordering::Relaxed`.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::afxdp::binding_state::{
    BindingLiveState, TX_SIDECAR_UNSTAMPED, TX_SUBMIT_LAT_BUCKETS, bucket_index_for_ns,
};
use crate::afxdp::neighbor::monotonic_nanos;
use crate::afxdp::types::PreparedTxRecycle;
use crate::afxdp::worker::{
    BindingWorker, WorkerScratch, WorkerTelemetry, WorkerTimers, WorkerTxPipeline, WorkerXskRings,
};
use crate::afxdp::{
    XskBindMode, FILL_BATCH_SIZE, FILL_WAKE_SAFETY_INTERVAL_NS, RX_WAKE_IDLE_POLLS,
    RX_WAKE_MIN_INTERVAL_NS, TX_WAKE_MIN_INTERVAL_NS, UMEM_FRAME_SIZE,
};

use super::stats::{flush_tx_submit_latency_hist, record_kick_latency};
use super::update_binding_debug_state;
// #14641: test-only seam that runs after `drain_pending_fill` has published a
// batch to the kernel FILL ring but before it returns. A test can scribble
// over the just-published UMEM chunks to model kernel DMA ownership, proving
// that no caller reads a chunk after recycling it. Thread-local storage
// isolates concurrent tests and adds no release-build state or call.
#[cfg(test)]
thread_local! {
    pub(crate) static FILL_PUBLISH_HOOK:
        std::cell::RefCell<Option<Box<dyn FnOnce(&mut BindingWorker)>>>
        = std::cell::RefCell::new(None);
}

/// #9900 F-092: TX completions reaped beyond `outstanding_tx` (including
/// completions drained at gauge 0, which are definitionally stale). The old
/// `saturating_sub` hid this skew; the counter surfaces it.
pub(in crate::afxdp) static TX_COMPLETION_SKEW_TOTAL: AtomicU64 = AtomicU64::new(0);
/// #9900 F-092: reaped completion offsets dropped instead of recycled (not an
/// aligned in-region frame base).
pub(in crate::afxdp) static TX_COMPLETION_INVALID_TOTAL: AtomicU64 = AtomicU64::new(0);
/// #9900 F-091/F-092: fill-ring offsets dropped instead of submitted (frame
/// base outside the owned region — the kernel masks to base, so the remainder
/// is never the reason).
pub(in crate::afxdp) static FILL_INVALID_TOTAL: AtomicU64 = AtomicU64::new(0);
/// #9900 F-092 (GPT-2): aligned in-region completions dropped because the
/// offset has no untracked-submit ownership — a duplicate or stale delivery
/// (or a tracked completion re-delivered after its recycle entry was
/// consumed). Recycling any of these would double-push the free pool.
pub(in crate::afxdp) static TX_COMPLETION_DUPLICATE_TOTAL: AtomicU64 = AtomicU64::new(0);

/// Byte length of this binding's UMEM region (the range every offset it
/// recycles or submits must sit in). This is the REGION count — on shared
/// UMEM it exceeds the binding's own frame count, and shared-pool offsets
/// above the binding's sidecar are legitimate here.
#[inline]
fn umem_region_len(binding: &BindingWorker) -> u64 {
    (binding.umem.total_frames() as u64) * (UMEM_FRAME_SIZE as u64)
}

/// #9900 F-092: whether a completion offset may return to the TX free pool.
/// Untracked completions (no `in_flight_prepared_recycles` entry) are local-TX
/// and `FreeTxFrame` submits, which are aligned pool pops — so an unaligned
/// or out-of-region offset is a kernel fault, not a frame, and must be
/// dropped. (Unaligned in-place submits always pair with a `Fill*` recycle
/// and take the tracked path instead.)
#[inline]
fn completion_offset_returnable_to_free_pool(offset: u64, region_len: u64) -> bool {
    offset % (UMEM_FRAME_SIZE as u64) == 0 && offset < region_len
}

/// #9900 F-091/F-092: whether a fill-ring offset may be submitted to the
/// kernel. The kernel masks fill addrs to the chunk base (`xp_check_aligned`
/// in `net/xdp/xsk_buff_pool.c`) and indexes the chunk by it, so ANY
/// in-region offset submits the same frame — only the frame BASE must be
/// owned (in-region). Legitimate shapes are bases (initial fill) and
/// post-headroom RX addrs (steady-state recycles at base + 512, which is
/// `UMEM_HEADROOM` + `XDP_PACKET_HEADROOM`: the kernel sums the configured
/// frame headroom with its own 256 — `xsk_pool_get_headroom` — and hands
/// back `xdp.data`, NOT the chunk base). Constraining the intra-frame
/// remainder here would discard ordinary native RX and starve reception.
#[inline]
fn fill_offset_submittable(offset: u64, region_len: u64) -> bool {
    (offset & !((UMEM_FRAME_SIZE as u64) - 1)) < region_len
}

/// #9900 F-092: fold a reap batch into the gauge, counting over-delivery
/// instead of hiding it. Returns `(new_gauge, skew_delta)`; the caller adds
/// the delta to `TX_COMPLETION_SKEW_TOTAL`.
/// Outstanding-TX backlog threshold above which zerocopy mode proactively
/// issues a rate-limited `sendto()` kick (at most once per
/// `TX_WAKE_MIN_INTERVAL_NS`) even while completions are flowing and
/// `!xsk.tx.needs_wakeup()`. Prevents TX ring backlog growth when mlx5 TX NAPI
/// lags behind high-rate burst submission.
pub(in crate::afxdp) const ZEROCOPY_TX_BACKLOG_WAKE_THRESHOLD: u32 = 256;

/// Minimum completion stall duration (500 us) before zerocopy mode issues a
/// periodic safety-net `sendto()` when `!xsk.tx.needs_wakeup()`. While NIC
/// completions are actively flowing, zerocopy mode skips redundant kicks.
pub(in crate::afxdp) const ZEROCOPY_TX_STALL_WAKE_NS: u64 = 500_000;

/// Safety-net RX wake interval (10 ms) in zerocopy mode when the fill ring does
/// not signal `needs_wakeup()`. Prevents 300k/s spurious `poll(POLLIN)` +
/// `sendto()` syscalls on idle or healthy zerocopy queues while retaining a
/// periodic wake backstop.
pub(in crate::afxdp) const ZEROCOPY_RX_IDLE_WAKE_NS: u64 = 10_000_000;

/// Low-watermark on posted kernel fill-ring frames (`device.pending()`).
/// When the kernel signals `needs_wakeup()` and posted fill depth is at or
/// below 512 frames, `drain_pending_fill` wakes NAPI immediately to prevent RX
/// starvation (`rx_xsk_buff_alloc_err`). When more than 512 frames are already
/// posted to the NIC, `needs_wakeup()` is rate-limited to at most once per
/// `TX_WAKE_MIN_INTERVAL_NS` (50 us) to kill redundant `poll(POLLIN)` syscalls
/// while mlx5 NAPI (`rx-usecs=8`) has not yet cleared `XDP_RING_NEED_WAKEUP`.
pub(in crate::afxdp) const FILL_WAKE_LOW_WATERMARK: u32 = 512;

#[inline]
fn fill_wake_due(needs_wakeup: bool, fill_pending: u32, last_rx_wake_ns: u64, now_ns: u64) -> bool {
    let since_rx_wake = now_ns.saturating_sub(last_rx_wake_ns);
    (needs_wakeup
        && (fill_pending <= FILL_WAKE_LOW_WATERMARK || since_rx_wake >= TX_WAKE_MIN_INTERVAL_NS))
        || since_rx_wake >= FILL_WAKE_SAFETY_INTERVAL_NS
}

#[inline]
fn account_tx_completions(outstanding_tx: u32, reaped: u32) -> (u32, u64) {
    match outstanding_tx.checked_sub(reaped) {
        Some(left) => (left, 0),
        None => (0, (reaped - outstanding_tx) as u64),
    }
}

pub(in crate::afxdp) fn reap_tx_completions(
    binding: &mut BindingWorker,
    shared_recycles: &mut Vec<(u32, u64)>,
) -> u32 {
    reap_tx_completions_fields(
        binding.slot,
        binding.ifindex,
        binding.queue_id,
        umem_region_len(binding),
        &mut binding.xsk,
        &mut binding.telemetry,
        &mut binding.scratch,
        &mut binding.tx_pipeline,
        &binding.live,
        shared_recycles,
        &mut binding.timers,
        &mut binding.tx_counters,
        &mut binding.flow.flow_cache,
        &mut binding.cos.cos_interfaces,
    )
}

#[allow(clippy::too_many_arguments)]
pub(in crate::afxdp) fn reap_tx_completions_fields(
    slot: u32,
    ifindex: i32,
    queue_id: u32,
    region_len: u64,
    xsk: &mut WorkerXskRings,
    telemetry: &mut WorkerTelemetry,
    scratch: &mut WorkerScratch,
    tx_pipeline: &mut WorkerTxPipeline,
    live: &BindingLiveState,
    shared_recycles: &mut Vec<(u32, u64)>,
    timers: &mut WorkerTimers,
    tx_counters: &mut crate::afxdp::worker::WorkerTxCounters,
    flow_cache: &mut crate::afxdp::FlowCache,
    cos_interfaces: &mut crate::afxdp::FastMap<i32, crate::afxdp::types::CoSInterfaceRuntime>,
) -> u32 {
    // #9900 F-092: NO `outstanding_tx == 0` early-return — it hid skew
    // permanently (a completion ring with entries at gauge 0 never drained).
    // The `available == 0 → None` fast path below keeps the idle cost at one
    // shared-memory read.
    let Some(available) =
        record_tx_completion_ring_available_for_reap(telemetry, xsk.device.available())
    else {
        return 0;
    };
    let mut reaped = 0u32;
    scratch.scratch_completed_offsets.clear();
    let mut completed = xsk.device.complete(available);
    while let Some(offset) = completed.read() {
        scratch.scratch_completed_offsets.push(offset);
        reaped += 1;
    }
    completed.release();
    drop(completed);
    // #812: completion stamp — single fresh `monotonic_nanos()` for
    // the entire reap batch (plan §3.1 completion-ts site). Amortised
    // one VDSO call per reap (worst-case ~15 ns / TX_BATCH_SIZE-packet
    // batch = ~0.23 ns/pkt at the post-#920 batch of 64;
    // ~15 ns/pkt on the `reaped == 1` partial-batch worst case —
    // same shape as the submit-stamp cost analysis in plan §3.4).
    // #9900 F-092: at gauge 0 every completion is definitionally stale — all
    // six submit sites bump the gauge and the reap decrement is the only
    // drain — so the ring is drained WITHOUT recycling or sidecar folding.
    // Recycling here would double-push a frame the pool already holds.
    let stale_drain = tx_pipeline.outstanding_tx == 0;
    if !stale_drain {
        let ts_completion = monotonic_nanos();
        if reaped > 0 {
            timers.last_tx_completion_ns = ts_completion;
        }
        // #812 + Phase 4: fused single-pass completion fold. Each completed
        // offset reads+clears BOTH `tx_submit_ns` AND any packed recycle entry
        // from the same 16 B cache-line slot before recycling the frame.
        let mut hist_fire_count = 0u64;
        let mut hist_fire_sum_ns = 0u64;
        let mut hist_fire_per_bucket = [0u64; TX_SUBMIT_LAT_BUCKETS];
        for i in 0..scratch.scratch_completed_offsets.len() {
            let offset = scratch.scratch_completed_offsets[i];
            let (ts_submit, recycle) = tx_pipeline
                .in_flight_prepared_recycles
                .take_submit_ns_and_recycle(offset);
            if ts_submit != TX_SIDECAR_UNSTAMPED && ts_completion >= ts_submit {
                let delta_ns = ts_completion - ts_submit;
                let bucket = bucket_index_for_ns(delta_ns);
                hist_fire_per_bucket[bucket] = hist_fire_per_bucket[bucket].saturating_add(1);
                hist_fire_count = hist_fire_count.saturating_add(1);
                hist_fire_sum_ns = hist_fire_sum_ns.saturating_add(delta_ns);
            }
            recycle_completed_tx_offset_with_recycle(
                tx_pipeline,
                slot,
                ifindex,
                queue_id,
                region_len,
                shared_recycles,
                offset,
                recycle,
            );
        }
        flush_tx_submit_latency_hist(
            &live.owner_profile_owner,
            &hist_fire_per_bucket,
            hist_fire_count,
            hist_fire_sum_ns,
        );
    }
    // #9900 F-092: count over-delivery instead of saturating it away. The
    // `reaped > outstanding > 0` residual (a bogus offset inside an otherwise
    // legitimate batch) still recycles after range/align filtering — the
    // batch members are indistinguishable without an ownership bitmap.
    let outstanding_before = tx_pipeline.outstanding_tx;
    let (gauge, skew) = account_tx_completions(outstanding_before, reaped);
    tx_pipeline.outstanding_tx = gauge;
    if skew != 0 && TX_COMPLETION_SKEW_TOTAL.fetch_add(skew, Ordering::Relaxed) < 10 {
        eprintln!(
            "TX_COMPLETION_SKEW: slot={} if={} q={} reaped={} outstanding_before={} (kernel over-delivered completions)",
            slot, ifindex, queue_id, reaped, outstanding_before,
        );
    }
    telemetry.dbg_completions_reaped += reaped as u64;
    crate::afxdp::add_single_writer_relaxed(&live.tx_completions, reaped as u64);
    crate::afxdp::binding_state::publish_binding_debug_state_fields(
        timers,
        live,
        tx_counters,
        flow_cache,
        cos_interfaces,
    );
    reaped
}

fn record_tx_completion_ring_available(telemetry: &mut WorkerTelemetry, available: u32) {
    telemetry.dbg_tx_completion_ring_available = available;
    telemetry.dbg_tx_completion_ring_available_max = telemetry
        .dbg_tx_completion_ring_available_max
        .max(available);
}

#[must_use]
fn record_tx_completion_ring_available_for_reap(
    telemetry: &mut WorkerTelemetry,
    available: u32,
) -> Option<u32> {
    record_tx_completion_ring_available(telemetry, available);
    if available == 0 {
        None
    } else {
        Some(available)
    }
}

pub(in crate::afxdp) fn drain_pending_fill(binding: &mut BindingWorker, now_ns: u64) -> bool {
    if binding.tx_pipeline.pending_fill_frames.is_empty() {
        return false;
    }
    let want = binding
        .tx_pipeline
        .pending_fill_frames
        .len()
        .min(FILL_BATCH_SIZE) as u32;
    let ring_free = binding.xsk.device.fill_free(want);
    if ring_free == 0 {
        return false;
    }
    let batch_size = (want.min(ring_free)) as usize;
    binding.scratch.scratch_fill.clear();
    while binding.scratch.scratch_fill.len() < batch_size {
        let Some(offset) = binding.tx_pipeline.pending_fill_frames.pop_front() else {
            break;
        };
        // #9900 F-091/F-092: validate before handing the offset to the kernel.
        // A bad offset is DROPPED (neither submitted nor pushed back — pushing
        // back would re-queue poison forever) and counted.
        if !fill_offset_submittable(offset, umem_region_len(binding)) {
            if FILL_INVALID_TOTAL.fetch_add(1, Ordering::Relaxed) < 10 {
                eprintln!(
                    "FILL_INVALID: slot={} if={} q={} offset={} (frame base outside the owned region; dropped, not submitted)",
                    binding.slot, binding.ifindex, binding.queue_id, offset,
                );
            }
            continue;
        }
        // Poison the frame before submitting to fill ring — the kernel should
        // overwrite this with real packet data on RX. If we ever read back the
        // poison pattern in the RX path, it means the kernel recycled a
        // descriptor without writing packet data (stale/uninit frame).
        if cfg!(feature = "debug-log") {
            if let Some(frame) =
                unsafe { binding.umem.area().slice_mut_unchecked(offset as usize, 8) }
            {
                frame.copy_from_slice(&0xDEAD_BEEF_DEAD_BEEFu64.to_ne_bytes());
            }
        }
        binding.scratch.scratch_fill.push(offset);
    }
    if binding.scratch.scratch_fill.is_empty() {
        return false;
    }
    let inserted = {
        let mut fill = binding
            .xsk
            .device
            .fill(binding.scratch.scratch_fill.len() as u32);
        let inserted = fill.insert(binding.scratch.scratch_fill.iter().copied());
        fill.commit();
        inserted
    };
    if inserted == 0 {
        binding.telemetry.dbg_fill_failed += binding.scratch.scratch_fill.len() as u64;
        for offset in binding.scratch.scratch_fill.drain(..).rev() {
            binding.tx_pipeline.pending_fill_frames.push_front(offset);
        }
        return false;
    }
    binding.telemetry.dbg_fill_submitted += inserted as u64;
    if inserted < binding.scratch.scratch_fill.len() as u32 {
        binding.telemetry.dbg_fill_failed +=
            (binding.scratch.scratch_fill.len() as u32 - inserted) as u64;
        for offset in binding
            .scratch
            .scratch_fill
            .drain(inserted as usize..)
            .rev()
        {
            binding.tx_pipeline.pending_fill_frames.push_front(offset);
        }
    }
    binding.scratch.scratch_fill.clear();
    // #14641: model kernel DMA ownership immediately after FILL publish
    // (cfg(test) only; the hook is a no-op in release builds).
    #[cfg(test)]
    {
        let hook = FILL_PUBLISH_HOOK.with(|h| h.borrow_mut().take());
        if let Some(hook) = hook {
            hook(binding);
        }
    }
    // Only wake NAPI when the kernel signals it needs fill ring entries (with
    // immediate wake when the pre-commit posted fill depth was at or below
    // FILL_WAKE_LOW_WATERMARK and 50 us rate-limit when >512 frames were
    // already posted to the NIC), or as a safety net every
    // FILL_WAKE_SAFETY_INTERVAL_NS to prevent lost-wakeup stalls from the race
    // between commit() and needs_wakeup.
    let fill_pending_before = binding.xsk.device.pending().saturating_sub(inserted);
    if fill_wake_due(
        binding.xsk.device.needs_wakeup(),
        fill_pending_before,
        binding.timers.last_rx_wake_ns,
        now_ns,
    ) {
        maybe_wake_rx(binding, true, now_ns);
    }
    update_binding_debug_state(binding);
    true
}

/// The unforced half of `maybe_wake_rx`'s gate, extracted so the throttle can
/// be tested without a bound socket (#8377).
///
/// WHAT THIS IS. A rate limiter on the steady-state RX keep-alive wake: at most
/// one `poll(POLLIN)` per `RX_WAKE_MIN_INTERVAL_NS`, and only after
/// `RX_WAKE_IDLE_POLLS` consecutive empty polls. Without the throttle the wake
/// fires on every empty poll and costs a syscall per loop iteration.
///
/// WHAT THIS IS NOT — recorded because a draft of #8377's fix asserted it was.
/// This is NOT a guarantee that a queue which has never seen a hardware RX
/// event gets its fill ring consumed. The syscall it eventually issues reaches
/// `mlx5e_xsk_wakeup`, which returns 0 without triggering NAPI when the channel
/// NAPI is already scheduled (`napi_if_scheduled_mark_missed`) or an XSK-TX NOP
/// is already pending (`MLX5E_SQ_STATE_PENDING_XSK_TX`) — and `e0c01ac2b`
/// records measuring exactly that: "ndo_xsk_wakeup's ICOSQ NOP mechanism fails
/// when NAPI is already scheduled from other sources". The Go NAPI probes
/// (`pkg/dataplane/userspace/process_napi.go`) remain load-bearing for cold
/// bringup; do not delete them on the strength of this path.
///
/// Behaviour-identical to the two sequential early returns it replaces.
fn rx_wake_due(empty_rx_polls: u32, last_rx_wake_ns: u64, now_ns: u64) -> bool {
    empty_rx_polls >= RX_WAKE_IDLE_POLLS
        && now_ns.saturating_sub(last_rx_wake_ns) >= RX_WAKE_MIN_INTERVAL_NS
}

pub(in crate::afxdp) fn maybe_wake_rx(binding: &mut BindingWorker, force: bool, now_ns: u64) {
    // After submitting fill ring entries, we must kick NAPI so the driver
    // consumes them and posts new RX WQEs. Without this, mlx5 increments
    // rx_xsk_buff_alloc_err and silently drops all incoming packets.
    //
    // poll(POLLIN) triggers xsk_poll → ndo_xsk_wakeup(XDP_WAKEUP_RX),
    // which makes the driver consume fill ring entries and post WQEs.
    // sendto() only triggers XDP_WAKEUP_TX (TX kick), NOT RX fill ring
    // processing — using sendto() for RX wake was the root cause of
    // fill ring starvation on idle interfaces with zero-copy mlx5.
    let bind_mode = XskBindMode::from_u8(binding.live.bind_mode.load(Ordering::Relaxed));
    if !force {
        binding.timers.empty_rx_polls = binding.timers.empty_rx_polls.saturating_add(1);
        if bind_mode.is_zerocopy()
            && !binding.xsk.device.needs_wakeup()
            && now_ns.saturating_sub(binding.timers.last_rx_wake_ns) < ZEROCOPY_RX_IDLE_WAKE_NS
        {
            return;
        }
        if !rx_wake_due(
            binding.timers.empty_rx_polls,
            binding.timers.last_rx_wake_ns,
            now_ns,
        ) {
            return;
        }
    }
    let fd = binding.xsk.device.as_raw_fd();
    // Use poll(POLLIN) for RX wakeup — triggers XDP_WAKEUP_RX.
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let rc = unsafe { libc::poll(&mut pfd, 1, 0) };
    let poll_errno = if rc < 0 {
        unsafe { *libc::__errno_location() }
    } else {
        0
    };
    binding
        .telemetry
        .record_rx_wake_poll_outcome(rc, poll_errno, pfd.revents);
    // Also sendto for TX completions (needed for copy mode, or in zerocopy
    // mode only when TX is actually outstanding and the kernel requests a wake).
    if !bind_mode.is_zerocopy()
        || (binding.tx_pipeline.outstanding_tx > 0 && binding.xsk.tx.needs_wakeup())
    {
        let send_rc = unsafe {
            libc::sendto(
                fd,
                core::ptr::null_mut(),
                0,
                libc::MSG_DONTWAIT,
                core::ptr::null_mut(),
                0,
            )
        };
        let send_errno = if send_rc < 0 {
            std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
        } else {
            0
        };
        binding
            .telemetry
            .record_rx_wake_tx_kick_outcome(send_rc, send_errno);
    }
    binding.telemetry.dbg_rx_wakeups += 1;
    crate::afxdp::add_single_writer_relaxed(&binding.live.rx_wakeups, 1);
    binding.timers.last_rx_wake_ns = now_ns;
    binding.timers.empty_rx_polls = 0;
}

fn apply_prepared_recycle(
    free_tx_frames: &mut VecDeque<u64>,
    shared_recycles: &mut Vec<(u32, u64)>,
    recycle: PreparedTxRecycle,
    offset: u64,
) {
    let recycle_offset = recycle.recycle_offset(offset);
    match recycle {
        PreparedTxRecycle::FreeTxFrame => free_tx_frames.push_back(recycle_offset),
        PreparedTxRecycle::FillOnSlot(slot)
        | PreparedTxRecycle::FillOnSlotWithOffset { slot, .. } => {
            shared_recycles.push((slot, recycle_offset));
        }
    }
}

#[cfg(test)]
pub(in crate::afxdp) fn recycle_completed_tx_offset(
    binding: &mut BindingWorker,
    shared_recycles: &mut Vec<(u32, u64)>,
    offset: u64,
) {
    let region_len = umem_region_len(binding);
    recycle_completed_tx_offset_fields(
        &mut binding.tx_pipeline,
        binding.slot,
        binding.ifindex,
        binding.queue_id,
        region_len,
        shared_recycles,
        offset,
    );
}

#[cfg(test)]
fn recycle_completed_tx_offset_fields(
    tx_pipeline: &mut WorkerTxPipeline,
    slot: u32,
    ifindex: i32,
    queue_id: u32,
    region_len: u64,
    shared_recycles: &mut Vec<(u32, u64)>,
    offset: u64,
) {
    let recycle = tx_pipeline.in_flight_prepared_recycles.remove(&offset);
    recycle_completed_tx_offset_with_recycle(
        tx_pipeline,
        slot,
        ifindex,
        queue_id,
        region_len,
        shared_recycles,
        offset,
        recycle,
    );
}

#[inline]
#[allow(clippy::too_many_arguments)]
fn recycle_completed_tx_offset_with_recycle(
    tx_pipeline: &mut WorkerTxPipeline,
    slot: u32,
    ifindex: i32,
    queue_id: u32,
    region_len: u64,
    shared_recycles: &mut Vec<(u32, u64)>,
    offset: u64,
    recycle: Option<PreparedTxRecycle>,
) {
    if let Some(recycle) = recycle {
        apply_prepared_recycle(
            &mut tx_pipeline.free_tx_frames,
            shared_recycles,
            recycle,
            offset,
        );
    } else if completion_offset_returnable_to_free_pool(offset, region_len) {
        // #9900 F-092 (GPT-2): PRODUCTION ownership transition — the offset
        // recycles only if an untracked submit recorded it. A duplicate or
        // stale delivery (or a tracked completion re-delivered after its
        // recycle entry was consumed) finds no entry and is dropped + counted
        // instead of double-pushed into the free pool. `debug_assert` on the
        // pool scan stays as the belt-and-braces exact property in tests.
        if tx_pipeline.in_flight_untracked_tx.remove(&offset) {
            debug_assert!(
                !tx_pipeline.free_tx_frames.contains(&offset),
                "TX completion double-free: offset {offset} already in the free pool",
            );
            tx_pipeline.free_tx_frames.push_back(offset);
        } else if TX_COMPLETION_DUPLICATE_TOTAL.fetch_add(1, Ordering::Relaxed) < 10 {
            eprintln!(
                "TX_COMPLETION_DUPLICATE: slot={} if={} q={} offset={} (no untracked-submit ownership; dropped, not recycled)",
                slot, ifindex, queue_id, offset,
            );
        }
    } else {
        // #9900 F-092: a completion for something that was never an aligned
        // in-region TX frame — kernel fault, not a frame. Drop it (recycling
        // would poison the free pool) and count it.
        if TX_COMPLETION_INVALID_TOTAL.fetch_add(1, Ordering::Relaxed) < 10 {
            eprintln!(
                "TX_COMPLETION_INVALID: slot={} if={} q={} offset={} (not an aligned in-region frame base; dropped, not recycled)",
                slot, ifindex, queue_id, offset,
            );
        }
    }
}

pub(in crate::afxdp) fn maybe_wake_tx(binding: &mut BindingWorker, force: bool, now_ns: u64) {
    maybe_wake_tx_fields(
        &binding.live,
        &binding.xsk,
        &mut binding.timers,
        &mut binding.telemetry,
        &mut binding.tx_pipeline,
        force,
        now_ns,
    );
}

/// Phase 3: post-commit TX wake that defers to a single coalesced kick at
/// `drain_pending_tx` exit when `defer_tx_kick` is armed, while kicking
/// immediately for standalone callers outside `drain_pending_tx`.
#[inline]
pub(in crate::afxdp) fn maybe_wake_tx_or_defer(binding: &mut BindingWorker, now_ns: u64) {
    if binding.tx_pipeline.defer_tx_kick {
        binding.tx_pipeline.deferred_tx_kick_pending = true;
        return;
    }
    maybe_wake_tx(binding, true, now_ns);
}

#[allow(clippy::too_many_arguments)]
#[inline]
pub(in crate::afxdp) fn maybe_wake_tx_or_defer_fields(
    live: &BindingLiveState,
    xsk: &WorkerXskRings,
    timers: &mut WorkerTimers,
    telemetry: &mut WorkerTelemetry,
    tx_pipeline: &mut WorkerTxPipeline,
    now_ns: u64,
) {
    if tx_pipeline.defer_tx_kick {
        tx_pipeline.deferred_tx_kick_pending = true;
        return;
    }
    maybe_wake_tx_fields(live, xsk, timers, telemetry, tx_pipeline, true, now_ns);
}

#[allow(clippy::too_many_arguments)]
pub(in crate::afxdp) fn maybe_wake_tx_fields(
    live: &BindingLiveState,
    xsk: &WorkerXskRings,
    timers: &mut WorkerTimers,
    telemetry: &mut WorkerTelemetry,
    tx_pipeline: &mut WorkerTxPipeline,
    force: bool,
    now_ns: u64,
) {
    let bind_mode = XskBindMode::from_u8(live.bind_mode.load(Ordering::Relaxed));
    let backlog_wake = tx_pipeline.outstanding_tx >= ZEROCOPY_TX_BACKLOG_WAKE_THRESHOLD
        && now_ns.saturating_sub(timers.last_tx_wake_ns) >= TX_WAKE_MIN_INTERVAL_NS;
    let periodic_stall_wake = tx_pipeline.outstanding_tx > 0
        && now_ns.saturating_sub(timers.last_tx_wake_ns) >= TX_WAKE_MIN_INTERVAL_NS
        && now_ns.saturating_sub(timers.last_tx_completion_ns) >= ZEROCOPY_TX_STALL_WAKE_NS;
    if !bind_mode.is_zerocopy()
        || xsk.tx.needs_wakeup()
        || force
        || backlog_wake
        || periodic_stall_wake
    {
        // Use a direct sendto() syscall (not any wrapper) so we can
        // observe errno and feed the #825 kick-latency telemetry.
        let fd = xsk.tx.as_raw_fd();
        execute_tx_kick_sendto_with_clock(
            || {
                let rc = unsafe {
                    libc::sendto(
                        fd,
                        core::ptr::null_mut(),
                        0,
                        libc::MSG_DONTWAIT,
                        core::ptr::null_mut(),
                        0,
                    )
                };
                // #20817: capture sendto(2)'s errno IMMEDIATELY before
                // `monotonic_nanos()` (`clock_gettime`), so a failing clock
                // syscall can never clobber thread-local errno prior to
                // classification.
                let errno = if rc < 0 {
                    unsafe { *libc::__errno_location() }
                } else {
                    0
                };
                (rc, errno)
            },
            monotonic_nanos,
            telemetry,
            live,
            tx_pipeline,
        );
        timers.last_tx_wake_ns = timers.last_tx_wake_ns.max(now_ns);
    }
}

/// #20817: Execute a TX kick `sendto` while preserving its immediately
/// captured errno across the post-kick `clock_gettime` timestamp read and
/// latency recording. Parameterized for deterministic fault-injection tests.
#[inline(always)]
pub(in crate::afxdp) fn execute_tx_kick_sendto_with_clock<FSend, FClock>(
    mut do_sendto: FSend,
    mut read_clock_ns: FClock,
    telemetry: &mut crate::afxdp::worker::WorkerTelemetry,
    live: &BindingLiveState,
    tx_pipeline: &mut crate::afxdp::worker::WorkerTxPipeline,
) where
    FSend: FnMut() -> (isize, i32),
    FClock: FnMut() -> u64,
{
    // #825 plan §3.3 site 1: two fresh `monotonic_nanos()` calls
    // bracket the `sendto` syscall. `now_ns` is caller-cached —
    // stale up to `IDLE_SPIN_ITERS * spin_cost` per #812 §3.1 R1
    // — so it is NOT suitable for measuring the kick cost; we
    // need fresh stamps to measure the syscall itself. Cost per
    // kick: ~30 ns VDSO (2 × ~15 ns) + the atomic fetch_adds in
    // `record_kick_latency` (≲15 ns), well within the §7 budget.
    let kick_start = read_clock_ns();
    let (rc, sendto_errno) = do_sendto();
    let kick_end = read_clock_ns();
    // An actual sendto subsumes any previously deferred post-commit kick.
    tx_pipeline.deferred_tx_kick_pending = false;
    // #16242: attribute descriptors committed since the previous
    // kick to THIS kick (per-kick batch histogram). Drained
    // unconditionally on an actual sendto so a failed kick still
    // consumes the sample exactly once.
    super::stats::record_tx_kick_batch_fields(live, tx_pipeline);
    telemetry.dbg_sendto_calls += 1;
    // #825 plan §3.3 LOW-3 R1 sentinel, code-review R1 HIGH-1 hardening:
    // skip record unless (a) `kick_start != 0` AND (b) `kick_end >=
    // kick_start`.
    if kick_start != 0 && kick_end >= kick_start {
        let delta_ns = kick_end - kick_start;
        record_kick_latency(&live.owner_profile_owner, delta_ns);
    }
    if rc < 0 {
        record_tx_kick_sendto_errno(sendto_errno, telemetry, live, tx_pipeline);
    }
}

/// #20528: Classify a failed TX-kick `sendto(2)` errno across EAGAIN/EWOULDBLOCK,
/// ENOBUFS, and unexpected errors (recording both count and last errno on
/// `telemetry` so the 1 Hz publisher exposes them cumulatively in release status).
#[inline]
pub(in crate::afxdp) fn record_tx_kick_sendto_errno(
    errno: i32,
    telemetry: &mut crate::afxdp::worker::WorkerTelemetry,
    live: &BindingLiveState,
    tx_pipeline: &crate::afxdp::worker::WorkerTxPipeline,
) {
    if errno == libc::EAGAIN || errno == libc::EWOULDBLOCK {
        telemetry.dbg_sendto_eagain += 1;
        crate::afxdp::add_single_writer_relaxed(
            &live.owner_profile_owner.tx_kick_retry_count,
            1,
        );
    } else if errno == libc::ENOBUFS {
        telemetry.dbg_sendto_enobufs += 1;
        if telemetry.dbg_sendto_enobufs <= 10 {
            eprintln!(
                "TX_ENOBUFS: outstanding_tx={} free_tx={}",
                tx_pipeline.outstanding_tx,
                tx_pipeline.free_tx_frames.len(),
            );
        }
    } else {
        telemetry.dbg_sendto_err += 1;
        telemetry.dbg_sendto_last_errno = errno;
        if telemetry.dbg_sendto_err <= 5 {
            eprintln!(
                "DBG SENDTO_ERR: errno={} outstanding_tx={} free_tx={}",
                errno,
                tx_pipeline.outstanding_tx,
                tx_pipeline.free_tx_frames.len(),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Serializer for exact-delta assertions on the process-global TX
    /// completion counters (SKEW/INVALID/DUPLICATE/FILL). Several tests bump
    /// the same statics, so unsynchronized exact deltas flake under parallel
    /// execution. Every test that bumps OR asserts these counters holds this
    /// lock for its duration.
    static COUNTER_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn apply_prepared_recycle_routes_fill_and_free_explicitly() {
        let mut free_tx_frames = VecDeque::new();
        let mut shared_recycles = Vec::new();

        apply_prepared_recycle(
            &mut free_tx_frames,
            &mut shared_recycles,
            PreparedTxRecycle::FreeTxFrame,
            41,
        );
        apply_prepared_recycle(
            &mut free_tx_frames,
            &mut shared_recycles,
            PreparedTxRecycle::FillOnSlot(7),
            42,
        );
        apply_prepared_recycle(
            &mut free_tx_frames,
            &mut shared_recycles,
            PreparedTxRecycle::FillOnSlotWithOffset {
                slot: 8,
                offset: 40,
            },
            44,
        );

        assert_eq!(free_tx_frames, VecDeque::from(vec![41]));
        assert_eq!(shared_recycles, vec![(7, 42), (8, 40)]);
    }

    #[test]
    fn record_tx_completion_ring_available_tracks_zero_current_and_window_max() {
        let mut telemetry = WorkerTelemetry::default();

        record_tx_completion_ring_available(&mut telemetry, 8);
        assert_eq!(telemetry.dbg_tx_completion_ring_available, 8);
        assert_eq!(telemetry.dbg_tx_completion_ring_available_max, 8);

        record_tx_completion_ring_available(&mut telemetry, 0);
        assert_eq!(telemetry.dbg_tx_completion_ring_available, 0);
        assert_eq!(
            telemetry.dbg_tx_completion_ring_available_max, 8,
            "available == 0 must still publish the current idle sample without clearing the debug-window peak"
        );

        record_tx_completion_ring_available(&mut telemetry, 13);
        assert_eq!(telemetry.dbg_tx_completion_ring_available, 13);
        assert_eq!(telemetry.dbg_tx_completion_ring_available_max, 13);
    }

    #[test]
    fn record_tx_completion_ring_available_for_reap_records_before_zero_decision() {
        let mut telemetry = WorkerTelemetry {
            dbg_tx_completion_ring_available_max: 8,
            ..Default::default()
        };

        assert_eq!(
            record_tx_completion_ring_available_for_reap(&mut telemetry, 0),
            None
        );
        assert_eq!(telemetry.dbg_tx_completion_ring_available, 0);
        assert_eq!(
            telemetry.dbg_tx_completion_ring_available_max, 8,
            "zero-available reap decisions must preserve the debug-window peak"
        );

        assert_eq!(
            record_tx_completion_ring_available_for_reap(&mut telemetry, 13),
            Some(13)
        );
        assert_eq!(telemetry.dbg_tx_completion_ring_available, 13);
        assert_eq!(telemetry.dbg_tx_completion_ring_available_max, 13);
    }

    // #8377: the steady-state RX keep-alive throttle. Both bounds, both
    // directions.
    //
    // This asserts the RATE LIMITER, not a cold-start guarantee — an earlier
    // draft of this cell claimed the latter, and it does not hold (see
    // `rx_wake_due`'s doc comment for why, and for the measurement that
    // settled it). What it does pin is that the gate cannot latch SHUT: a
    // binding whose RX is permanently empty still reaches the wake, so the
    // poll loop cannot end up counting empty polls forever without ever
    // issuing the syscall it counts them for.
    //
    // `last_rx_wake_ns` is seeded from `monotonic_nanos()` at binding
    // construction, NOT zero — `timers.rs` documents that it is deliberately
    // not `Default` for exactly that reason — so the interval term is
    // exercised against a realistic elapsed time rather than against 0, which
    // would satisfy it trivially.
    #[test]
    fn rx_wake_fires_for_a_queue_that_never_receives_8377() {
        let now_ns: u64 = 5_000_000_000;
        // Constructed 1 ms ago; RX empty ever since.
        let born_ns: u64 = now_ns - 1_000_000;

        // Below the poll floor the gate stays shut — the throttle is real.
        for polls in 0..RX_WAKE_IDLE_POLLS {
            assert!(
                !rx_wake_due(polls, born_ns, now_ns),
                "rx_wake_due opened at {polls} empty polls, below the \
                 RX_WAKE_IDLE_POLLS={RX_WAKE_IDLE_POLLS} floor; the wake would \
                 fire on every empty poll and cost a syscall per iteration"
            );
        }
        // At the floor it opens.
        assert!(
            rx_wake_due(RX_WAKE_IDLE_POLLS, born_ns, now_ns),
            "rx_wake_due never opens for a binding whose RX is permanently \
             empty; the keep-alive wake has latched shut and the poll loop \
             would spin counting empty polls without ever waking"
        );

        // The interval term, at its boundary in BOTH directions. A single
        // sample on one side of a threshold cannot see an inverted comparison.
        let last = now_ns - RX_WAKE_MIN_INTERVAL_NS;
        assert!(
            rx_wake_due(RX_WAKE_IDLE_POLLS, last, now_ns),
            "exactly RX_WAKE_MIN_INTERVAL_NS since the last wake must open the gate"
        );
        assert!(
            !rx_wake_due(RX_WAKE_IDLE_POLLS, last + 1, now_ns),
            "one nanosecond short of RX_WAKE_MIN_INTERVAL_NS must not open the gate"
        );

        // A clock that has gone backwards must not open the gate by underflow.
        assert!(
            !rx_wake_due(RX_WAKE_IDLE_POLLS, now_ns + 1_000_000, now_ns),
            "a backwards clock must saturate to 0, not wrap to a huge interval"
        );
    }

    #[test]
    fn account_tx_completions_counts_overdelivery_9900() {
        assert_eq!(account_tx_completions(5, 3), (2, 0));
        assert_eq!(account_tx_completions(2, 2), (0, 0));
        assert_eq!(account_tx_completions(0, 0), (0, 0));
        // Over-delivery clamps to 0 AND reports the delta (the old
        // saturating_sub swallowed it).
        assert_eq!(account_tx_completions(2, 5), (0, 3));
        assert_eq!(account_tx_completions(0, 1), (0, 1));
    }

    #[test]
    fn completion_offset_predicate_admits_pool_bases_only_9900() {
        let region = 256u64 * 4096;
        assert!(completion_offset_returnable_to_free_pool(0, region));
        assert!(completion_offset_returnable_to_free_pool(4096, region));
        assert!(completion_offset_returnable_to_free_pool(
            region - 4096,
            region
        ));
        // RX-addr and in-place shapes never complete untracked.
        assert!(!completion_offset_returnable_to_free_pool(256, region));
        assert!(!completion_offset_returnable_to_free_pool(
            4096 + 252,
            region
        ));
        assert!(!completion_offset_returnable_to_free_pool(region, region));
        assert!(!completion_offset_returnable_to_free_pool(
            region + 4096,
            region
        ));
        assert!(!completion_offset_returnable_to_free_pool(
            (u64::MAX - 4095) & !4095,
            region
        ));
    }

    #[test]
    fn fill_offset_predicate_admits_any_in_region_offset_9900() {
        let region = 256u64 * 4096;
        // Bases (initial fill)…
        assert!(fill_offset_submittable(0, region));
        assert!(fill_offset_submittable(4096, region));
        // …and post-headroom RX addrs (steady-state recycles at base + 512 —
        // rejecting these starved reception, GPT-1). The kernel masks to the
        // chunk base, so every in-region remainder submits the same frame.
        assert!(fill_offset_submittable(512, region));
        assert!(fill_offset_submittable(4096 + 512, region));
        assert!(fill_offset_submittable(region - 4096 + 512, region));
        assert!(fill_offset_submittable(256, region));
        assert!(fill_offset_submittable(4095, region));
        assert!(fill_offset_submittable(region - 1, region));
        // Only the frame base must be owned: out-of-region bases refuse.
        assert!(!fill_offset_submittable(region, region));
        assert!(!fill_offset_submittable(region + 512, region));
        assert!(!fill_offset_submittable(u64::MAX, region));
    }

    #[test]
    fn recycle_completed_tx_offset_drops_invalid_completion_9900() {
        let _counter_lock = COUNTER_TEST_LOCK.lock().expect("counter test lock");
        let mut binding = BindingWorker::new_for_mirror_test(7, 1, 11, 0);
        let free_before = binding.tx_pipeline.free_tx_frames.len();
        let invalid_before = TX_COMPLETION_INVALID_TOTAL.load(Ordering::Relaxed);
        let mut shared = Vec::new();
        // Untracked RX-addr shape, region-exact OOB, aligned-huge: all dropped.
        recycle_completed_tx_offset(&mut binding, &mut shared, 256);
        recycle_completed_tx_offset(&mut binding, &mut shared, 256 * 4096);
        recycle_completed_tx_offset(&mut binding, &mut shared, (u64::MAX - 4095) & !4095);
        assert_eq!(binding.tx_pipeline.free_tx_frames.len(), free_before);
        assert!(shared.is_empty());
        assert_eq!(
            TX_COMPLETION_INVALID_TOTAL.load(Ordering::Relaxed),
            invalid_before + 3
        );
        // Control: pop-then-record-then-complete (a genuine submit/completion
        // pair) recycles byte-identically with no count.
        let held = binding.tx_pipeline.free_tx_frames.pop_front().unwrap();
        binding.tx_pipeline.in_flight_untracked_tx.insert(held);
        recycle_completed_tx_offset(&mut binding, &mut shared, held);
        assert_eq!(binding.tx_pipeline.free_tx_frames.len(), free_before);
        assert_eq!(
            TX_COMPLETION_INVALID_TOTAL.load(Ordering::Relaxed),
            invalid_before + 3
        );
        // GPT-2: the SAME completion delivered twice — the second finds no
        // ownership and is dropped as a duplicate, not double-pushed.
        let dup_before = TX_COMPLETION_DUPLICATE_TOTAL.load(Ordering::Relaxed);
        recycle_completed_tx_offset(&mut binding, &mut shared, held);
        assert_eq!(binding.tx_pipeline.free_tx_frames.len(), free_before);
        assert_eq!(
            TX_COMPLETION_DUPLICATE_TOTAL.load(Ordering::Relaxed),
            dup_before + 1
        );
    }
    #[test]
    fn reap_tx_completions_drains_stale_ring_at_zero_gauge_9900() {
        let _counter_lock = COUNTER_TEST_LOCK.lock().expect("counter test lock");
        let mut binding = BindingWorker::new_for_mirror_test(7, 1, 11, 0);
        binding.tx_pipeline.outstanding_tx = 0;
        binding.xsk.device.push_comp_for_test(0);
        let free_before = binding.tx_pipeline.free_tx_frames.len();
        let skew_before = TX_COMPLETION_SKEW_TOTAL.load(Ordering::Relaxed);
        let mut shared = Vec::new();
        let reaped = reap_tx_completions(&mut binding, &mut shared);
        // Ring drained (no wedging) but NOT recycled (no double-push).
        assert_eq!(reaped, 1);
        assert_eq!(binding.xsk.device.available(), 0);
        assert_eq!(binding.tx_pipeline.outstanding_tx, 0);
        assert_eq!(binding.tx_pipeline.free_tx_frames.len(), free_before);
        assert!(shared.is_empty());
        assert_eq!(
            TX_COMPLETION_SKEW_TOTAL.load(Ordering::Relaxed),
            skew_before + 1
        );
        // The sidecar fold is skipped too: no live stamp is disturbed.
        assert!(binding
            .tx_pipeline
            .in_flight_prepared_recycles
            .all_submit_ns_unstamped());
    }

    #[test]
    fn reap_tx_completions_counts_overdelivery_residual_9900() {
        let _counter_lock = COUNTER_TEST_LOCK.lock().expect("counter test lock");
        // set (GPT-2) distinguishes the batch members — the genuinely
        // submitted offset recycles, the bogus one drops as a duplicate.
        // (Pre-GPT-2 this recycled both after range/align filtering.)
        let mut binding = BindingWorker::new_for_mirror_test(7, 1, 11, 0);
        let first = binding.tx_pipeline.free_tx_frames.pop_front().unwrap();
        let second = binding.tx_pipeline.free_tx_frames.pop_front().unwrap();
        binding.tx_pipeline.outstanding_tx = 1;
        binding.tx_pipeline.in_flight_untracked_tx.insert(first);
        binding.xsk.device.push_comp_for_test(first);
        binding.xsk.device.push_comp_for_test(second);
        let skew_before = TX_COMPLETION_SKEW_TOTAL.load(Ordering::Relaxed);
        let dup_before = TX_COMPLETION_DUPLICATE_TOTAL.load(Ordering::Relaxed);
        let mut shared = Vec::new();
        let reaped = reap_tx_completions(&mut binding, &mut shared);
        assert_eq!(reaped, 2);
        assert_eq!(binding.tx_pipeline.outstanding_tx, 0);
        assert_eq!(
            TX_COMPLETION_SKEW_TOTAL.load(Ordering::Relaxed),
            skew_before + 1
        );
        assert_eq!(
            TX_COMPLETION_DUPLICATE_TOTAL.load(Ordering::Relaxed),
            dup_before + 1
        );
        assert_eq!(binding.tx_pipeline.free_tx_frames.len(), 255);
    }

    #[test]
    fn drain_pending_fill_drops_invalid_offset_9900() {
        let _counter_lock = COUNTER_TEST_LOCK.lock().expect("counter test lock");
        let mut binding = BindingWorker::new_for_mirror_test(7, 1, 11, 0);
        let region = 256u64 * 4096;
        binding.tx_pipeline.pending_fill_frames.push_back(0);
        binding.tx_pipeline.pending_fill_frames.push_back(256);
        binding
            .tx_pipeline
            .pending_fill_frames
            .push_back(region - 1);
        binding
            .tx_pipeline
            .pending_fill_frames
            .push_back(region + 4096);
        let invalid_before = FILL_INVALID_TOTAL.load(Ordering::Relaxed);
        assert!(drain_pending_fill(&mut binding, monotonic_nanos()));
        // Invalids are dropped, NOT requeued; the in-region triple submits
        // (base, headroom addr, last-frame tail — the kernel masks to base).
        assert!(binding.tx_pipeline.pending_fill_frames.is_empty());
        assert_eq!(binding.xsk.device.pending(), 3);
        assert_eq!(
            FILL_INVALID_TOTAL.load(Ordering::Relaxed),
            invalid_before + 1
        );
    }

    #[test]
    fn drain_pending_fill_publishes_debug_state_on_success_17186() {
        // Parent called update_binding_debug_state at the tail of every
        // successful fill drain. Seed the cadence counter just below the
        // mask so this drain's publish fires, and a pending counter that
        // only the publish flushes.
        let mut binding = BindingWorker::new_for_mirror_test(7, 1, 11, 0);
        binding.timers.debug_state_counter = crate::afxdp::binding_state::DEBUG_STATE_PUBLISH_MASK;
        binding.tx_counters.pending_direct_tx_packets = 3;
        binding.tx_pipeline.pending_fill_frames.push_back(0);
        assert!(drain_pending_fill(&mut binding, monotonic_nanos()));
        assert_eq!(
            binding.live.direct_tx_packets.load(Ordering::Relaxed),
            3,
            "successful fill drain must publish debug state (parent cadence)"
        );
        assert_eq!(binding.tx_counters.pending_direct_tx_packets, 0);
    }

    #[test]
    fn reap_fields_publishes_debug_state_at_cadence_17186() {
        // The fields reap must publish (not merely skip) when the cadence
        // fires: seed counter at the mask boundary and a pending counter.
        let _counter_lock = COUNTER_TEST_LOCK.lock().expect("counter test lock");
        let mut binding = BindingWorker::new_for_mirror_test(7, 1, 11, 0);
        binding.timers.debug_state_counter = crate::afxdp::binding_state::DEBUG_STATE_PUBLISH_MASK;
        binding.tx_counters.pending_direct_tx_packets = 5;
        binding.tx_pipeline.outstanding_tx = 1;
        let held = binding.tx_pipeline.free_tx_frames.pop_front().unwrap();
        binding.tx_pipeline.in_flight_untracked_tx.insert(held);
        binding.xsk.device.push_comp_for_test(held);
        let mut shared = Vec::new();
        let reaped = reap_tx_completions(&mut binding, &mut shared);
        assert_eq!(reaped, 1);
        assert_eq!(
            binding.live.direct_tx_packets.load(Ordering::Relaxed),
            5,
            "fields reap must publish debug state at cadence, not skip it"
        );
        assert_eq!(binding.tx_counters.pending_direct_tx_packets, 0);
    }

    #[test]
    fn zerocopy_maybe_wake_tx_suppresses_spurious_kicks_while_completions_active() {
        let mut binding = BindingWorker::new_for_mirror_test(7, 1, 11, 0);
        binding
            .live
            .bind_mode
            .store(XskBindMode::ZeroCopy.as_u8(), Ordering::Relaxed);
        binding.tx_pipeline.outstanding_tx = 8;

        let t0 = 10_000_000u64;
        binding.timers.last_tx_wake_ns = t0;
        binding.timers.last_tx_completion_ns = t0 + 50_000;

        // Even past TX_WAKE_MIN_INTERVAL_NS (50 us), recent completions
        // (< ZEROCOPY_TX_STALL_WAKE_NS = 500 us) with !needs_wakeup() must
        // suppress spurious sendto() kicks.
        let t_active = t0 + 150_000;
        maybe_wake_tx(&mut binding, false, t_active);
        assert_eq!(
            binding.telemetry.dbg_sendto_calls, 0,
            "zerocopy with active completions and !needs_wakeup() must skip sendto()"
        );

        // Once completions stall >= ZEROCOPY_TX_STALL_WAKE_NS (500 us) with
        // outstanding_tx > 0, the safety-net wake fires.
        let t_stalled = binding.timers.last_tx_completion_ns + ZEROCOPY_TX_STALL_WAKE_NS;
        maybe_wake_tx(&mut binding, false, t_stalled);
        assert_eq!(
            binding.telemetry.dbg_sendto_calls, 1,
            "zerocopy stalled >= ZEROCOPY_TX_STALL_WAKE_NS must fire safety-net sendto()"
        );

        // With outstanding_tx == 0, even an old completion stamp does not kick.
        binding.tx_pipeline.outstanding_tx = 0;
        let t_idle = t_stalled + ZEROCOPY_TX_STALL_WAKE_NS * 2;
        maybe_wake_tx(&mut binding, false, t_idle);
        assert_eq!(
            binding.telemetry.dbg_sendto_calls, 1,
            "zerocopy with outstanding_tx == 0 must not issue periodic stall kick"
        );
    }

    #[test]
    fn zerocopy_maybe_wake_rx_suppresses_spurious_polls_and_falls_back_at_10ms() {
        let mut binding = BindingWorker::new_for_mirror_test(7, 1, 11, 0);
        binding
            .live
            .bind_mode
            .store(XskBindMode::ZeroCopy.as_u8(), Ordering::Relaxed);
        let t0 = 50_000_000u64;
        binding.timers.last_rx_wake_ns = t0;

        // Past RX_WAKE_MIN_INTERVAL_NS (200 us) and RX_WAKE_IDLE_POLLS, but
        // under ZEROCOPY_RX_IDLE_WAKE_NS (10 ms) with !needs_wakeup(): must
        // suppress spurious poll(POLLIN) + sendto() syscalls.
        let t_short = t0 + RX_WAKE_MIN_INTERVAL_NS * 10;
        for _ in 0..(RX_WAKE_IDLE_POLLS + 8) {
            maybe_wake_rx(&mut binding, false, t_short);
        }
        assert_eq!(
            binding.telemetry.dbg_rx_wakeups, 0,
            "zerocopy with !needs_wakeup() must suppress wakes below 10 ms"
        );
        assert_eq!(
            binding.live.rx_wakeups.load(Ordering::Relaxed),
            0,
            "single-writer rx_wakeups counter must stay 0 while suppressed"
        );

        // At >= ZEROCOPY_RX_IDLE_WAKE_NS (10 ms), safety-net wake fires once.
        let t_fallback = t0 + ZEROCOPY_RX_IDLE_WAKE_NS;
        maybe_wake_rx(&mut binding, false, t_fallback);
        assert_eq!(
            binding.telemetry.dbg_rx_wakeups, 1,
            "zerocopy safety-net RX wake must fire at ZEROCOPY_RX_IDLE_WAKE_NS"
        );
        assert_eq!(binding.live.rx_wakeups.load(Ordering::Relaxed), 1);
        assert_eq!(binding.timers.last_rx_wake_ns, t_fallback);
        assert_eq!(binding.timers.empty_rx_polls, 0);

        // Immediately after fallback wake, subsequent empty polls are suppressed again.
        let t_after = t_fallback + RX_WAKE_MIN_INTERVAL_NS * 2;
        for _ in 0..(RX_WAKE_IDLE_POLLS + 4) {
            maybe_wake_rx(&mut binding, false, t_after);
        }
        assert_eq!(
            binding.telemetry.dbg_rx_wakeups, 1,
            "suppression must resume after safety-net wake updates last_rx_wake_ns"
        );
    }

    #[test]
    fn drain_pending_fill_full_ring_skips_pop_and_preserves_queue_and_scratch() {
        let mut binding = BindingWorker::new_for_mirror_test(7, 1, 11, 0);
        // Saturate the fill ring completely so `fill_free == 0`.
        loop {
            let free = binding.xsk.device.fill_free(64);
            if free == 0 {
                break;
            }
            let mut fill = binding.xsk.device.fill(free);
            let inserted = fill.insert((0..free).map(|i| (i as u64) * 4096));
            fill.commit();
            assert_eq!(inserted, free);
        }
        assert_eq!(binding.xsk.device.fill_free(1), 0);

        let expected_pending = VecDeque::from(vec![0u64, 4096, 8192, 12288]);
        binding.tx_pipeline.pending_fill_frames = expected_pending.clone();
        binding.scratch.scratch_fill = vec![0xCAFE_0000];

        assert!(
            !drain_pending_fill(&mut binding, monotonic_nanos()),
            "full fill ring must return false without draining"
        );
        assert_eq!(
            binding.tx_pipeline.pending_fill_frames, expected_pending,
            "full fill ring must preserve pending_fill_frames order and length without popping"
        );
        assert_eq!(
            binding.scratch.scratch_fill,
            vec![0xCAFE_0000],
            "full fill ring must return before touching scratch_fill"
        );
        assert_eq!(
            binding.telemetry.dbg_fill_failed, 0,
            "pre-checked full fill ring must not incur failed reserve churn"
        );
    }

    #[test]
    fn drain_pending_fill_partial_ring_submits_available_without_fill_failed() {
        let mut binding = BindingWorker::new_for_mirror_test(7, 1, 11, 0);
        // Leave exactly 2 slots free in the fill ring.
        let cap = binding.xsk.device.fill_free(u32::MAX);
        assert!(cap >= 4);
        {
            let prefill = cap - 2;
            let mut fill = binding.xsk.device.fill(prefill);
            assert_eq!(
                fill.insert((0..prefill).map(|i| (i as u64) * 4096)),
                prefill
            );
            fill.commit();
        }
        assert_eq!(binding.xsk.device.fill_free(8), 2);

        binding.tx_pipeline.pending_fill_frames =
            VecDeque::from(vec![0u64, 4096, 8192, 12288, 16384]);
        assert!(drain_pending_fill(&mut binding, monotonic_nanos()));
        assert_eq!(binding.telemetry.dbg_fill_submitted, 2);
        assert_eq!(binding.telemetry.dbg_fill_failed, 0);
        assert_eq!(
            binding.tx_pipeline.pending_fill_frames,
            VecDeque::from(vec![8192u64, 12288, 16384]),
            "only the free-slot prefix must be popped; remainder stays in FIFO order"
        );
    }

    #[test]
    fn zerocopy_maybe_wake_tx_backlog_threshold_and_rate_limit() {
        let mut binding = BindingWorker::new_for_mirror_test(7, 1, 11, 0);
        binding
            .live
            .bind_mode
            .store(XskBindMode::ZeroCopy.as_u8(), Ordering::Relaxed);
        // Silence expected EBADF stderr from test fd = -1.
        binding.telemetry.dbg_sendto_err = 5;

        let t0 = 20_000_000u64;
        binding.timers.last_tx_wake_ns = t0;
        binding.timers.last_tx_completion_ns = t0 + TX_WAKE_MIN_INTERVAL_NS;

        // Just below threshold (255) with active completions & !needs_wakeup():
        // stays suppressed even past TX_WAKE_MIN_INTERVAL_NS.
        binding.tx_pipeline.outstanding_tx = ZEROCOPY_TX_BACKLOG_WAKE_THRESHOLD - 1;
        let t_past_interval = t0 + TX_WAKE_MIN_INTERVAL_NS * 2;
        maybe_wake_tx(&mut binding, false, t_past_interval);
        assert_eq!(
            binding.telemetry.dbg_sendto_calls, 0,
            "outstanding_tx below ZEROCOPY_TX_BACKLOG_WAKE_THRESHOLD must stay suppressed"
        );

        // At threshold (256), still within TX_WAKE_MIN_INTERVAL_NS: rate-limited.
        binding.tx_pipeline.outstanding_tx = ZEROCOPY_TX_BACKLOG_WAKE_THRESHOLD;
        let t_too_soon = t0 + TX_WAKE_MIN_INTERVAL_NS - 1;
        maybe_wake_tx(&mut binding, false, t_too_soon);
        assert_eq!(
            binding.telemetry.dbg_sendto_calls, 0,
            "backlog wake must remain rate-limited within TX_WAKE_MIN_INTERVAL_NS"
        );

        // At threshold (256) and past TX_WAKE_MIN_INTERVAL_NS, even with recent
        // completions (< ZEROCOPY_TX_STALL_WAKE_NS): fires sendto() once.
        binding.timers.last_tx_completion_ns = t_past_interval - 1_000;
        maybe_wake_tx(&mut binding, false, t_past_interval);
        assert_eq!(
            binding.telemetry.dbg_sendto_calls, 1,
            "outstanding_tx >= ZEROCOPY_TX_BACKLOG_WAKE_THRESHOLD past interval must kick"
        );
        assert_eq!(binding.timers.last_tx_wake_ns, t_past_interval);

        // Immediately after firing, even a larger backlog stays rate-limited
        // until TX_WAKE_MIN_INTERVAL_NS elapses again.
        binding.tx_pipeline.outstanding_tx = ZEROCOPY_TX_BACKLOG_WAKE_THRESHOLD * 4;
        let t_still_limited = t_past_interval + TX_WAKE_MIN_INTERVAL_NS - 1;
        binding.timers.last_tx_completion_ns = t_still_limited;
        maybe_wake_tx(&mut binding, false, t_still_limited);
        assert_eq!(
            binding.telemetry.dbg_sendto_calls, 1,
            "backlog wake must stay rate-limited after firing"
        );

        // Once TX_WAKE_MIN_INTERVAL_NS elapses again, fires a second kick.
        let t_next_kick = t_past_interval + TX_WAKE_MIN_INTERVAL_NS;
        binding.timers.last_tx_completion_ns = t_next_kick;
        maybe_wake_tx(&mut binding, false, t_next_kick);
        assert_eq!(
            binding.telemetry.dbg_sendto_calls, 2,
            "backlog wake must fire again after TX_WAKE_MIN_INTERVAL_NS"
        );
    }

    #[test]
    fn fill_wake_due_wakes_immediately_at_low_watermark_and_rate_limits_above() {
        assert_eq!(FILL_WAKE_LOW_WATERMARK, 512);
        let t0 = 10_000_000u64;

        // Low watermark (<= 512 posted frames): needs_wakeup() wakes immediately
        // even 1 ns after the prior wake (zero starvation risk).
        assert!(fill_wake_due(true, 0, t0, t0 + 1));
        assert!(fill_wake_due(true, FILL_WAKE_LOW_WATERMARK, t0, t0 + 1));

        // Above low watermark (> 512 posted frames): needs_wakeup() is
        // rate-limited until TX_WAKE_MIN_INTERVAL_NS (50 us) elapses.
        assert!(
            !fill_wake_due(true, FILL_WAKE_LOW_WATERMARK + 1, t0, t0 + 1),
            "needs_wakeup above low watermark must be rate-limited within 50 us"
        );
        assert!(
            !fill_wake_due(
                true,
                FILL_WAKE_LOW_WATERMARK + 1,
                t0,
                t0 + TX_WAKE_MIN_INTERVAL_NS - 1
            ),
            "needs_wakeup above low watermark must stay suppressed before TX_WAKE_MIN_INTERVAL_NS"
        );
        assert!(
            fill_wake_due(
                true,
                FILL_WAKE_LOW_WATERMARK + 1,
                t0,
                t0 + TX_WAKE_MIN_INTERVAL_NS
            ),
            "needs_wakeup above low watermark must fire once TX_WAKE_MIN_INTERVAL_NS elapses"
        );

        // When !needs_wakeup(), stays suppressed regardless of watermark until
        // FILL_WAKE_SAFETY_INTERVAL_NS backstop elapses.
        assert!(!fill_wake_due(false, 0, t0, t0 + TX_WAKE_MIN_INTERVAL_NS));
        assert!(!fill_wake_due(
            false,
            0,
            t0,
            t0 + FILL_WAKE_SAFETY_INTERVAL_NS - 1
        ));
        assert!(fill_wake_due(
            false,
            0,
            t0,
            t0 + FILL_WAKE_SAFETY_INTERVAL_NS
        ));
    }

    #[test]
    fn drain_pending_fill_crossing_low_watermark_still_wakes_rx() {
        let mut binding = BindingWorker::new_for_mirror_test(7, 1, 11, 0);
        binding
            .live
            .bind_mode
            .store(XskBindMode::ZeroCopy.as_u8(), Ordering::Relaxed);
        // Use a 1024-entry fill ring so we can cross FILL_WAKE_LOW_WATERMARK (512).
        binding.xsk.device = crate::xsk_ffi::DeviceQueue::new_for_test(-1, 1024);

        // Pre-fill 500 frames: pending_before = 500 <= FILL_WAKE_LOW_WATERMARK (512).
        let prefill = FILL_WAKE_LOW_WATERMARK - 12;
        {
            let mut fill = binding.xsk.device.fill(prefill);
            let inserted = fill.insert((0..prefill).map(|i| ((i % 256) as u64) * 4096));
            fill.commit();
            assert_eq!(inserted, prefill);
        }
        assert_eq!(binding.xsk.device.pending(), prefill);
        binding.xsk.device.set_fill_needs_wakeup_for_test(true);
        assert!(binding.xsk.device.needs_wakeup());

        let t0 = 30_000_000u64;
        binding.timers.last_rx_wake_ns = t0;

        // Queue 32 frames so post-commit pending() = 532 > FILL_WAKE_LOW_WATERMARK (512),
        // while pre-commit pending_before = 500 <= 512. Within TX_WAKE_MIN_INTERVAL_NS,
        // drain_pending_fill MUST still wake RX immediately.
        for i in 0..32u64 {
            binding
                .tx_pipeline
                .pending_fill_frames
                .push_back((i % 256) * 4096);
        }
        assert!(drain_pending_fill(&mut binding, t0 + 1));
        assert_eq!(binding.xsk.device.pending(), prefill + 32);
        assert!(binding.xsk.device.pending() > FILL_WAKE_LOW_WATERMARK);
        assert_eq!(
            binding.telemetry.dbg_rx_wakeups, 1,
            "crossing FILL_WAKE_LOW_WATERMARK from pending_before <= 512 to pending_after > 512 \
             within TX_WAKE_MIN_INTERVAL_NS must still wake RX when needs_wakeup() is set"
        );

        // Next batch starts with pending_before = 532 > 512 within TX_WAKE_MIN_INTERVAL_NS:
        // must be rate-limited.
        for i in 0..32u64 {
            binding
                .tx_pipeline
                .pending_fill_frames
                .push_back((i % 256) * 4096);
        }
        assert!(drain_pending_fill(&mut binding, t0 + 2));
        assert_eq!(binding.xsk.device.pending(), prefill + 64);
        assert_eq!(
            binding.telemetry.dbg_rx_wakeups, 1,
            "drain starting above FILL_WAKE_LOW_WATERMARK within TX_WAKE_MIN_INTERVAL_NS must stay rate-limited"
        );
    }
}

#[cfg(test)]
#[path = "rings_19854_tests.rs"]
mod rings_19854_tests;
