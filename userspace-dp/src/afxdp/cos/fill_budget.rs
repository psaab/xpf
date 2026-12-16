//! #19311: two-dimensional (byte + UMEM fill-frame) CoS admission budget
//! helpers (`docs/cos-traffic-shaping.md` "Admission Control" / "Memory
//! Accounting").
//!
//! On the zero-copy / in-place path (`PreparedTxRecycle::FillOnSlot*`), each
//! queued `CoSPendingTxItem::Prepared` pins one RX fill frame belonging to an
//! ingress binding (`rx_fill_frames = rx_fill_frames_for_driver(driver,
//! ring_entries) = 2 * ring_entries`, default 2,048 at `ring_entries = 1024`).
//! Byte-only CoS limits allow a backlogged shaped queue (especially under
//! small-packet traffic or multi-flow expansion) to pin all 2,048 fill frames,
//! emptying the ingress fill ring and dropping EVERY traffic class in hardware
//! (`rx_xsk_buff_alloc_err`) with zero CoS admission drops counted.
//!
//! These pure `const` helpers enforce coupled, priority-aware bounds on
//! `FillOnSlot*` frames per ingress binding:
//! - **Per-queue cap (`rx_fill_frames / 4`)**: no single queue may pin more
//!   than 25% of an ingress binding's RX fill pool (512 frames at ring=1024,
//!   matching the #15096 `pending_neigh_cap` discipline).
//! - **Per-ingress-slot hard budget (`rx_fill_frames / 2`)**: across all CoS
//!   queues sharing that UMEM, pinned fill frames for one ingress slot never
//!   exceed 50% of its RX fill pool (1,024 frames at ring=1024), leaving at
//!   least 50% (`1 * ring_entries`) outside CoS for live RX/TX circulation and
//!   `pending_neigh`.
//! - **Priority-exclusive strict-high reserve (top 1/16 of slot budget, min 1
//!   whenever `slot_budget >= 2`)**: 64 frames at ring=1024 reserved
//!   EXCLUSIVELY for `strict-high` (`priority == 0`) queues. No number of
//!   saturated non-`strict-high` queues (2, 6, 8, or more) can ever push
//!   `slot_pinned` above `non_strict_high_ceiling` (960 at ring=1024),
//!   guaranteeing `strict-high` / control admission.
//! - **Quiet-queue headroom (next 1/16 of slot budget)**: 64 frames at
//!   ring=1024 between `slot_shared_limit` (896) and `non_strict_high_ceiling`
//!   (960) reserved for low-occupancy non-`strict-high` queues
//!   (`queue_pinned < queue_headroom_min`, 16 frames at ring=1024).
//! - **Fill-frame ECN pressure (`cos_fill_frame_ecn_pressure`)**: signals ECN
//!   CE-marking on admitted `FillOnSlot*` frames at 2/3 of `queue_cap` (341
//!   frames at ring=1024) or (for non-`strict-high` queues) 2/3 of
//!   `slot_shared_limit` (597 frames), giving large-buffer `shared_exact` TCP
//!   flows smooth ECN backoff before the hard tail-drop cliff.

/// CoS priority rank for `strict-high` (`forwarding_build/cos.rs::cos_priority_rank`).
pub(in crate::afxdp) const COS_FILL_FRAME_STRICT_HIGH_PRIORITY: u8 = 0;

/// Per-ingress-binding hard ceiling on CoS-pinned `FillOnSlot*` frames across
/// all queues on the worker sharing that UMEM (`rx_fill_frames / 2`, min 1).
#[inline]
pub(in crate::afxdp) const fn cos_fill_frame_slot_budget(rx_fill_frames: u32) -> u32 {
    let half = rx_fill_frames / 2;
    if half > 0 { half } else { 1 }
}

/// Per-queue ceiling on CoS-pinned `FillOnSlot*` frames (`rx_fill_frames / 4`,
/// min 1; 512 frames at default `ring_entries = 1024`).
#[inline]
pub(in crate::afxdp) const fn cos_fill_frame_queue_cap(rx_fill_frames: u32) -> u32 {
    let quarter = rx_fill_frames / 4;
    if quarter > 0 { quarter } else { 1 }
}

/// Tail slice of `cos_fill_frame_slot_budget` reserved exclusively for
/// `strict-high` (`priority == 0`) queues. 1/16 of `slot_budget` (64 frames at
/// ring=1024), clamped to at least 1 frame whenever `slot_budget >= 2`
/// (`rx_fill_frames >= 4`) so even tiny pools preserve strict-high headroom.
#[inline]
pub(in crate::afxdp) const fn cos_fill_frame_strict_high_reserve(rx_fill_frames: u32) -> u32 {
    let total = cos_fill_frame_slot_budget(rx_fill_frames);
    if total < 2 {
        return 0;
    }
    let slice = total / 16;
    if slice > 0 { slice } else { 1 }
}

/// Maximum `slot_pinned_fill_frames` reachable by ANY combination of
/// non-`strict-high` (`priority > 0`) queues (`slot_budget -
/// strict_high_reserve`; 960 frames at ring=1024).
#[inline]
pub(in crate::afxdp) const fn cos_fill_frame_non_strict_high_ceiling(rx_fill_frames: u32) -> u32 {
    let total = cos_fill_frame_slot_budget(rx_fill_frames);
    let reserve = cos_fill_frame_strict_high_reserve(rx_fill_frames);
    let ceiling = total.saturating_sub(reserve);
    if ceiling > 0 { ceiling } else { 1 }
}

/// Shared-pool ceiling available to non-`strict-high` queues already at or
/// above `cos_fill_frame_queue_headroom_min`. Carves quiet-queue headroom
/// (1/16 of `slot_budget`, min 1 when `non_strict_high_ceiling >= 2`; 64
/// frames at ring=1024 -> shared limit 896) below `non_strict_high_ceiling`.
#[inline]
pub(in crate::afxdp) const fn cos_fill_frame_slot_shared_limit(rx_fill_frames: u32) -> u32 {
    let total = cos_fill_frame_slot_budget(rx_fill_frames);
    let non_sh = cos_fill_frame_non_strict_high_ceiling(rx_fill_frames);
    if non_sh < 2 {
        return non_sh;
    }
    let raw_quiet = total / 16;
    let quiet = if raw_quiet > 0 { raw_quiet } else { 1 };
    let max_quiet = non_sh - 1;
    let quiet = if quiet < max_quiet { quiet } else { max_quiet };
    non_sh - quiet
}

/// Per-queue guaranteed fill-frame threshold for non-`strict-high` quiet
/// queues (`(quiet_headroom / 4).max(1)`, 16 frames at ring=1024).
#[inline]
pub(in crate::afxdp) const fn cos_fill_frame_queue_headroom_min(rx_fill_frames: u32) -> u32 {
    let non_sh = cos_fill_frame_non_strict_high_ceiling(rx_fill_frames);
    let shared = cos_fill_frame_slot_shared_limit(rx_fill_frames);
    let quiet = non_sh.saturating_sub(shared);
    let per_queue_min = quiet / 4;
    if per_queue_min > 0 { per_queue_min } else { 1 }
}

/// Pure two-dimensional, priority-aware UMEM fill-frame admission predicate.
///
/// Returns `true` if admitting one more `FillOnSlot*` frame from an ingress
/// binding with `rx_fill_frames` would exceed either:
/// 1. this queue's per-queue fill-frame cap (`cos_fill_frame_queue_cap`), or
/// 2. this queue's priority-aware ingress-slot ceiling:
///    - `strict-high` (`queue_priority == 0`): `cos_fill_frame_slot_budget`
///      (1,024 at ring=1024, including the exclusive 64-frame tail reserve);
///    - quiet non-`strict-high` (`queue_pinned < queue_headroom_min`):
///      `cos_fill_frame_non_strict_high_ceiling` (960 at ring=1024);
///    - backlogged non-`strict-high`: `cos_fill_frame_slot_shared_limit` (896).
#[inline]
pub(in crate::afxdp) const fn cos_fill_frame_admission_exceeded(
    rx_fill_frames: u32,
    queue_priority: u8,
    queue_pinned_fill_frames: u32,
    slot_pinned_fill_frames: u32,
) -> bool {
    let queue_cap = cos_fill_frame_queue_cap(rx_fill_frames);
    if queue_pinned_fill_frames >= queue_cap {
        return true;
    }
    let slot_limit = if queue_priority == COS_FILL_FRAME_STRICT_HIGH_PRIORITY {
        cos_fill_frame_slot_budget(rx_fill_frames)
    } else if queue_pinned_fill_frames < cos_fill_frame_queue_headroom_min(rx_fill_frames) {
        cos_fill_frame_non_strict_high_ceiling(rx_fill_frames)
    } else {
        cos_fill_frame_slot_shared_limit(rx_fill_frames)
    };
    slot_pinned_fill_frames >= slot_limit
}

/// #19311: fill-frame ECN pressure predicate for admitted `FillOnSlot*` frames.
///
/// Fires once `queue_pinned_fill_frames >= queue_cap * 2 / 3` (341 at
/// ring=1024) or, for non-`strict-high` queues, once
/// `slot_pinned_fill_frames >= slot_shared_limit * 2 / 3` (597 at ring=1024).
/// `strict-high` (`priority == 0`) ignores low-priority shared-pool occupancy
/// so best-effort congestion cannot falsely ECN-mark quiet control traffic.
/// Caller checks drop flags first so doomed fill-frame drops are never marked.
#[cfg(test)]
#[inline]
pub(in crate::afxdp) const fn cos_fill_frame_ecn_pressure(
    rx_fill_frames: u32,
    queue_priority: u8,
    queue_pinned_fill_frames: u32,
    slot_pinned_fill_frames: u32,
) -> bool {
    let queue_ecn = (cos_fill_frame_queue_cap(rx_fill_frames) * 2) / 3;
    let queue_ecn = if queue_ecn > 0 { queue_ecn } else { 1 };
    if queue_pinned_fill_frames >= queue_ecn {
        return true;
    }
    if queue_priority == COS_FILL_FRAME_STRICT_HIGH_PRIORITY {
        return false;
    }
    let shared_ecn = (cos_fill_frame_slot_shared_limit(rx_fill_frames) * 2) / 3;
    let shared_ecn = if shared_ecn > 0 { shared_ecn } else { 1 };
    slot_pinned_fill_frames >= shared_ecn
}

/// #20095: Returns `true` for best-effort (non-`strict-high`, non-guaranteed,
/// non-exact) queues that share the lower best-effort sub-cap so their backlog
/// cannot starve guaranteed/exact classes down to the 16-frame quiet headroom.
#[inline]
pub(in crate::afxdp) const fn cos_fill_frame_queue_is_best_effort(
    queue_priority: u8,
    guarantee_enabled: bool,
    exact: bool,
) -> bool {
    queue_priority != COS_FILL_FRAME_STRICT_HIGH_PRIORITY && !guarantee_enabled && !exact
}

/// #20095: Aggregate fill-frame cap for backlogged best-effort queues on one
/// ingress slot (`min(queue_cap, slot_shared_limit)`; 512 frames at ring=1024).
/// A single uncontended best-effort queue still reaches its full `queue_cap`,
/// while any number of flooded best-effort queues leave `slot_shared_limit -
/// best_effort_quiet_ceiling` (320 frames at ring=1024) exclusively reserved
/// for guaranteed/exact classes.
#[inline]
pub(in crate::afxdp) const fn cos_fill_frame_best_effort_slot_cap(rx_fill_frames: u32) -> u32 {
    let qcap = cos_fill_frame_queue_cap(rx_fill_frames);
    let shared = cos_fill_frame_slot_shared_limit(rx_fill_frames);
    if qcap < shared { qcap } else { shared }
}

/// #20095: Aggregate fill-frame ceiling reachable by quiet best-effort queues
/// (`best_effort_slot_cap + quiet_headroom`, clamped to `non_strict_high_ceiling`;
/// 576 frames at ring=1024).
#[inline]
pub(in crate::afxdp) const fn cos_fill_frame_best_effort_quiet_ceiling(
    rx_fill_frames: u32,
) -> u32 {
    let non_sh = cos_fill_frame_non_strict_high_ceiling(rx_fill_frames);
    let shared = cos_fill_frame_slot_shared_limit(rx_fill_frames);
    let quiet = non_sh.saturating_sub(shared);
    let cap = cos_fill_frame_best_effort_slot_cap(rx_fill_frames).saturating_add(quiet);
    if cap < non_sh { cap } else { non_sh }
}

/// #20095: Guarantee-aware UMEM fill-frame admission predicate.
///
/// Enforces every `#19311` per-queue, `strict-high`-reserve, and slot-budget
/// ceiling, and additionally caps aggregate best-effort occupancy
/// (`slot_best_effort_pinned`) at `best_effort_slot_cap` /
/// `best_effort_quiet_ceiling` so best-effort backlog cannot crowd out
/// guaranteed/exact (`guarantee_enabled || exact`) classes.
#[inline]
pub(in crate::afxdp) const fn cos_fill_frame_admission_exceeded_for_class(
    rx_fill_frames: u32,
    queue_priority: u8,
    guarantee_enabled: bool,
    exact: bool,
    queue_pinned_fill_frames: u32,
    slot_pinned_fill_frames: u32,
    slot_best_effort_pinned: u32,
) -> bool {
    if cos_fill_frame_admission_exceeded(
        rx_fill_frames,
        queue_priority,
        queue_pinned_fill_frames,
        slot_pinned_fill_frames,
    ) {
        return true;
    }
    if cos_fill_frame_queue_is_best_effort(queue_priority, guarantee_enabled, exact) {
        let be_limit = if queue_pinned_fill_frames < cos_fill_frame_queue_headroom_min(rx_fill_frames)
        {
            cos_fill_frame_best_effort_quiet_ceiling(rx_fill_frames)
        } else {
            cos_fill_frame_best_effort_slot_cap(rx_fill_frames)
        };
        if slot_best_effort_pinned >= be_limit {
            return true;
        }
    }
    false
}

/// #20095: Guarantee-aware fill-frame ECN pressure predicate.
///
/// - Own-queue pressure (`queue_pinned >= queue_cap * 2 / 3`) applies to all classes.
/// - `strict-high` ignores shared occupancy.
/// - Guaranteed/exact queues ignore best-effort occupancy (`slot_pinned -
///   slot_best_effort_pinned`), so best-effort backlog never falsely CE-marks
///   quiet guaranteed/exact ECT traffic while multi-queue guaranteed saturation
///   still gets ECN backoff before `slot_shared_limit`.
/// - Best-effort queues react to both `slot_pinned >= shared_ecn` and
///   `slot_best_effort_pinned >= best_effort_slot_cap * 2 / 3`.
#[inline]
pub(in crate::afxdp) const fn cos_fill_frame_ecn_pressure_for_class(
    rx_fill_frames: u32,
    queue_priority: u8,
    guarantee_enabled: bool,
    exact: bool,
    queue_pinned_fill_frames: u32,
    slot_pinned_fill_frames: u32,
    slot_best_effort_pinned: u32,
) -> bool {
    let queue_ecn = (cos_fill_frame_queue_cap(rx_fill_frames) * 2) / 3;
    let queue_ecn = if queue_ecn > 0 { queue_ecn } else { 1 };
    if queue_pinned_fill_frames >= queue_ecn {
        return true;
    }
    if queue_priority == COS_FILL_FRAME_STRICT_HIGH_PRIORITY {
        return false;
    }
    let shared_ecn = (cos_fill_frame_slot_shared_limit(rx_fill_frames) * 2) / 3;
    let shared_ecn = if shared_ecn > 0 { shared_ecn } else { 1 };
    if cos_fill_frame_queue_is_best_effort(queue_priority, guarantee_enabled, exact) {
        let be_ecn = (cos_fill_frame_best_effort_slot_cap(rx_fill_frames) * 2) / 3;
        let be_ecn = if be_ecn > 0 { be_ecn } else { 1 };
        slot_pinned_fill_frames >= shared_ecn || slot_best_effort_pinned >= be_ecn
    } else {
        let guaranteed_pinned = slot_pinned_fill_frames.saturating_sub(slot_best_effort_pinned);
        guaranteed_pinned >= shared_ecn
    }
}

// Compile-time pins for default ring=1024 (rx_fill_frames=2048) and tiny pools.
const _: () = assert!(cos_fill_frame_queue_cap(2048) == 512);
const _: () = assert!(cos_fill_frame_best_effort_slot_cap(2048) == 512);
const _: () = assert!(cos_fill_frame_best_effort_quiet_ceiling(2048) == 576);
const _: () = assert!(cos_fill_frame_slot_shared_limit(2048) == 896);
const _: () = assert!(cos_fill_frame_non_strict_high_ceiling(2048) == 960);
const _: () = assert!(cos_fill_frame_strict_high_reserve(2048) == 64);
const _: () = assert!(cos_fill_frame_slot_budget(2048) == 1024);
const _: () = assert!(cos_fill_frame_queue_headroom_min(2048) == 16);
const _: () = assert!(cos_fill_frame_slot_budget(2048) < 2048);
const _: () = assert!(cos_fill_frame_strict_high_reserve(4) == 1);
const _: () = assert!(cos_fill_frame_non_strict_high_ceiling(4) == 1);
const _: () = assert!(cos_fill_frame_slot_budget(4) == 2);
const _: () = assert!(cos_fill_frame_slot_shared_limit(6) == 1);
const _: () = assert!(cos_fill_frame_non_strict_high_ceiling(6) == 2);
const _: () = assert!(cos_fill_frame_slot_budget(6) == 3);
