// Per-flow admission gates (share/buffer caps, ECN CE-marking) +
// flow-fair (SFQ) queue promotion. `cos_effective_burst_bytes` is
// imported via `super::cos_effective_burst_bytes` (cos/mod.rs
// re-export) so admission stays agnostic to which sibling module
// owns the helper (#16545: explicit buffer honoured, one-frame floor).

use crate::afxdp::tx_frame_capacity;
use crate::afxdp::types::{
    CoSInterfaceRuntime, CoSPendingTxItem, CoSQueueRuntime, FlowFairState, WorkerCoSQueueFastPath,
};
use crate::afxdp::umem::MmapArea;

use super::ecn::{maybe_mark_ecn_ce, maybe_mark_ecn_ce_prepared};
use super::flow_hash::{cos_flow_hash_seed_from_os, cos_queue_prospective_active_flows};
use super::cos_effective_burst_bytes;
#[cfg(test)]
use super::COS_MIN_BURST_BYTES;

/// Minimum per-flow admission share. Sized so TCP fast-retransmit can
/// trigger reliably on a single-packet drop:
/// - 3 dupacks to trigger fast-retransmit (Linux `tcp_reordering = 3`)
/// - headroom for in-flight reordering up to ~13 MTU-sized packets
/// - 16 MTU-sized (1500 B) packets total = 24 KB
/// Below this, a single drop produces < 3 dupacks before cwnd is drained,
/// forcing an RTO with cwnd reset to 1 MSS and starting the oscillation
/// observed in #704 / #707 at high flow counts on low-rate exact queues.
/// 1500 matches the default MTU and is a conservative proxy for TCP
/// payload size; actual MSS (1460 v4 / 1440 v6) is smaller, so 16 × 1500
/// is a safe over-count of the "packets needed for fast-retransmit".
pub(in crate::afxdp) const COS_FLOW_FAIR_MIN_SHARE_BYTES: u64 = 16 * 1500;

// Compile-time pin so the floor cannot silently drift below the
// fast-retransmit-safe threshold on a rebase/refactor. Parallels the
// `const _: () = assert!` invariants in `types/mod.rs`. Lives here (at the
// constant) rather than in `tests/` so `cargo build` enforces it, not
// just `cargo test`.
const _: () = assert!(COS_FLOW_FAIR_MIN_SHARE_BYTES >= 16 * 1500);

/// Hard upper bound on per-flow fair queue residence time. Without
/// this, `cos_flow_aware_buffer_limit` can scale the aggregate cap
/// to `COS_FLOW_FAIR_BUCKETS × COS_FLOW_FAIR_MIN_SHARE_BYTES`
/// (~98 MB at max with 4096 buckets × 24 KB), which on a 1 Gbps
/// queue is ~786 ms of queueing — far outside the scheduler's
/// predictable regime. 5 ms is ~5×
/// BDP at 1 Gbps cluster RTT and keeps the tail bounded while
/// leaving generous room for bulk TCP. Tracked in #717.
pub(in crate::afxdp) const COS_FLOW_FAIR_MAX_QUEUE_DELAY_NS: u64 = 5_000_000;

// Compile-time sanity: must be at least 1 ms. Below that TCP has
// no room to grow cwnd past a handful of packets.
const _: () = assert!(COS_FLOW_FAIR_MAX_QUEUE_DELAY_NS >= 1_000_000);

/// #717 hb166 T-5: assumed drain rate for the delay cap on an UNSHAPED
/// (transparent) flow-fair queue. `transmit_rate_bytes == 0` means
/// "no shaper / full bucket", NOT "zero drain rate" — an unshaped queue
/// drains at the physical link rate. Anchoring the #717 delay cap to
/// this floor (instead of the literal 0 rate) keeps the flow-aware
/// aggregate buffer expanding for a new flow on an unshaped queue, so a
/// mouse's first packet is not dropped at the aggregate cap while
/// resident elephant bytes stay — the #704/#707 regression that a
/// rate-0 `delay_cap == 0` resurrected. 10 Gb/s (1.25 GB/s) matches the
/// cluster VF line rate and yields a 6.25 MB delay cap, consistent with
/// a 10 G SHAPED queue rather than the ~98 MB an uncapped rate-0 queue
/// would otherwise reach.
pub(in crate::afxdp) const COS_FLOW_FAIR_UNSHAPED_DRAIN_RATE_BYTES: u64 = 1_250_000_000;

// Compile-time sanity: a positive floor is the whole point — a zero
// floor would re-collapse the delay cap to 0 for unshaped queues.
const _: () = assert!(COS_FLOW_FAIR_UNSHAPED_DRAIN_RATE_BYTES > 0);

/// ECN CE-marking threshold as a fraction of the relevant cap.
/// Applied to both the aggregate `buffer_limit` and the per-flow
/// `share_cap` in `apply_cos_admission_ecn_policy`.
///
/// History:
///   1/2 (initial) — marks never fired under the 16-flow / 1 Gbps
///     workload; per-flow buckets averaged ~36% of share_cap.
///   1/5 (#728)    — one-order-of-magnitude earlier marking to give
///     ECN-negotiated TCP room to halve cwnd smoothly.
///   1/3 (#754)    — 1/5 over-marked on a single-flow / low-rate
///     exact queue. Live trace on loss:xpf-userspace-fw0:
///       * 1 Gbps queue: 971K ECN marks vs. 1766 flow_share drops
///       * single iperf3 -P 1 -t 30: bimodal 1.44 Gbps spikes and
///         hard stalls to 0 bps, 78K retrans, avg 820 Mbps
///     Raising to 1/3 backs the marker off to 33% of share_cap so
///     TCP cubic has more headroom before mark pressure collapses
///     cwnd. Still fires before hard-drop, still lets ECN do its
///     job on elephant flows.
///
/// This is a tuning knob against live counter telemetry, not a
/// first-principles derivation. If `admission_ecn_marked` stays
/// pathologically low under load despite ECT traffic, lower further;
/// if marks fire so often that throughput drops (ECN double-backoff),
/// raise. Observe via `show class-of-service interface`. Longer-term
/// a rate-aware threshold (#747) replaces this single ratio with a
/// signal that scales with configured drain rate rather than buffer
/// depth alone.
pub(in crate::afxdp) const COS_ECN_MARK_THRESHOLD_NUM: u64 = 1;
pub(in crate::afxdp) const COS_ECN_MARK_THRESHOLD_DEN: u64 = 3;

// Guard against a refactor flipping the fraction. A threshold >= 1
// would never fire (queue is capped at buffer_limit) and a zero
// denominator would divide-by-zero at admission time.
const _: () = assert!(COS_ECN_MARK_THRESHOLD_NUM < COS_ECN_MARK_THRESHOLD_DEN);
const _: () = assert!(COS_ECN_MARK_THRESHOLD_DEN > 0);

/// Per-flow BDP-equivalent floor used by `cos_queue_flow_share_limit`
/// on `shared_exact` queues (#914). Computed against the cluster's
/// post-shaper RTT envelope; intentionally larger than the
/// `cos_flow_aware_buffer_limit`'s 5 ms `delay_cap` because they
/// serve different purposes — the aggregate buffer ceiling targets
/// queue-residence latency, the per-flow floor targets TCP cwnd
/// build-up at queue rate. Project memory: cluster RTT 5-7 ms
/// post-shaper; 10 ms gives ~1.5× headroom.
const RTT_TARGET_NS: u64 = 10_000_000;

/// Burst headroom multiplier applied to the per-flow `fair_share`
/// inside `cos_queue_flow_share_limit` for shared_exact queues. Set
/// to 2 to admit short bursts up to 2× the steady-state per-flow
/// allocation without tail-drops. Only binding in the moderate-N
/// regime where it exceeds `bdp_floor` and is below `buffer_limit`;
/// at high N `bdp_floor` dominates and at low N `buffer_limit` clamps.
const SHARED_EXACT_BURST_HEADROOM: u64 = 2;

/// Per-flow BDP at the queue's rate divided across `active_flows`.
/// Used as a floor in the shared_exact rate-aware cap — TCP cwnd
/// must reach approximately one BDP for the per-flow rate to fit
/// the queue's transmit rate without tail-drops.
///
/// Truncation: result truncates to 0 when `per_flow_rate <
/// 1e9 / RTT_TARGET_NS = 100 bytes/sec`. At cluster-scale rates
/// (≥ 1 Gbps queues with ≤ 4096 flows → ≥ 30.5 KB/s/flow) this is
/// far from the truncation floor. On user-configured low-rate
/// queues (e.g., 64 kbps WAN class with 100+ flows) the BDP floor
/// silently degenerates to 0 and the `MIN_SHARE` (24 KB) clamp
/// becomes the effective floor. Acceptable because the MIN_SHARE
/// floor still keeps TCP recoverable via fast-retransmit.
#[inline]
pub(in crate::afxdp) fn bdp_floor_bytes(transmit_rate_bytes: u64, active_flows: u64) -> u64 {
    let per_flow_rate = transmit_rate_bytes / active_flows.max(1);
    per_flow_rate.saturating_mul(RTT_TARGET_NS) / 1_000_000_000
}

/// #4269 (R-8c): panic-free equivalent of
/// `value.clamp(COS_FLOW_FAIR_MIN_SHARE_BYTES, buffer_limit)`.
///
/// `u64::clamp(min, max)` PANICS when `min > max`. That fires when
/// `buffer_limit < COS_FLOW_FAIR_MIN_SHARE_BYTES` (24 KB), which is a
/// LEGAL operator configuration (`set class-of-service ... buffer-size
/// 16k`). When the aggregate queue buffer is smaller than the per-flow
/// min-share floor, the aggregate ceiling is the binding constraint, so
/// the per-flow cap is `buffer_limit` itself. Lowering the floor to
/// `min(floor, buffer_limit)` keeps `lo <= hi` for every input.
#[inline]
fn clamp_flow_share_to_buffer(value: u64, buffer_limit: u64) -> u64 {
    let floor = COS_FLOW_FAIR_MIN_SHARE_BYTES.min(buffer_limit);
    value.clamp(floor, buffer_limit)
}

/// #4272: per-flow fair share = `buffer_limit.div_ceil(prospective_active)`
/// with a defensive `.max(1)` on the divisor.
///
/// `cos_queue_prospective_active_flows` already clamps its result to
/// `>= 1` (`flow_hash.rs`), so `prospective_active` is `>= 1` on every
/// real call path and the `.max(1)` here is currently unreachable
/// headroom. But `u64::div_ceil(0)` panics, so both flow-share div_ceil
/// sites — the shared_exact rate-aware cap AND the owner-local legacy
/// cap — must funnel through one guarded helper. Previously only the
/// shared_exact site inlined `prospective.max(1)`; the owner-local site
/// divided by the raw count, an asymmetry that would panic if a future
/// caller ever reached it with 0. Centralizing removes that latent
/// hazard and keeps the two paths bit-identical.
#[inline]
fn flow_share_div_ceil(buffer_limit: u64, prospective_active: u64) -> u64 {
    buffer_limit.div_ceil(prospective_active.max(1))
}

// #13064 test probe: number of `cos_queue_flow_share_limit` calls
// made on the CURRENT thread since the last reset. Thread-local so
// parallel tests in this binary cannot pollute each other's counts;
// compiled out of production builds entirely. The enqueue-path
// regression (`enqueue_computes_flow_share_limit_once_per_packet_13064`
// in tx/cos_classify_tests.rs) uses it to pin that the per-flow share
// cap is derived exactly once per enqueued packet: the ECN policy
// consumes the caller-threaded limit instead of recomputing it (a
// 64-bit `div_ceil` on owner-local flow-fair queues; a fair-share
// `div_ceil` plus a BDP-floor division on shared_exact queues).
#[cfg(test)]
thread_local! {
    static FLOW_SHARE_LIMIT_CALLS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(in crate::afxdp) fn reset_flow_share_limit_call_probe() {
    FLOW_SHARE_LIMIT_CALLS.with(|calls| calls.set(0));
}

#[cfg(test)]
pub(in crate::afxdp) fn flow_share_limit_call_probe_count() -> u64 {
    FLOW_SHARE_LIMIT_CALLS.with(|calls| calls.get())
}

#[inline]
pub(in crate::afxdp) fn cos_queue_flow_share_limit(
    queue: &CoSQueueRuntime,
    buffer_limit: u64,
    flow_bucket: usize,
) -> u64 {
    cos_queue_flow_share_limit_with_active_shards(queue, buffer_limit, flow_bucket, 1)
}

#[inline]
pub(in crate::afxdp) fn cos_queue_flow_share_limit_with_active_shards(
    queue: &CoSQueueRuntime,
    buffer_limit: u64,
    flow_bucket: usize,
    active_shards: usize,
) -> u64 {
    #[cfg(test)]
    FLOW_SHARE_LIMIT_CALLS.with(|calls| calls.set(calls.get() + 1));
    if !queue.flow_fair() {
        return buffer_limit;
    }
    // #914 (post-#785 Phase 3): shared_exact queues now enforce a
    // RATE-AWARE per-flow cap rather than passing through buffer_limit
    // unchanged. The previous unconditional return was correct as far
    // as it preserved TCP cwnd build-up (Attempt A had regressed
    // 22.3 → 16.3 Gbps + 25k retrans because the rate-unaware
    // `COS_FLOW_FAIR_MIN_SHARE_BYTES` floor of 24 KB was used as the
    // cap), but it allowed a single elephant to occupy the entire
    // queue buffer, starving mice in the same shared_exact class.
    //
    // The new cap = `max(fair_share*2, bdp_floor).clamp(MIN, buffer_limit)`:
    //
    //   - `fair_share*2` = aggregate buffer split N ways with 2×
    //     headroom for transient bursts.
    //   - `bdp_floor` = per-flow BDP at queue rate / N flows; ensures
    //     TCP cwnd can build to one BDP without tail-drops.
    //   - Clamped above by `buffer_limit` so the per-flow allocation
    //     never exceeds the aggregate; clamped below by MIN_SHARE
    //     (24 KB) for the existing guarantee.
    //
    // Behavior at low N (where bdp_floor > buffer_limit): the cap
    // clamps to buffer_limit, i.e. the formula degenerates to today's
    // behavior. This is intentional — at low N the buffer_limit
    // ceiling is the binding constraint anyway, and forcing a tighter
    // cap would regress TCP cwnd. The cap actively splits the buffer
    // only at moderate-to-high N (around N ≈ 23 flows on a 10 G
    // shared_exact queue).
    //
    // Owner-local-exact queues (low-rate, #784 workload) keep the
    // legacy aggregate/N share cap — at 1 Gbps / 12 flows the
    // 24 KB MIN floor matches TCP cwnd at 77 Mbps/flow.
    if queue.shared_exact() {
        let prospective = cos_queue_prospective_active_flows(queue, flow_bucket);
        // Copilot C.2: use `div_ceil` to match the legacy owner-local
        // path below. Truncating division systematically undersizes
        // the per-flow cap by up to (prospective - 1) bytes when
        // `buffer_limit` is not divisible by `prospective`, increasing
        // boundary-condition tail-drops. The legacy path picked
        // div_ceil for that reason; shared_exact should follow.
        let fair_share = flow_share_div_ceil(buffer_limit, prospective);
        // #16536: buffer_limit is already this worker's shard partition
        // (#11768: configured base / active_shards), while `prospective`
        // counts only this worker's local flows. The BDP floor must
        // therefore use the per-worker rate share, not the class-wide
        // rate, or one local elephant can hold 75-100% of the worker
        // budget at low-to-moderate local flow counts. Dividing the
        // rate by active_shards restores the #914 mouse protection
        // consistently with the partitioned buffer. Single-shard
        // callers (active_shards == 1) are bit-identical to before.
        let global_flows = queue
            .queue_lease_v8
            .as_ref()
            .map(|lease| u64::from(lease.v8_global_active_flows()))
            .unwrap_or(0);
        let per_worker_rate = if global_flows > 0 {
            let denom = global_flows.max(prospective);
            mul_div_u64(queue.transmit_rate_bytes(), prospective, denom)
        } else {
            queue.transmit_rate_bytes() / (active_shards.max(1) as u64)
        };
        let bdp = bdp_floor_bytes(per_worker_rate, prospective);
        return clamp_flow_share_to_buffer(
            fair_share
                .saturating_mul(SHARED_EXACT_BURST_HEADROOM)
                .max(bdp),
            buffer_limit,
        );
    }
    let prospective_active = cos_queue_prospective_active_flows(queue, flow_bucket);
    clamp_flow_share_to_buffer(
        flow_share_div_ceil(buffer_limit, prospective_active),
        buffer_limit,
    )
}

/// Effective buffer cap for the admission check. Grows with the
/// *prospective* distinct-flow count — same denominator that
/// `cos_queue_flow_share_limit` uses — so the aggregate admission
/// threshold never drops below `prospective_active ×
/// COS_FLOW_FAIR_MIN_SHARE_BYTES`.
///
/// Why "prospective" and not current `active_flow_buckets`: the per-
/// flow clamp already adds `+1` when the target bucket is empty, so it
/// reserves headroom for a newly arriving flow. If the aggregate cap
/// uses the *current* count it asymmetrically excludes that same new
/// flow and the first packet of every new flow can get rejected right
/// at the boundary even though the per-flow path was trying to admit
/// it. Matching the two denominators removes that off-by-one window.
///
/// Non-flow-fair queues (e.g. best-effort or pure rate-limited) bypass
/// this scaling; their admission is buffer-bound by the operator's
/// configured `buffer-size` alone.
///
/// This is a logical threshold only. The backing `VecDeque` storage is
/// dynamic, so raising the cap costs nothing until traffic actually
/// fills it.
///
/// #717 latency-envelope clamp: the flow-aware expansion is bounded
/// on the high side by `delay_cap = transmit_rate_bytes ×
/// COS_FLOW_FAIR_MAX_QUEUE_DELAY_NS / 1e9`, i.e. the number of bytes
/// the queue can drain in the max tolerated residence time. Without
/// this, at 4096 active buckets the cap reaches ~98 MB
/// (4096 × 24 KB MIN_SHARE), which on a 1 Gbps queue is ~786 ms
/// of queueing — far outside the scheduler's
/// predictable regime. The clamp is applied as
/// `.min(delay_cap.max(base))`: it never shrinks below the operator's
/// explicit `buffer-size`, so an operator who asked for a deeper
/// buffer still gets it. Adds one u128 multiply + divide per admission
/// decision, not per packet.
///
/// hb166 T-5: for an UNSHAPED (`transmit_rate_bytes == 0`) flow-fair
/// queue the delay rate is anchored to
/// `COS_FLOW_FAIR_UNSHAPED_DRAIN_RATE_BYTES` (physical link rate),
/// NOT the literal 0. A 0 rate collapses `delay_cap` to 0, which pins
/// the aggregate cap at `base` and drops a new flow's first packet
/// (the rate-0 twin of the #704/#707 regression this expansion exists
/// to prevent).
#[inline]
pub(in crate::afxdp) fn cos_flow_aware_buffer_limit(
    queue: &CoSQueueRuntime,
    flow_bucket: usize,
) -> u64 {
    let base = cos_effective_burst_bytes(queue.config.buffer_bytes);
    cos_flow_aware_buffer_limit_from_base(queue, flow_bucket, base)
}

#[inline]
fn mul_div_u64(base: u64, num: u64, den: u64) -> u64 {
    if num >= den {
        return base;
    }
    if let Some(prod) = base.checked_mul(num) {
        prod / den
    } else {
        ((base as u128 * num as u128) / den as u128) as u64
    }
}

#[inline]
fn cos_flow_share_limit_with_stats(
    queue: &CoSQueueRuntime,
    buffer_limit: u64,
    prospective: u64,
    global_flows: u64,
    active_shards: usize,
) -> u64 {
    if !queue.flow_fair() {
        return buffer_limit;
    }
    if queue.shared_exact() {
        let fair_share = flow_share_div_ceil(buffer_limit, prospective);
        let per_worker_rate = if global_flows > 0 {
            let denom = global_flows.max(prospective);
            mul_div_u64(queue.transmit_rate_bytes(), prospective, denom)
        } else {
            queue.transmit_rate_bytes() / (active_shards.max(1) as u64)
        };
        let bdp = bdp_floor_bytes(per_worker_rate, prospective);
        return clamp_flow_share_to_buffer(
            fair_share
                .saturating_mul(SHARED_EXACT_BURST_HEADROOM)
                .max(bdp),
            buffer_limit,
        );
    }
    clamp_flow_share_to_buffer(
        flow_share_div_ceil(buffer_limit, prospective),
        buffer_limit,
    )
}

/// Fused admission cap derivation: computes `(prospective_active, global_flows)`
/// once per packet instead of twice across `cos_shared_exact_buffer_limit` and
/// `cos_queue_flow_share_limit_with_active_shards`.
#[inline]
pub(in crate::afxdp) fn cos_admission_limits_fused(
    queue: &CoSQueueRuntime,
    flow_bucket: usize,
    active_shards: usize,
) -> (u64, u64) {
    let base = cos_effective_burst_bytes(queue.config.buffer_bytes);
    if !queue.flow_fair() {
        let buffer_limit = if queue.shared_exact() {
            let global_flows = queue
                .queue_lease_v8
                .as_ref()
                .map(|lease| u64::from(lease.v8_global_active_flows()))
                .unwrap_or(0);
            if global_flows > 0 {
                let local_flows = 1u64;
                let denom = global_flows.max(local_flows);
                mul_div_u64(base, local_flows, denom).max(tx_frame_capacity() as u64)
            } else {
                cos_shared_exact_buffer_shard_limit(base, active_shards)
            }
        } else {
            base
        };
        return (buffer_limit, buffer_limit);
    }
    let prospective = cos_queue_prospective_active_flows(queue, flow_bucket);
    let (shard_limit, global_flows) = if queue.shared_exact() {
        let global_flows = queue
            .queue_lease_v8
            .as_ref()
            .map(|lease| u64::from(lease.v8_global_active_flows()))
            .unwrap_or(0);
        let limit = if global_flows > 0 {
            let denom = global_flows.max(prospective);
            mul_div_u64(base, prospective, denom).max(tx_frame_capacity() as u64)
        } else {
            cos_shared_exact_buffer_shard_limit(base, active_shards)
        };
        (limit, global_flows)
    } else {
        (base, 0)
    };
    let delay_rate = match queue.transmit_rate_bytes() {
        0 => COS_FLOW_FAIR_UNSHAPED_DRAIN_RATE_BYTES,
        rate => rate,
    };
    let delay_cap = ((delay_rate as u128) * (COS_FLOW_FAIR_MAX_QUEUE_DELAY_NS as u128)
        / 1_000_000_000u128) as u64;
    let buffer_limit = shard_limit
        .max(prospective.saturating_mul(COS_FLOW_FAIR_MIN_SHARE_BYTES))
        .min(delay_cap.max(shard_limit));
    let flow_share_limit = cos_flow_share_limit_with_stats(
        queue,
        buffer_limit,
        prospective,
        global_flows,
        active_shards,
    );
    (buffer_limit, flow_share_limit)
}

#[inline]
fn cos_flow_aware_buffer_limit_from_base(
    queue: &CoSQueueRuntime,
    flow_bucket: usize,
    base: u64,
) -> u64 {
    if !queue.flow_fair() {
        return base;
    }
    let prospective_active = cos_queue_prospective_active_flows(queue, flow_bucket);
    // #717 hb166 T-5: rate 0 means "unshaped", not "zero drain rate". A
    // literal 0 rate collapses `delay_cap` to 0, so `.min(delay_cap.max(
    // base))` pins the aggregate cap at `base` regardless of flow count —
    // the flow-aware expansion never fires and a new flow's first packet is
    // dropped at the aggregate cap (the #704/#707 regression, rate-0 twin).
    // An unshaped queue drains at the physical link rate, so anchor the
    // delay cap to the link-rate floor when unshaped; the shaped (rate > 0)
    // path is bit-identical.
    let delay_rate = match queue.transmit_rate_bytes() {
        0 => COS_FLOW_FAIR_UNSHAPED_DRAIN_RATE_BYTES,
        rate => rate,
    };
    // u128 to keep the intermediate product safe at 10 Gbps × 5 ms
    // (plus any plausible operator-configured rate inflation).
    let delay_cap = ((delay_rate as u128) * (COS_FLOW_FAIR_MAX_QUEUE_DELAY_NS as u128)
        / 1_000_000_000u128) as u64;
    base.max(prospective_active.saturating_mul(COS_FLOW_FAIR_MIN_SHARE_BYTES))
        .min(delay_cap.max(base))
}

/// Per-worker base cap for one shard of a shared_exact queue's configured
/// buffer. Integer partitioning keeps ordinary shares from overshooting the
/// queue-wide base. A one-frame floor preserves empty-queue liveness when the
/// configured base is smaller than active_shards × frame capacity; in that
/// degenerate regime, the summed per-worker bases may exceed the config.
#[inline]
pub(in crate::afxdp) fn cos_shared_exact_buffer_shard_limit(
    buffer_bytes: u64,
    active_shards: usize,
) -> u64 {
    (buffer_bytes / active_shards.max(1) as u64).max(tx_frame_capacity() as u64)
}

/// Shared_exact admission limit, using the partitioned queue base together
/// with the standard prospective-flow expansion and #717 delay clamp.
/// Keeping the expansion after partitioning preserves #707's aggregate room
/// for each local prospective flow; with five flows, for example, the cap
/// remains at least five × `COS_FLOW_FAIR_MIN_SHARE_BYTES` unless #717's
/// per-worker delay envelope is tighter.
#[inline]
pub(in crate::afxdp) fn cos_shared_exact_buffer_limit(
    queue: &CoSQueueRuntime,
    flow_bucket: usize,
    active_shards: usize,
) -> u64 {
    let buffer_bytes = cos_effective_burst_bytes(queue.config.buffer_bytes);
    let global_flows = queue
        .queue_lease_v8
        .as_ref()
        .map(|lease| u64::from(lease.v8_global_active_flows()))
        .unwrap_or(0);
    let shard_limit = if global_flows > 0 {
        let local_flows = cos_queue_prospective_active_flows(queue, flow_bucket);
        let denom = global_flows.max(local_flows);
        mul_div_u64(buffer_bytes, local_flows, denom).max(tx_frame_capacity() as u64)
    } else {
        cos_shared_exact_buffer_shard_limit(buffer_bytes, active_shards)
    };
    cos_flow_aware_buffer_limit_from_base(queue, flow_bucket, shard_limit)
}

/// Core ECN admission decision, factored out so tests can drive it
/// without spinning up a full `BindingWorker` while still exercising
/// the exact code path that `enqueue_cos_item` uses. Mutates both the
/// item (CE bits + incremental IP checksum) and the queue's
/// `admission_ecn_marked` counter.
///
/// Returns whether the packet was marked. The caller is still
/// responsible for the subsequent drop-vs-admit decision: a
/// marked packet is ALSO admitted; a non-ECT packet above threshold
/// falls through unchanged and drops via the existing buffer/share
/// caps.
///
/// Two thresholds fire the mark, whichever trips first:
///
///   * **Aggregate**: `queue.hot.queued_bytes > buffer_limit × NUM/DEN`.
///     This is the #718 arm — it signals congestion once the entire
///     queue is past the mark fraction of its operator-configured
///     buffer, independent of per-flow accounting.
///   * **Per-flow**: `ff.flow_bucket_bytes[flow_bucket] >
///     flow_share_limit × NUM/DEN`, where `flow_share_limit` is the
///     per-flow cap the caller (`enqueue_cos_item`) derived ONCE via
///     `cos_queue_flow_share_limit` for the flow-share admission gate
///     — #13064: this policy consumes the caller's value and must
///     not recompute it. This is the
///     #722 arm. On the 16-flow / 1 Gbps exact-queue live workload
///     the aggregate queue sat at ~31% utilisation — the #718 50%
///     threshold never tripped — while per-flow buckets routinely
///     hit the 24 KB share cap and drops fired via
///     `flow_share_exceeded`. Marking off the per-flow bucket lets
///     ECN-negotiated TCP halve cwnd via ECE before the per-flow
///     cap trips the drop.
///
/// Both arms use the same `NUM/DEN` fraction. If an operator wants
/// the fraction tuned it must move in lockstep across both arms —
/// see the `admission_ecn_per_flow_threshold_matches_share_cap_denominator`
/// test for the regression pin.
///
/// Non-flow-fair queues degenerate safely: they select the aggregate
/// arm below, and the caller passes `buffer_limit` as the degenerate
/// share limit (`cos_queue_flow_share_limit` returns it unchanged
/// when `queue.flow_fair()` is false). No behaviour change on
/// best-effort or pure-rate-limited queues.
///
/// Ordering contract (#13064, research D1-12): the drop flags
/// (`flow_share_exceeded`, `buffer_exceeded`) are checked BEFORE any
/// threshold arithmetic — a packet the caller has already doomed is
/// returned unmarked without computing either arm.
#[cfg(test)]
#[inline]
pub(in crate::afxdp) fn apply_cos_admission_ecn_policy(
    queue: &mut CoSQueueRuntime,
    buffer_limit: u64,
    flow_bucket: usize,
    flow_share_limit: u64,
    flow_share_exceeded: bool,
    buffer_exceeded: bool,
    item: &mut CoSPendingTxItem,
    umem: &MmapArea,
) -> bool {
    apply_cos_admission_ecn_policy_with_fill_pressure(
        queue,
        buffer_limit,
        flow_bucket,
        flow_share_limit,
        flow_share_exceeded,
        buffer_exceeded,
        false,
        item,
        umem,
    )
}

#[inline]
#[allow(clippy::too_many_arguments)]
pub(in crate::afxdp) fn apply_cos_admission_ecn_policy_with_fill_pressure(
    queue: &mut CoSQueueRuntime,
    buffer_limit: u64,
    flow_bucket: usize,
    flow_share_limit: u64,
    flow_share_exceeded: bool,
    buffer_exceeded: bool,
    fill_frame_ecn_pressure: bool,
    item: &mut CoSPendingTxItem,
    umem: &MmapArea,
) -> bool {
    // #784: ECN mark policy differs by queue kind:
    //
    // - **Flow-fair queues** (SFQ active): mark ONLY on the
    //   per-flow threshold. An aggregate-queue mark penalises
    //   every flow that happens to enqueue during a
    //   high-aggregate window — regardless of whether THAT flow
    //   is contributing to the congestion. With N flows actively
    //   sharing a queue at its rate cap, the aggregate sits above
    //   1/3 the buffer almost permanently, so the aggregate clause
    //   used to mark effectively every packet. The per-flow cwnd
    //   collapse from the marks concentrated on flows that hadn't
    //   yet filled their bucket (because their current cwnd was
    //   smaller) — a positive feedback loop producing the observed
    //   3-winner / 9-loser bimodal rate distribution on
    //   iperf3 -P 12 to a 1 Gbps cap.
    //
    // - **Non-flow-fair queues**: the aggregate IS the right
    //   signal — there's no per-flow isolation, so aggregate
    //   saturation is the only congestion indicator available.
    //
    // Adversarial review posture (required by campaign #775 /
    // issue #784): if the flow_fair branch ever grows back to
    // include the aggregate queued_bytes check, the fairness
    // regression observed in #784 (iperf3 -P 12 returning 3
    // flows at 145 Mbps with 0 retrans and 9 flows at 50-75 Mbps
    // with thousands of retrans) WILL come back.
    //
    // #722: per-flow threshold derived from the same share cap the
    // admission gate uses — the caller (`enqueue_cos_item`) derives
    // it once and threads it in as `flow_share_limit`.
    // `cos_queue_flow_share_limit` is pure and inlined: ~5 ns on the
    // legacy owner-local path (saturating_add + max + div_ceil +
    // clamp); ~8 ns on the post-#914 shared_exact path (adds one
    // division + multiply for `bdp_floor_bytes`). #13064 (research
    // D1-12) forbids recomputing it here: pre-#13064 this body called
    // it on EVERY enqueued packet — including packets the drop flags
    // below then refused to mark, and shared_exact packets whose
    // per-flow arm is discarded outright — burning a 64-bit `div_ceil`
    // (two on shared_exact, where the BDP floor adds a second
    // division) for a result the caller already held. Two ordering
    // invariants follow:
    //   1. The drop flags gate FIRST: a packet the caller has
    //      already doomed (`flow_share_exceeded || buffer_exceeded`)
    //      is never marked, so no threshold arithmetic runs for it.
    //   2. Each queue class computes only the arm it selects.
    if flow_share_exceeded || buffer_exceeded {
        return false;
    }
    // Three classes:
    //   * flow_fair && !shared_exact — owner-local-exact (#784).
    //     Per-flow arm only; #784's fairness fix on 1 Gbps iperf-a
    //     depends on NOT marking on aggregate.
    //   * flow_fair && shared_exact — high-rate shared_exact
    //     (#785 Phase 3). Aggregate arm only; per-flow fairness is
    //     enforced by MQFQ virtual-finish-time ordering in the
    //     dequeue path, and per-flow ECN on top of that would
    //     double-signal on the same flow (MQFQ already depthens
    //     throttled flows' drain position; marking them too would
    //     collapse their cwnd twice).
    //   * !flow_fair — legacy best-effort / rate-limited queues.
    //     Aggregate arm; there is no per-flow accounting on that
    //     path.
    let should_mark = fill_frame_ecn_pressure
        || if queue.flow_fair() && !queue.shared_exact() {
        let flow_ecn_threshold = flow_share_limit
            .saturating_mul(COS_ECN_MARK_THRESHOLD_NUM)
            / COS_ECN_MARK_THRESHOLD_DEN.max(1);
        queue
            .flow_fair_state
            .as_ref()
            .expect("flow_fair queue missing FlowFairState")
            .flow_bucket_bytes[flow_bucket]
            > flow_ecn_threshold
    } else {
        let aggregate_ecn_threshold = buffer_limit
            .saturating_mul(COS_ECN_MARK_THRESHOLD_NUM)
            / COS_ECN_MARK_THRESHOLD_DEN.max(1);
        queue.hot.queued_bytes > aggregate_ecn_threshold
    };

    if !should_mark {
        return false;
    }
    // Both variants share a single `admission_ecn_marked` counter: the
    // CoS counter surfaced in `show class-of-service interface` tracks
    // how often the admission policy marked a packet, independent of
    // whether that packet is Local-owned bytes or a zero-copy UMEM
    // frame. Split subcounters can be introduced later if operators
    // ask for Local-vs-Prepared attribution.
    let marked = match item {
        CoSPendingTxItem::Local(req) => maybe_mark_ecn_ce(req),
        CoSPendingTxItem::Prepared(req) => maybe_mark_ecn_ce_prepared(req, umem),
    };
    if marked {
        queue.telemetry.drop_counters.admission_ecn_marked = queue
            .telemetry
            .drop_counters
            .admission_ecn_marked
            .wrapping_add(1);
    }
    marked
}

/// Promote every queue on a freshly-built `CoSInterfaceRuntime` onto
/// (or off) the SFQ (flow-fair) path, using the per-queue
/// `WorkerCoSQueueFastPath.shared_exact` signal as the gate. This is
/// the whole-runtime entry point — `ensure_cos_interface_runtime`
/// calls it exactly once after `build_cos_interface_runtime`. The
/// zip alignment between `runtime.queues` and
/// `iface_fast.queue_fast_path` is load-bearing: both vectors are
/// built by iterating the same `CoSInterfaceConfig.queues` slice in
/// order (`build_cos_interface_runtime` → `CoSQueueRuntime`,
/// `build_worker_cos_fast_interfaces` → `WorkerCoSQueueFastPath`),
/// so position N in one always corresponds to position N in the
/// other.  Passing both vectors through this helper — rather than
/// inlining the `zip` at the call site — lets the integration test
/// drive the exact production promotion path with hand-authored
/// fast-path state, pinning the zip + per-queue gate end-to-end.
///
/// See `promote_cos_queue_flow_fair` below for the per-queue policy
/// rationale, and the `#785` test block for the pins that guard this
/// surface against silent regressions.
#[inline]
pub(in crate::afxdp) fn apply_cos_queue_flow_fair_promotion(
    runtime: &mut CoSInterfaceRuntime,
    queue_fast_path: &[WorkerCoSQueueFastPath],
    worker_id: u32,
) {
    for (queue, queue_fast) in runtime.queues.iter_mut().zip(queue_fast_path) {
        promote_cos_queue_flow_fair(queue, queue_fast, worker_id);
    }
}

/// Promote a freshly-built queue runtime onto the SFQ (flow-fair)
/// path when its configuration warrants it, and cache the
/// `shared_exact` signal onto the runtime so future work on this
/// surface can branch on it without another iface_fast lookup.
///
/// **Current policy (post-#785 Phase 3, post-#914):** `flow_fair =
/// queue.exact` for both owner-local-exact AND shared_exact. The
/// dequeue-ordering mechanism is MQFQ virtual-finish-time (#913 fixed
/// the snapshot-rollback bug). The admission-side per-flow cap on
/// shared_exact is RATE-AWARE (#914): `cos_queue_flow_share_limit`
/// returns `max(fair_share*2, bdp_floor).clamp(MIN, buffer_limit)`
/// rather than the rate-unaware MIN floor that regressed throughput
/// in the historical attempts described below.
///
/// **Historical retrospective (issue #785):** two earlier attempts
/// to enable SFQ on shared_exact were rolled back:
///
/// 1. Naïve flip (flow_fair=queue.exact, no admission change).
///    iperf3 -P 12 on the 25 Gbps iperf-c cap regressed from
///    22.3 Gbps / 0 retrans to 16.3 Gbps / 25 k+ retrans. Root
///    cause: the per-flow share cap (`cos_queue_flow_share_limit`
///    → floor `COS_FLOW_FAIR_MIN_SHARE_BYTES` = 24 KB) and the
///    per-flow ECN arm (`apply_cos_admission_ecn_policy`) were
///    rate-unaware; on a 25 Gbps queue with 12 flows the per-flow
///    cap collapsed to ~24 KB, far below the ~5 MB BDP a
///    2 Gbps / 20 ms TCP flow needs, so admission drops and ECN
///    marks fired on nearly every packet. **#914 fixes this** by
///    making the cap rate-aware via `bdp_floor_bytes`.
///
/// 2. SFQ + aggregate-only admission (flow_fair=queue.exact;
///    `cos_queue_flow_share_limit` returns `buffer_limit` on
///    shared_exact). Throughput preserved (22-23 Gbps) but per-flow
///    CoV went UP from ~33 % to ~40-51 % over three runs because
///    per-worker SFQ DRR cannot equalise flows that are distributed
///    unevenly across workers by NIC RSS — the dominant imbalance
///    source at P=12 / 8 workers. The DRR primitive was replaced
///    with MQFQ (#913) which uses byte-rate fairness, the
///    architecturally correct primitive for TCP under pacing.
///
/// **Contract shape:** `queue_fast: &WorkerCoSQueueFastPath` is the
/// live classifier output from `build_worker_cos_fast_interfaces`,
/// i.e. the exact same field the service path (`drain_shaped_tx`,
/// `try_drain_shared_exact`, etc.) consults. Taking the reference
/// directly rather than a loose `bool` pins the contract to the
/// same struct shape production uses: tests exercise the same
/// `WorkerCoSQueueFastPath` contract rather than an unrelated
/// standalone flag, so any future addition of fields to the
/// fast-path struct (e.g. a `min_local_flow_count` guarantee for
/// the cross-worker DRR work) is automatically visible here.
///
/// **Adversarial review posture (post-#914):** the historical
/// `!shared_exact` gate is no longer in policy — `flow_fair =
/// queue.exact` for both shared_exact and owner-local-exact. The
/// `shared_exact` shadow cached onto `CoSQueueRuntime` is now the
/// branch point used by `cos_queue_flow_share_limit` to apply the
/// rate-aware admission cap (`max(fair_share*2, bdp_floor)`)
/// instead of the legacy aggregate/N share cap. Reviewers should
/// reject PRs that re-introduce the rate-unaware MIN-floor cap on
/// shared_exact without also re-validating iperf-c P=12 ≥ 22 Gbps
/// and the same-class iperf-b mouse-latency p99 (the regressions
/// historical Attempts A and B hit).
///
/// The SFQ salt is drawn only for queues that actually use the
/// flow-fair path — non-flow-fair queues never consult the seed
/// (`exact_cos_flow_bucket` is only called from the flow-fair
/// callers). Non-flow-fair queues now keep `flow_fair_state: None`
/// entirely (the salt lives on `FlowFairState`, not on the runtime
/// root) so the field is unreachable on that path.
fn promote_cos_queue_flow_fair(
    queue: &mut CoSQueueRuntime,
    queue_fast: &WorkerCoSQueueFastPath,
    worker_id: u32,
) {
    queue.config.shared_exact = queue_fast.shared_exact;
    // #917: pull V_min coordination Arc from the fast-path
    // struct.
    //
    // #8428: this used to say "only allocated on shared_exact queues", which
    // reads as shared_exact => allocated. The implication runs the OTHER way.
    // `build_shared_cos_queue_vtime_floors_reusing_existing` admits on
    // `exact && rate >= COS_SHARED_EXACT_MIN_RATE_BYTES`, a STRICT SUBSET of
    // what `queue_uses_shared_exact_service` routes (rate alone, since #1598).
    // So a non-exact high-rate queue is promoted shared_exact with `None`
    // here, and every consumer must treat that as an ordinary state rather
    // than corruption. The runtime caches it so hot-path
    // pop/push_front helpers can publish without an
    // iface_fast lookup. `worker_id` is the local thread's
    // 0-based id — used to index `vtime_floor.slots` for
    // self-publish and to skip self in V_min reads.
    queue.v_min.vtime_floor = queue_fast.vtime_floor.clone();
    queue.v_min.worker_id = worker_id;
    // #785 Phase 3 — flow-fair is enabled on EVERY exact queue,
    // including shared_exact. The dequeue-ordering mechanism is
    // MQFQ virtual-finish-time (byte-rate fair), not DRR round-robin
    // (packet-count fair) — which is the architecturally correct
    // primitive for per-flow fairness under TCP pacing. See
    // `docs/785-cross-worker-drr-retrospective.md` §4 for the
    // retrospective analysis, and `docs/785-perf-fairness-plan.md`
    // for the phased plan.
    //
    // Admission gates: `cos_queue_flow_share_limit` is RATE-AWARE
    // on shared_exact post-#914 — it returns
    // `max(fair_share*2, bdp_floor).clamp(MIN, buffer_limit)` so the
    // per-flow cap follows BDP at queue rate / N flows rather than
    // collapsing to the rate-unaware 24 KB MIN floor that caused the
    // Attempt A regression (22.3 → 16.3 Gbps).
    // `apply_cos_admission_ecn_policy` still uses the aggregate arm
    // on shared_exact (per-flow ECN remains rate-unaware).
    // #1735: every queue that reaches this promotion path is on an
    // interface with a `CoSInterfaceRuntime` (forwarding-only /
    // transparent interfaces never build one — the #1183 "useful CoS
    // state" gate), so every such queue is ELIGIBLE to run flow-fair
    // MQFQ, exact or not. Eligibility is decoupled from the runtime
    // gate (`flow_fair_state.is_some()`).
    queue.config.flow_fair_eligible = true;
    // Exact queues promote EAGERLY at build (today's behavior — they
    // always carry expected flows).
    //
    // #8428: the rest of this sentence used to claim "the V_min / v8-lease
    // coordination on shared_exact assumes a stable `flow_fair_state` for the
    // interface's lifetime". That assumption was already false when written:
    // since #1598 a NON-exact queue can be shared_exact, and the very next
    // branch leaves its `flow_fair_state` as `None` until lazy promotion. The
    // V_min path `.expect()`ed on that assumption and panicked the worker
    // (v_min.rs:212). It now treats the absence as not-applicable, so the
    // eager/lazy split below is free to stay as it is. Non-exact eligible queues stay
    // `None` here and promote lazily via the hash-free front-key
    // contention probe in `cos_queue_push_back` only once a SECOND
    // distinct flow arrives — so single-flow / uncontended best-effort
    // queues never pay the FlowFairState footprint or the per-packet
    // hash (the #1183 fast-path boundary).
    queue.flow_fair_state = if queue.config.exact {
        // #1755: new_boxed builds the ~352 KB FlowFairState directly into
        // the heap, so the giant struct never lands on this build-time
        // frame.
        let mut ff = FlowFairState::new_boxed(cos_flow_hash_seed_from_os());
        // #4254 (R-7): seed a (re)joining shared_exact worker's virtual
        // clock to the current cross-worker peer frontier. This is the
        // sole reconstruction site for a shared_exact FlowFairState
        // (exact queues never demote — queue_ops/mod.rs
        // `maybe_demote_drained_best_effort`), so it is reached on every
        // runtime rebuild — config commit, XDP rebind, per-binding
        // `reset_binding_cos_runtime` — via
        // `ensure_cos_interface_runtime_cold`. Without this, the fresh
        // queue_vtime starts at 0 and the worker's first post-settle
        // publish broadcasts a near-zero vtime into the shared V_min
        // floor. `queue_vtime` is cumulative served-bytes with no shared
        // epoch, so a surviving peer terabytes ahead then fails the
        // absolute-vtime gate (v_min.rs `cos_queue_v_min_continue`) every
        // batch, burns the hard-cap, and arms 1000 suspended drains — the
        // fairness brake pinned OFF ~99% of the rejoiner's re-warmup.
        //
        // Seeding to the MAX participating peer slot (the frontier) is
        // the do-no-harm choice: the rejoiner can never become a NEW
        // V_min below an existing peer (survivors' throttle decisions are
        // unchanged at the join instant) yet still defers to a genuine
        // laggard, whose real lower slot remains the V_min everyone
        // obeys. A genuine laggard never reaches this construction site
        // (its FlowFairState is not being rebuilt), so it is never
        // reseeded — this distinguishes "rejoining at 0" (reseed) from
        // "legitimately behind" (leave alone). Cold start / full
        // simultaneous reset → no participating peer → frontier None →
        // keep 0 (unchanged). `vtime_floor` is Some only on shared_exact
        // queues (set from the fast path above), so non-shared exact
        // queues keep the plain 0 seed.
        if let Some(floor) = queue.v_min.vtime_floor.as_ref() {
            if let Some(frontier) = floor.peer_frontier_vtime(worker_id) {
                ff.queue_vtime = frontier;
            }
        }
        Some(ff)
    } else {
        None
    };
}

#[cfg(test)]
#[path = "admission_tests.rs"]
mod tests;
