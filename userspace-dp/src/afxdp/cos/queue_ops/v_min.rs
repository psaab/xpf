use super::*;

// MQFQ V_min coordination split out of queue_ops/mod.rs per #1034 P1.
// These fns coordinate the per-queue virtual-time floor (`vtime_floor`)
// across workers participating in shared-exact queues. Together they
// implement the suspension / continuation handshake that prevents
// runaway flows from monopolizing a shared-exact queue.
//
// Publish-only-on-commit invariant (#940 + #941 + #20441):
//
// Slots are written ONLY at commit boundaries — post-settle TX-ring
// commit sites in `cos/queue_service/{service,service_prepared,
// submit_local,submit_prepared}.rs`, floor-refresh republish in
// `cos/builders.rs` (`refresh_cos_runtime_shared_root_leases`), the
// rollback path in `cos/queue_ops/push.rs` (`cos_queue_push_front` /
// `republish_worker_vtime_slot`), and the demote-restore site in
// `tx/cos_classify.rs` (`restore_flow_fair_frontier`, called by
// `demote_prepared_cos_queue_to_local`). The original #939
// implementation also published on speculative pop AND on
// first-enqueue (bucket-count 0 → ≥1 transition); both were removed.
// Tests `vmin_pop_snapshot_does_not_publish` and
// `vmin_no_first_enqueue_publish` enforce the absence.
//
// Why no first-enqueue publish: a worker that has just (re-)entered a
// queue via enqueue has no committed work to broadcast. Its
// `queue_vtime` is either the initial 0 (fresh queue) or the stale
// pre-vacate value (re-entry after vacate). Publishing either would
// inject a value into peers' V_min reduction that doesn't correspond
// to in-flight TX-ring frames. The peer-side reduction
// (`SharedCoSQueueVtimeFloor::participating_v_min_snapshot`) skips
// `NOT_PARTICIPATING` slots, so a worker re-entering after vacate is
// correctly invisible to peers until its first post-settle publish
// broadcasts a real committed vtime. This preserves the algorithm's
// "slot vtime ≤ committed-vtime" invariant.

/// #940 — publish the committed `queue_vtime` to the V_min floor
/// slot. Called from each TX-ring commit site AFTER `settle_*`
/// returns, so the published value reflects only frames that were
/// actually inserted into the TX ring (rollbacks via
/// `cos_queue_push_front` already republished any corrected vtime
/// via the existing rollback hook in that function).
///
/// Memory ordering: libxdp's `xsk_ring_prod__submit` (called by
/// `RingTx::commit` via `bridge_xsk_ring_prod_submit` at
/// csrc/xsk_bridge.c:108-111) issues a release-store on the producer
/// head per the AF_XDP ring-buffer ABI. Our `slot.publish()` uses
/// `Ordering::Release` (types/shared_cos_lease.rs PaddedVtimeSlot::publish). On the
/// same worker thread, program order: producer commit → V_min
/// publish. Peers reading the slot via `Ordering::Acquire` thus
/// observe a vtime that reflects frames already in the TX ring.
///
/// The libxdp release-store contract is an upstream ABI assumption;
/// the worktree does NOT vendor libxdp. If libxdp is swapped or
/// downgraded, this contract MUST be re-verified.
///
/// F4 invariant: `vtime_floor` is only populated on flow_fair queues
/// (per `promote_cos_queue_flow_fair`). FIFO queues should never
/// reach the publish path. Trip loud in debug builds AND skip
/// silently in release (Gemini adversarial review): if a future
/// caller mistakenly attaches a floor to a non-flow_fair queue, the
/// debug_assert flags it during dev/test; in release we early-return
/// rather than broadcast a frozen `queue_vtime` that would mislead
/// peers' V_min calculations as garbage telemetry.
#[inline]
pub(in crate::afxdp) fn publish_committed_queue_vtime(queue: Option<&mut CoSQueueRuntime>) {
    let Some(queue) = queue else {
        return;
    };
    debug_assert!(
        queue.v_min.vtime_floor.is_none() || queue.flow_fair(),
        "publish_committed_queue_vtime: vtime_floor set on non-flow-fair queue (queue_id={})",
        queue.queue_id(),
    );
    if !queue.flow_fair() {
        // Release-build escape hatch for the F4 invariant. flow_fair
        // queues are the only ones with meaningful per-pop vtime
        // advance; FIFO queues' queue_vtime stays at 0 and a publish
        // would broadcast a frozen value forever.
        return;
    }
    // Invariant: `flow_fair() == true` ↔ `flow_fair_state.is_some()`.
    // Silent return here would skip publish on a flow-fair queue and
    // freeze peers' V_min view of this worker's vtime.
    let (active_flow_buckets, queue_vtime) = {
        let ff = queue
            .flow_fair_state
            .as_ref()
            .expect("publish_committed_queue_vtime: flow_fair queue without flow_fair_state");
        (ff.active_flow_buckets, ff.queue_vtime)
    };
    let shared_exact = queue.shared_exact();
    // vtime_floor is allocated only on shared_exact queues; non-shared
    // flow-fair queues have None and skip publish (this is the correct
    // semantic, not an invariant violation).
    let Some(floor) = queue.v_min.vtime_floor.as_ref() else {
        return;
    };
    let Some(slot) = floor.slots.get(queue.v_min.worker_id as usize) else {
        return;
    };
    if active_flow_buckets == 0 {
        // #13657 (D8-04) / #20196: last-bucket drain vacated this runtime's
        // participation in `account_cos_queue_flow_dequeue`. Release if still
        // marked participating, and never vacate while a sibling binding on
        // this worker still holds active buckets (`slot.has_active_runtimes()`).
        if queue.v_min.slot_participating {
            queue.v_min.slot_participating = false;
            slot.release_participation_and_maybe_vacate();
        } else if !slot.has_active_runtimes() {
            slot.vacate();
        }
    } else {
        // #20196: re-acquire participation if `vacate_all_shared_exact_slots_for_binding`
        // cleared `slot_participating` while buckets remained queued, so a sibling
        // binding's `1 -> 0` drain cannot vacate the shared slot underneath this runtime.
        if shared_exact && !queue.v_min.slot_participating {
            slot.acquire_participation();
            queue.v_min.slot_participating = true;
        }
        slot.publish(queue_vtime);
    }
}

#[inline]
fn compute_v_min_lag_threshold(queue_rate_bytes: u64, participating: u32) -> u64 {
    let participating = participating.max(1) as u64;
    let per_worker_rate = queue_rate_bytes / participating;
    let lag_bytes =
        (per_worker_rate as u128 * V_MIN_LAG_THRESHOLD_NS as u128 / 1_000_000_000u128) as u64;
    lag_bytes.max(V_MIN_MIN_LAG_BYTES)
}

/// #941 Work item D — consume one suspension slot if active. Called
/// from drain functions ONCE per drain call AFTER the
/// `free_tx_frames.is_empty()` preflight passes (so a no-progress
/// drain doesn't burn a suspension slot). Returns `true` if this
/// drain call is suspended (V_min check should be skipped for the
/// entire drain).
///
/// Memory ordering: this function is single-writer (the owning
/// worker thread). Peers don't read `v_min_suspended_remaining` —
/// it's local to this worker's `CoSQueueRuntime`.
#[inline]
pub(in crate::afxdp) fn cos_queue_v_min_consume_suspension(queue: &mut CoSQueueRuntime) -> bool {
    if queue.v_min.v_min_suspended_remaining > 0 {
        queue.v_min.v_min_suspended_remaining -= 1;
        // #hb166 T-6(a): count every batch the fairness brake is OFF
        // because a prior hard-cap armed suspension. Pre-fix these were
        // uncounted, so telemetry read "brake idle" while it was actually
        // suppressed ~99% of the time under persistent skew.
        queue.v_min.v_min_suspended_batches_scratch = queue
            .v_min
            .v_min_suspended_batches_scratch
            .saturating_add(1);
        return true;
    }
    false
}

/// #917 — V_min sync read-path: returns true if the local
/// queue_vtime is within `LAG_THRESHOLD` of the peer-min, false
/// if the local worker should throttle this queue's drain for
/// this batch. Caller increments `pop_count` before calling and
/// the helper internally skips on cadence (1-in-K) so the
/// peer-cache-line read happens at most once per K pops.
///
/// Suspension boundary (#941 Work item D): this function does NOT
/// *read* or *consume* `v_min_suspended_remaining` — that's done
/// at drain-entry by `cos_queue_v_min_consume_suspension` in the
/// wrapping drain function. This function only *arms* suspension
/// (writes to `v_min_suspended_remaining`) on the hard-cap
/// activation path below. Lifecycle:
///   - drain function consumes suspension (reads + decrements).
///   - this function arms suspension (writes max value on hard-cap).
///
/// Returns `true` (continue) on:
/// - Cadence skip (not at pop-count K boundary).
/// - No `vtime_floor` (non-shared_exact queue or floor not yet
///   allocated).
/// - No participating peers (this worker is alone — V_min sync
///   has nothing to sync against).
/// - Local vtime within LAG_THRESHOLD of V_min.
/// - Hard-cap activated (force-continue + arm suspension).
///
/// Returns `false` (throttle) if `queue_vtime > V_min + LAG` AND
/// hard-cap not yet reached.
#[inline]
pub(in crate::afxdp) fn cos_queue_v_min_continue(
    queue: &mut CoSQueueRuntime,
    pop_count: u32,
) -> bool {
    if pop_count != 1 && !pop_count.is_multiple_of(V_MIN_READ_CADENCE) {
        return true;
    }
    // #917 Codex Q8: V_min sync only applies to shared_exact
    // queues. Owner-local-exact queues by definition have no
    // peers; throttling them against other workers' slots
    // would falsely starve them. Even though
    // `build_shared_cos_queue_vtime_floors_reusing_existing`
    // currently allocates floors for all exact queues, this
    // gate prevents the check from firing on non-shared
    // queues. Belt-and-suspenders against future floor-
    // allocator changes.
    if !queue.shared_exact() {
        return true;
    }
    let transmit_rate_bytes = queue.transmit_rate_bytes();
    // #2981: UNSHAPED shared-exact queues have no configured rate
    // (`transmit_rate_bytes() == 0` ↔ "unshaped/full bucket", see
    // types/cos.rs `transmit_rate_bytes`). The V_min lag throttle
    // exists to keep SHAPED workers within a per-worker-rate × 1 ms
    // drift budget of each other; with no rate the
    // `compute_v_min_lag_threshold` budget collapses to the
    // V_MIN_MIN_LAG_BYTES floor (24 KB ≈ <2 µs at 100 Gbps), so
    // ordinary thread/NIC jitter trips the brake continuously and
    // caps multi-core TX even though the operator configured no
    // limit. There is no rate to be fair to, so skip the throttle
    // entirely (same disposition as the `!shared_exact()` gate
    // above) and let the drain continue. SHAPED queues
    // (`transmit_rate_bytes > 0`) are unaffected — their threshold
    // and gating decision are byte-identical to before.
    if transmit_rate_bytes == 0 {
        queue.v_min.consecutive_v_min_skips = 0;
        // #hb166 T-6(a): the decaying suspension window (see the hard-cap
        // arm below) is RESTORED to full on the skew-clear / not-applicable
        // paths — this unshaped path, the no-peer path, and a passing
        // V_min check. The hard-cap path is the ONLY place that resets the
        // skip counter WITHOUT restoring the window (it deliberately keeps
        // the halved value, the decaying re-arm), so this is not a global
        // "window==full iff skips==0" invariant — it is a reset on the
        // three not-throttled outcomes.
        queue.v_min.v_min_suspension_window = V_MIN_SUSPENSION_BATCHES;
        return true;
    }
    // #8428: BOTH of these were `.expect()`, on the invariant that a
    // shared_exact queue is necessarily exact and therefore carries both a
    // `flow_fair_state` and a `vtime_floor`. That invariant has been false
    // since #1598 widened `queue_uses_shared_exact_service` to route on RATE
    // ALONE, and both panics are reachable from ordinary traffic on a
    // configuration the commit path accepts:
    //
    //   * `promote_cos_queue_flow_fair` allocates `flow_fair_state` only `if
    //     queue.config.exact`; a non-exact queue promotes LAZILY on its second
    //     distinct flow, so between routing and that second flow it is
    //     shared_exact with NO flow-fair state;
    //   * the floor allocator skips `!queue.exact` DELIBERATELY — see its own
    //     "#1598: this filter is intentionally STRICTER than the routing-side
    //     gate ... V_min-floor is exact-only" — so a non-exact queue never gets
    //     a floor at all.
    //
    // The divergence is the producer's stated design, so the consumer is what
    // has to tolerate it. Allocating a floor for every routed queue would
    // contradict a decision the allocator states outright and calls "useless
    // work".
    //
    // Disposition: NOT APPLICABLE, not "throttle". A queue with no floor has no
    // peer slots to compare against and a queue with no flow-fair state has no
    // virtual time to compare — there is nothing the V_min lag check can
    // measure, exactly as on the `!shared_exact()` and #2981 unshaped arms
    // above, which both continue. This matches the `if let` form the file's
    // siblings (`publish_committed_queue_vtime` and neighbours) already use.
    //
    // The counters are reset on the way out for the same reason those arms do
    // it: a not-throttled outcome must not leave a stale skip count or a
    // half-decayed suspension window behind.
    let Some(ff) = queue.flow_fair_state.as_ref() else {
        queue.v_min.consecutive_v_min_skips = 0;
        queue.v_min.v_min_suspension_window = V_MIN_SUSPENSION_BATCHES;
        return true;
    };
    let Some(floor) = queue.v_min.vtime_floor.as_ref() else {
        queue.v_min.consecutive_v_min_skips = 0;
        queue.v_min.v_min_suspension_window = V_MIN_SUSPENSION_BATCHES;
        return true;
    };
    // Single-pass snapshot of participating peers' V_min. See the
    // memory-ordering doc on `participating_v_min_snapshot` for the
    // non-atomic-across-slots contract. The replaced inline loop did
    // exactly the same iteration; preserved byte-for-byte semantics.
    let (participating, v_min) = floor.participating_v_min_snapshot(queue.v_min.worker_id);
    let Some(v_min) = v_min else {
        // No peers — reset hard-cap counter and continue.
        queue.v_min.consecutive_v_min_skips = 0;
        // #hb166 T-6(a): not throttled -> reset the decaying window.
        queue.v_min.v_min_suspension_window = V_MIN_SUSPENSION_BATCHES;
        return true;
    };
    let lag = compute_v_min_lag_threshold(transmit_rate_bytes, participating + 1);
    let cont = ff.queue_vtime <= v_min.saturating_add(lag);
    if cont {
        // Successful V_min check — reset the hard-cap counter so a
        // single throttled batch followed by 7 ok ones doesn't
        // accumulate.
        queue.v_min.consecutive_v_min_skips = 0;
        // #hb166 T-6(a): the skew cleared -> restore the full decaying
        // suspension window (see the hard-cap arm below).
        queue.v_min.v_min_suspension_window = V_MIN_SUSPENSION_BATCHES;
        return true;
    }
    // #941 Work item D: hard-cap accounting. After
    // V_MIN_CONSECUTIVE_SKIP_HARD_CAP back-to-back throttle
    // decisions, force-continue AND arm suspension for the next
    // V_MIN_SUSPENSION_BATCHES drain calls. This bounds the
    // worst-case stall (N consecutive throttled batches) and recovers
    // ~99% throughput under persistent peer-vtime spread (the
    // captured #942 failure pattern).
    queue.v_min.consecutive_v_min_skips = queue.v_min.consecutive_v_min_skips.saturating_add(1);
    if queue.v_min.consecutive_v_min_skips >= V_MIN_CONSECUTIVE_SKIP_HARD_CAP {
        queue.v_min.consecutive_v_min_skips = 0;
        // #hb166 T-6(a): decaying re-arm. Suspend for the CURRENT window,
        // then halve it toward V_MIN_SUSPENSION_MIN_BATCHES so a queue
        // that keeps tripping the hard-cap (no intervening passing V_min
        // check to reset the window) re-engages the brake progressively
        // sooner, instead of the fixed 1000-batch window keeping the
        // brake off ~99% of the time under persistent skew.
        queue.v_min.v_min_suspended_remaining = queue.v_min.v_min_suspension_window;
        queue.v_min.v_min_suspension_window =
            (queue.v_min.v_min_suspension_window / 2).max(V_MIN_SUSPENSION_MIN_BATCHES);
        queue.v_min.v_min_hard_cap_overrides_scratch = queue
            .v_min
            .v_min_hard_cap_overrides_scratch
            .saturating_add(1);
        return true;
    }
    // #943: regular throttle path — caller will break out of the
    // drain loop. Counted distinctly from the hard-cap override path
    // (which fires above and returns true) so operators can tell
    // "fairness brake working as designed" from "brake too tight,
    // hard-cap rescuing throughput".
    queue.v_min.v_min_throttles_scratch = queue.v_min.v_min_throttles_scratch.saturating_add(1);
    false
}

/// Read-only check of whether a V_min-deferred queue's peers have caught up
/// (local `queue_vtime <= peer_v_min + lag`, or no participating peers).
/// Does not mutate `consecutive_v_min_skips` or throttle counters; lets the
/// waterfill selector resume a V_min-deferred queue as soon as peers catch up
/// instead of waiting out the full 200 us epoch.
#[inline]
pub(in crate::afxdp) fn cos_queue_v_min_peer_caught_up(queue: &CoSQueueRuntime) -> bool {
    if !queue.shared_exact() {
        return true;
    }
    let transmit_rate_bytes = queue.transmit_rate_bytes();
    if transmit_rate_bytes == 0 {
        return true;
    }
    let Some(ff) = queue.flow_fair_state.as_ref() else {
        return true;
    };
    let Some(floor) = queue.v_min.vtime_floor.as_ref() else {
        return true;
    };
    let (participating, v_min) = floor.participating_v_min_snapshot(queue.v_min.worker_id);
    let Some(v_min) = v_min else {
        return true;
    };
    let lag = compute_v_min_lag_threshold(transmit_rate_bytes, participating + 1);
    ff.queue_vtime <= v_min.saturating_add(lag)
}

#[cfg(test)]
#[path = "v_min_tests/mod.rs"]
mod tests;
