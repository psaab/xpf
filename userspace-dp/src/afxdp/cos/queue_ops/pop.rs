use super::*;

// Pop operations: dequeue path including the snapshot stack used to
// preserve in-flight item state across batched drain operations.
// `pop_front` records a snapshot for batched rollback; `pop_front_no_snapshot`
// is the non-batched variant used when the caller has already committed
// to dropping the item. `pop_front_inner` is the shared implementation.

/// #1763: production callers now fuse select+pop via
/// `cos_queue_peek_min_bucket` + `cos_queue_pop_known_bucket`, so this
/// scan-then-pop wrapper is retained as the canonical single-pop API
/// for tests (it is also the double-scan REFERENCE oracle the
/// fused-vs-reference differential test drives, fused_diff_tests.rs).
#[cfg(test)]
#[inline]
pub(in crate::afxdp) fn cos_queue_pop_front(
    queue: &mut CoSQueueRuntime,
) -> Option<CoSPendingTxItem> {
    cos_queue_pop_front_inner(queue, true)
}

/// #785 Phase 3 — Codex round-3 NEW-2 / Rust reviewer LOW:
/// teardown-only variant of `cos_queue_pop_front` that does NOT
/// push a rollback snapshot. Used by drain-all-items-until-empty
/// paths (`cos_queue_drain_all` and the worker teardown loop)
/// where the drained items are either discarded or restored via
/// a single reverse push_front loop that doesn't need per-pop
/// pre-state capture (nothing has mutated the bucket between
/// drain and restore in those paths).
///
/// Without this variant, a teardown of >TX_BATCH_SIZE items would
/// grow `pop_snapshot_stack` past its documented bound and trip
/// the per-pop debug_assert.
#[inline]
pub(in crate::afxdp) fn cos_queue_pop_front_no_snapshot(
    queue: &mut CoSQueueRuntime,
) -> Option<CoSPendingTxItem> {
    cos_queue_pop_front_inner(queue, false)
}

#[inline]
fn cos_queue_pop_front_inner(
    queue: &mut CoSQueueRuntime,
    push_snapshot: bool,
) -> Option<CoSPendingTxItem> {
    cos_queue_pop_front_inner_with_cap(queue, push_snapshot, u64::MAX)
}

/// #1229 v7: cap-aware variant. `target_bps = u64::MAX` is the
/// no-cap default (existing behavior). Drain loops compute the
/// per-bucket fair-share target and pass it here so over-cap
/// buckets are deferred in favor of cooler ones.
///
/// #1763: production drain loops now fuse select+pop via
/// `cos_queue_peek_min_bucket` + `cos_queue_pop_known_bucket`; this
/// scan-then-pop cap-aware wrapper is retained as the reference oracle
/// for the differential test and for direct single-pop test use.
#[cfg(test)]
pub(in crate::afxdp) fn cos_queue_pop_front_with_cap(
    queue: &mut CoSQueueRuntime,
    target_bps: u64,
) -> Option<CoSPendingTxItem> {
    cos_queue_pop_front_inner_with_cap(queue, true, target_bps)
}

fn cos_queue_pop_front_inner_with_cap(
    queue: &mut CoSQueueRuntime,
    push_snapshot: bool,
    target_bps: u64,
) -> Option<CoSPendingTxItem> {
    if !queue.flow_fair() {
        return cos_queue_pop_known_bucket_inner(queue, MIN_FINISH_BUCKET_FIFO, push_snapshot);
    }
    // Invariant: `flow_fair() == true` ↔ `flow_fair_state.is_some()`.
    // Set together at every promotion / demotion site (admission.rs:508,
    // tx/test_support.rs enable_/disable_test_flow_fair). Silently
    // returning None here would make the queue look empty and stall
    // service while masking a structural bug.
    let ff = queue
        .flow_fair_state
        .as_ref()
        .expect("cos_queue_pop_front_inner_with_cap: flow_fair queue without flow_fair_state");
    // #785 Phase 3 — MQFQ: pop from the bucket whose head
    // packet has the smallest virtual-finish-time, not DRR
    // rotation order. The active set (`flow_rr_buckets`) is
    // still maintained on 0↔>0 transitions so the min-scan
    // only iterates the currently-active buckets (typically
    // 2-16), not all 4096.
    //
    // #1229 v7: scan now skips buckets whose EWMA-observed bps
    // exceeds `target_bps`, falling back to the lowest-finish
    // bucket if all are over-cap (work-conserving).
    let bucket_u16 = cos_queue_min_finish_bucket(ff, target_bps)?;
    cos_queue_pop_known_bucket_inner(queue, bucket_u16, push_snapshot)
}

/// #1763 Lever A — pop from a bucket already selected by
/// `cos_queue_peek_min_bucket` (or, internally, by the min-finish scan
/// in `cos_queue_pop_front_inner_with_cap`). Carries out the SAME
/// post-selection bookkeeping the inline path always did — snapshot
/// push, served-finish vtime advance, head-finish re-anchor, active-set
/// vacate, accounting — with NO re-scan.
///
/// Fairness-neutrality contract: the caller MUST NOT mutate the queue
/// between the `cos_queue_peek_min_bucket` that produced `bucket_u16`
/// and this call. Under that invariant `bucket_u16` is still the
/// active-front winner, so this pops the byte-identical item the
/// double-scan would have. A `debug_assert` re-runs the scan in dev/
/// test builds and verifies the known bucket matches; release builds
/// trust the no-mutation invariant and skip the second scan entirely.
///
/// `MIN_FINISH_BUCKET_FIFO` selects the non-flow-fair hot-deque path.
#[inline]
pub(in crate::afxdp) fn cos_queue_pop_known_bucket(
    queue: &mut CoSQueueRuntime,
    bucket_u16: u16,
    target_bps: u64,
) -> Option<CoSPendingTxItem> {
    debug_assert!(
        cos_queue_pop_known_bucket_matches(queue, bucket_u16, target_bps),
        "cos_queue_pop_known_bucket: bucket {bucket_u16} is not the current \
         min-finish active-front winner — the queue was mutated between \
         peek and pop, violating the fused select+pop no-mutation invariant",
    );
    cos_queue_pop_known_bucket_inner(queue, bucket_u16, true)
}

/// #1763 — dev/test guard for `cos_queue_pop_known_bucket`. Re-runs the
/// min-finish scan and confirms `bucket_u16` is what it would have
/// chosen. FIFO queues are trivially consistent (the sentinel is not a
/// real bucket and the hot deque is popped directly).
#[cfg(debug_assertions)]
fn cos_queue_pop_known_bucket_matches(
    queue: &CoSQueueRuntime,
    bucket_u16: u16,
    target_bps: u64,
) -> bool {
    if !queue.flow_fair() {
        return bucket_u16 == MIN_FINISH_BUCKET_FIFO;
    }
    let Some(ff) = queue.flow_fair_state.as_ref() else {
        return false;
    };
    cos_queue_min_finish_bucket(ff, target_bps) == Some(bucket_u16)
}

#[cfg(not(debug_assertions))]
#[inline(always)]
fn cos_queue_pop_known_bucket_matches(
    _queue: &CoSQueueRuntime,
    _bucket_u16: u16,
    _target_bps: u64,
) -> bool {
    true
}

/// #1763 — shared post-selection pop body. `bucket_u16` is the
/// already-selected MQFQ bucket (or `MIN_FINISH_BUCKET_FIFO` for the
/// non-flow-fair hot-deque path).
fn cos_queue_pop_known_bucket_inner(
    queue: &mut CoSQueueRuntime,
    bucket_u16: u16,
    push_snapshot: bool,
) -> Option<CoSPendingTxItem> {
    let item = if !queue.flow_fair() {
        debug_assert_eq!(
            bucket_u16, MIN_FINISH_BUCKET_FIFO,
            "cos_queue_pop_known_bucket_inner: FIFO queue must use the FIFO sentinel bucket",
        );
        queue.hot.items.pop_front()?
    } else {
        // Invariant: `flow_fair() == true` ↔ `flow_fair_state.is_some()`.
        let ff = queue
            .flow_fair_state
            .as_mut()
            .expect("cos_queue_pop_known_bucket_inner: flow_fair queue without flow_fair_state");
        let bucket = usize::from(bucket_u16);
        // #913: capture served_finish (the popped packet's finish time)
        // BEFORE pop_front + head-advance below mutate it.
        let served_finish = ff.flow_bucket_head_finish_bytes[bucket];
        // #hb166 T-7: perform the FALLIBLE pop BEFORE pushing the rollback
        // snapshot. On an empty bucket `pop_front()` returns None and we
        // exit WITHOUT leaving an orphaned wrong-bucket snapshot on the
        // per-queue LIFO stack — the pre-fix push-then-`?` ordering left a
        // stale snapshot that a later `push_front` matched against and
        // `assert!(false)`-panicked the worker thread in release. `bucket`
        // (from the fused peek that selected it) is normally non-empty, so
        // this is a defensive-desync guard, not a hot-path change.
        let item = ff.flow_bucket_items[bucket].pop_front()?;
        if push_snapshot {
            // #785 Phase 3 — Codex round-3 HIGH + NEW-1: snapshot
            // pre-pop bucket + vtime state BEFORE we mutate anything,
            // and push onto the per-queue LIFO stack. Every popped
            // item gets its own snapshot so a batched rollback (N
            // pops into scratch, submit a prefix, push_front the tail
            // in LIFO order) can restore exact pre-pop head/tail for
            // EVERY item — not just the most recent pop.
            //
            // Earlier revision kept a single `Option<...>`; Codex
            // NEW-1 flagged that earlier drained buckets in a
            // multi-pop rollback fell back to the
            // `max(tail, queue_vtime) + bytes` re-anchor formula,
            // which can overshoot the pre-pop head when queue_vtime
            // has advanced since the bucket's original enqueue.
            //
            // Stack capacity is preallocated to TX_BATCH_SIZE
            // (see types/mod.rs), so this push is amortized O(1) and
            // allocation-free.
            //
            // #785 Phase 3 — Codex round-3 NEW-2 / Rust reviewer LOW:
            // debug_assert the stack stays within its documented bound.
            // Drain helpers clear at batch start and teardown paths
            // use `cos_queue_pop_front_no_snapshot`. If this trips
            // under dev/test, a new caller is leaking snapshots
            // and could realloc on the hot path in release builds.
            debug_assert!(
                ff.pop_snapshot_stack.len() < TX_BATCH_SIZE,
                "pop_snapshot_stack exceeded TX_BATCH_SIZE bound ({}); \
                 a caller is leaking snapshots — drain helpers must \
                 clear at batch start and teardown paths must use \
                 cos_queue_pop_front_no_snapshot",
                TX_BATCH_SIZE,
            );
            // #hb166 T-7: `served_finish` holds the pre-pop head-finish;
            // tail-finish and queue_vtime are still pre-pop here (the
            // vtime/head advances below run AFTER this push).
            ff.pop_snapshot_stack.push(CoSQueuePopSnapshot {
                bucket: bucket_u16,
                pre_pop_head_finish: served_finish,
                pre_pop_tail_finish: ff.flow_bucket_tail_finish_bytes[bucket],
                pre_pop_queue_vtime: ff.queue_vtime,
            });
        }
        // #913: branched vtime advance.
        // - push_snapshot=true (hot path / `cos_queue_pop_front`):
        //   MQFQ served-finish semantics — `vtime = max(vtime,
        //   served_finish)`. Closes #911 same-class HOL by
        //   tracking the system frontier (smallest head_finish
        //   across active buckets at pop time) instead of
        //   aggregate bytes.
        // - push_snapshot=false (`cos_queue_pop_front_no_snapshot`,
        //   used by drain_all + worker.rs:1859 teardown):
        //   legacy `vtime += bytes` retained. The
        //   `demote_prepared_cos_queue_to_local` failure-restore
        //   path (drain_all → restore_front) relies on this
        //   symmetry with push_front's `vtime -= item_len`
        //   rewind for round-trip neutrality. drain_all clears
        //   the snapshot stack at start so push_front of the
        //   restored items takes the empty-stack aggregate
        //   path. See plan §3.5 / §3.7.
        if push_snapshot {
            ff.queue_vtime = ff.queue_vtime.max(served_finish);
        } else {
            let bytes = cos_item_len(&item);
            ff.queue_vtime = ff.queue_vtime.saturating_add(bytes);
        }
        // #940: V_min publish moved to post-settle commit boundary.
        // See `publish_committed_queue_vtime` for details.
        if let Some(next_head) = ff.flow_bucket_items[bucket].front() {
            // Bucket still has packets. Advance head-finish to
            // the NEW head packet's finish: head += bytes(new head).
            // This is the "fresh HOL key" for the next min-scan;
            // without it, the bucket's selection key would stay
            // frozen at the just-popped packet's finish and
            // equal-depth backlogged flows would drain in
            // `A,A,B,B` bursts (Codex HIGH on the first Phase 3
            // revision).
            let next_bytes = cos_item_len(next_head);
            ff.flow_bucket_head_finish_bytes[bucket] =
                ff.flow_bucket_head_finish_bytes[bucket].saturating_add(next_bytes);
        } else {
            // Bucket drained — deregister from the active set.
            // `FlowRrRing::remove` is O(active_count), typically
            // 2-16 compares; bounded by 4096 worst case.
            ff.flow_rr_buckets.remove(bucket_u16);
        }
        item
    };
    // #774: decrement the Local counter BEFORE account_flow_dequeue
    // so that if account_flow_dequeue panics the counter isn't
    // stuck high. saturating_sub is a no-op on 0 (never should be
    // 0 when a Local item is popping, but defense-in-depth).
    if matches!(item, CoSPendingTxItem::Local(_)) {
        queue.hot.local_item_count = queue.hot.local_item_count.saturating_sub(1);
    }
    account_cos_queue_fill_frame_remove(queue, cos_item_fill_slot(&item));
    if queue.flow_fair() {
        let item_len = cos_item_len(&item);
        let bucket = usize::from(bucket_u16);
        debug_assert_eq!(
            bucket,
            cos_flow_bucket_index(
                queue
                    .flow_fair_state
                    .as_ref()
                    .expect("flow_fair")
                    .flow_hash_seed,
                cos_item_flow_key(&item),
            ),
            "popped item bucket must match flow hash"
        );
        account_cos_queue_flow_dequeue_bucket(queue, bucket, item_len);
    }
    Some(item)
}

#[cfg(test)]
#[path = "pop_tests/mod.rs"]
mod tests;
