// Non-exact root fair-share acquisition, sub-tick non-parking root yield,
// and per-worker active non-exact flow publication (Phase 2).
//
// Extracted into a sibling submodule of `queue_service/` to keep every file
// in `queue_service/` comfortably below the 800-LOC ceiling (#13065).

use super::*;

#[inline]
pub(super) fn acquire_exact_visit_root(
    root_tokens: &mut u64,
    root_lease: Option<&SharedCoSRootLease>,
    queue_tokens: u64,
    queued_bytes: u64,
    head_len: u64,
    now_ns: u64,
) -> Option<u64> {
    acquire_exact_visit_root_capped(
        root_tokens,
        root_lease,
        queue_tokens,
        queued_bytes,
        head_len,
        None,
        now_ns,
    )
}

#[inline]
pub(super) fn acquire_exact_visit_root_capped(
    root_tokens: &mut u64,
    root_lease: Option<&SharedCoSRootLease>,
    queue_tokens: u64,
    queued_bytes: u64,
    head_len: u64,
    max_root_need: Option<u64>,
    now_ns: u64,
) -> Option<u64> {
    if root_lease.is_none() {
        return Some(*root_tokens);
    }
    if queue_tokens < head_len {
        return None;
    }
    // Bound root acquisition to actual queue backlog (`queued_bytes`) as well
    // as own tokens and visit cap, so a lightly-queued exact class does not
    // hold tens of KiB of unused root credit hostage from peers during a batch.
    let mut visit = queue_tokens
        .min(queued_bytes)
        .min(cos_guarantee_visit_cap_bytes())
        .max(head_len);
    if let Some(cap) = max_root_need {
        visit = visit.min(cap).max(head_len);
    }
    Some(acquire_root_for_batch(
        root_tokens,
        root_lease,
        visit,
        head_len,
        RootGrantLimit::FULL,
        now_ns,
    ))
}

#[derive(Clone, Copy, Debug)]
pub(super) enum NonExactRootOutcome {
    Granted,
    ShareExhausted {
        epoch_end_ns: u64,
        transient_residual: bool,
    },
    PoolShort {
        avail_above_floor: u64,
        /// Bytes still needed to reach `pool_floor` when
        /// `available_tokens < pool_floor` (0 once `available_tokens >= pool_floor`).
        floor_deficit: u64,
    },
}

/// Compute this worker's active non-exact flow count across non-exact queues
/// on `root` at timestamp `now_ns`:
/// - `0` when all non-exact queues are empty (or idle > 4 ms);
/// - `1` per single-flow FIFO non-exact queue (zero `FlowFairState` allocation,
///   preserving `#1183`);
/// - `ff.recent_active_flows_at(now_ns).max(1)` for promoted flow-fair queues
///   (2-4 ms sliding window eliminates low-sojourn TCP flicker).
#[inline]
pub(in crate::afxdp) fn local_nonexact_active_flows_at(
    root: &mut CoSInterfaceRuntime,
    now_ns: u64,
) -> u32 {
    let mut total: u32 = 0;
    let any_nonempty = root.nonempty_queues > 0;
    for queue in &mut root.queues {
        if queue.config.exact {
            continue;
        }
        if !cos_queue_is_empty(queue) {
            let q_flows = queue
                .flow_fair_state
                .as_mut()
                .map(|ff| {
                    let recent = if now_ns > 0 {
                        ff.recent_active_flows_at(now_ns)
                    } else {
                        ff.recent_active_flows.max(ff.active_flow_buckets)
                    };
                    u32::from(recent).max(1)
                })
                .unwrap_or(1);
            total = total.saturating_add(q_flows);
        } else if any_nonempty && now_ns > 0 {
            if let Some(ff) = queue.flow_fair_state.as_mut() {
                total = total.saturating_add(u32::from(ff.recent_active_flows_at(now_ns)));
            }
        }
    }
    total
}

/// Publish this worker's active non-exact flow count to `shared_root_lease`
/// only when changed (single Relaxed store on transition, zero traffic in steady state).
#[cfg(test)]
#[inline]
pub(in crate::afxdp) fn publish_cos_nonexact_root_active_flows(root: &mut CoSInterfaceRuntime) {
    publish_cos_nonexact_root_active_flows_at(root, 0);
}

#[inline]
pub(in crate::afxdp) fn publish_cos_nonexact_root_active_flows_at(
    root: &mut CoSInterfaceRuntime,
    now_ns: u64,
) {
    if root.shared_root_lease.is_none() {
        return;
    }
    let active_flows = local_nonexact_active_flows_at(root, now_ns);
    if active_flows == root.published_nonexact_active_flows {
        return;
    }
    let worker_id = root
        .queues
        .first()
        .map(|q| q.v_min.worker_id as usize)
        .unwrap_or(0);
    if let Some(lease) = root.shared_root_lease.as_ref() {
        lease.publish_nonexact_active_flows(worker_id, active_flows);
    }
    root.published_nonexact_active_flows = active_flows;
}

/// Acquire per-batch root credit for a non-exact batch, gated by the lock-free
/// flow-weighted 200 us `RootNonExactFairState` epoch fair-share layer.
#[inline]
#[allow(clippy::too_many_arguments)]
pub(super) fn acquire_nonexact_batch_root(
    root: &mut CoSInterfaceRuntime,
    worker_id: usize,
    effective_rate_bytes: u64,
    need: u64,
    min_bytes: u64,
    limit: RootGrantLimit,
    now_ns: u64,
) -> NonExactRootOutcome {
    let effective_flows = local_nonexact_active_flows_at(root, now_ns).max(1);
    let Some(lease) = root.shared_root_lease.as_deref() else {
        return if root.tokens >= min_bytes {
            NonExactRootOutcome::Granted
        } else {
            NonExactRootOutcome::PoolShort {
                avail_above_floor: root.tokens,
                floor_deficit: 0,
            }
        };
    };
    let target = need.min(lease.max_total_leased());
    if root.tokens >= target {
        return NonExactRootOutcome::Granted;
    }
    let want_from_lease = target.saturating_sub(root.tokens);
    let min_grant = min_bytes.saturating_sub(root.tokens);
    let (fair_cap, fair_tag, fair_surplus) = match lease.reserve_nonexact_share_with_flows(
        worker_id,
        effective_rate_bytes,
        now_ns,
        want_from_lease,
        min_grant,
        effective_flows,
    ) {
        Ok(ok) => ok,
        Err(denied) => {
            return NonExactRootOutcome::ShareExhausted {
                epoch_end_ns: denied.wake_ns,
                transient_residual: denied.transient_residual,
            };
        }
    };
    match lease.acquire_per_batch_with_deficit(now_ns, fair_cap, min_grant, limit.pool_floor) {
        Ok(granted) => {
            if fair_tag != 0 {
                let excess = fair_cap.saturating_sub(granted);
                if excess > 0 {
                    lease.refund_nonexact_share_with_surplus(
                        worker_id,
                        fair_tag,
                        excess,
                        excess.min(fair_surplus),
                    );
                }
                if root.nonexact_root_fair_tag == fair_tag {
                    root.nonexact_root_fair_reserved =
                        root.nonexact_root_fair_reserved.saturating_add(granted);
                } else {
                    root.nonexact_root_fair_tag = fair_tag;
                    root.nonexact_root_fair_reserved = granted;
                }
            }
            root.tokens = root.tokens.saturating_add(granted);
            NonExactRootOutcome::Granted
        }
        Err((shortfall_avail, floor_deficit)) => {
            if fair_tag != 0 {
                lease.refund_nonexact_share_with_surplus(
                    worker_id,
                    fair_tag,
                    fair_cap,
                    fair_surplus,
                );
            }
            NonExactRootOutcome::PoolShort {
                avail_above_floor: root.tokens.saturating_add(shortfall_avail),
                floor_deficit,
            }
        }
    }
}

/// Sub-tick non-parking root retry wait: returns `Some(refill_ns)` when the
/// root refill wait is strictly shorter than one 50 us timer-wheel tick.
#[inline]
pub(super) fn cos_root_sub_tick_retry_ns(
    wake_root_tokens: u64,
    need_bytes: u64,
    root_rate_bytes: u64,
) -> Option<u64> {
    if root_rate_bytes == 0 {
        return None;
    }
    let refill_ns = cos_refill_ns_until(wake_root_tokens, need_bytes, root_rate_bytes)?;
    (refill_ns < COS_TIMER_WHEEL_TICK_NS).then_some(refill_ns)
}

/// Handle a non-exact per-batch root acquisition shortfall:
/// - `ShareExhausted`: park on `RootTokenStarvation` aligned to `epoch_end_ns`
///   (wakes once at the 200 us rotation boundary instead of 50 us mid-epoch).
/// - `PoolShort` with sub-tick refill wait (`< 50 us`): record worker-local
///   `next_root_retry_ns` and yield WITHOUT parking on the 50 us timer wheel
///   when `limit.sub_tick_pool_yield` is set (pool floor off, OR #19074 pool
///   floor in its 1 ms inter-frame hold with `!has_work`), provided that:
///   - `limit.pool_floor == 0 || retry_ns > 0` (a non-exact batch blocked
///     purely by the `2 * C` concurrent `out_headroom` cap while
///     `avail_above_floor >= head_len` has `retry_ns == 0` and still backs off
///     on the wheel rather than busy-retrying at `now + 1 ns`); and
///   - `min(burst_bytes - pool_floor, max_total_leased) >= head_len` (when a
///     micro-burst or per-grant cap `C` cannot fit `head_len` above the active
///     floor, fall back to the wheel rather than spinning on an unreachable
///     refill target).
///   When `available_tokens < pool_floor`, `floor_deficit` (`pool_floor -
///   available_tokens`) is added to `head_len` so `cos_root_sub_tick_retry_ns`
///   computes the true refill wait to reach `pool_floor + head_len` (avoiding
///   short-frame C2C retry storms and forcing low-rate roots onto the wheel).
///   While an exact class has live backlog (`has_work == true`),
///   `RootGrantLimit::nonexact` sets `sub_tick_pool_yield = false` so
///   competing non-exact workers back off cleanly on the wheel.
#[inline]
pub(super) fn handle_nonexact_root_shortfall(
    root: &mut CoSInterfaceRuntime,
    queue_idx: usize,
    head_len: u64,
    now_ns: u64,
    limit: RootGrantLimit,
    outcome: NonExactRootOutcome,
) {
    match outcome {
        NonExactRootOutcome::Granted => {}
        NonExactRootOutcome::ShareExhausted {
            epoch_end_ns,
            transient_residual,
        } => {
            if transient_residual
                || epoch_end_ns.saturating_sub(now_ns) < COS_TIMER_WHEEL_TICK_NS
            {
                let q_priority = root.queues[queue_idx].config.priority;
                if root.next_root_retry_ns <= now_ns {
                    root.next_root_retry_ns = epoch_end_ns.max(now_ns.saturating_add(1));
                    root.next_root_retry_priority = q_priority;
                    root.next_root_retry_head_len = head_len;
                } else {
                    root.next_root_retry_ns = root.next_root_retry_ns.max(epoch_end_ns);
                    root.next_root_retry_priority = root.next_root_retry_priority.min(q_priority);
                    root.next_root_retry_head_len = root.next_root_retry_head_len.min(head_len);
                }
                return;
            }
            let min_tick = cos_tick_for_ns(now_ns).saturating_add(1);
            let wake_tick = (epoch_end_ns / COS_TIMER_WHEEL_TICK_NS).max(min_tick);
            count_park_reason(root, queue_idx, ParkReason::RootTokenStarvation);
            record_exact_park_demand(root, queue_idx, false);
            park_cos_queue(root, queue_idx, wake_tick);
        }
        NonExactRootOutcome::PoolShort {
            avail_above_floor,
            floor_deficit,
        } => {
            let head_fits_above_floor = limit.pool_floor == 0
                || root.shared_root_lease.as_ref().is_none_or(|lease| {
                    lease
                        .burst_bytes()
                        .saturating_sub(limit.pool_floor)
                        .min(lease.max_total_leased())
                        >= head_len
                });
            let retry_need = head_len.saturating_add(floor_deficit);
            if limit.sub_tick_pool_yield
                && head_fits_above_floor
                && let Some(retry_ns) = cos_root_sub_tick_retry_ns(
                    avail_above_floor,
                    retry_need,
                    root.shaping_rate_bytes,
                )
                && (limit.pool_floor == 0 || retry_ns > 0)
            {
                let deadline = now_ns.saturating_add(retry_ns.max(1));
                let q_priority = root.queues[queue_idx].config.priority;
                if root.next_root_retry_ns <= now_ns {
                    root.next_root_retry_ns = deadline;
                    root.next_root_retry_priority = q_priority;
                    root.next_root_retry_head_len = head_len;
                } else {
                    root.next_root_retry_ns = root.next_root_retry_ns.max(deadline);
                    root.next_root_retry_priority = root.next_root_retry_priority.min(q_priority);
                    root.next_root_retry_head_len = root.next_root_retry_head_len.min(head_len);
                }
                return;
            }
            let queue = &root.queues[queue_idx];
            if let Some(wake_tick) = estimate_cos_queue_wakeup_tick(
                avail_above_floor,
                root.shaping_rate_bytes,
                queue.hot.tokens,
                queue.transmit_rate_bytes(),
                head_len,
                now_ns,
                false,
            ) {
                count_park_reason(root, queue_idx, ParkReason::RootTokenStarvation);
                record_exact_park_demand(root, queue_idx, false);
                park_cos_queue(root, queue_idx, wake_tick);
            }
        }
    }
}

#[inline]
pub(in crate::afxdp) fn select_nonexact_cos_guarantee_batch_into(
    root: &mut CoSInterfaceRuntime,
    queue_fast_path: &[WorkerCoSQueueFastPath],
    now_ns: u64,
    root_limit: RootGrantLimit,
    local_scratch: &mut VecDeque<TxRequest>,
    prepared_scratch: &mut VecDeque<PreparedTxRequest>,
) -> Option<CoSBatch> {
    if root.next_root_retry_ns > now_ns {
        return None;
    }
    let queue_count = root.queues.len();
    if queue_count == 0 {
        return None;
    }
    let per_batch = cos_root_credit_per_batch(root);
    let start = root.nonexact_guarantee_rr % queue_count;
    for offset in 0..queue_count {
        let queue_idx = (start + offset) % queue_count;
        let queue = &mut root.queues[queue_idx];
        if cos_queue_is_empty(queue)
            || !queue.hot.runnable
            || !queue.config.guarantee_enabled
            || queue.config.exact
        {
            continue;
        }
        // #4265 (R-2): meter the guarantee refill through the shared queue
        // lease when the coordinator attached one.
        let _ = maybe_top_up_cos_queue_lease(
            queue,
            queue_fast_path
                .get(queue_idx)
                .and_then(|queue_fast| queue_fast.shared_queue_lease.as_ref()),
            now_ns,
        );
        let Some(head) = nonexact_builder_head(queue) else {
            continue;
        };
        let head_len = cos_item_len(head);
        if per_batch {
            if queue.hot.tokens < head_len {
                continue;
            }
            let visit = queue
                .hot
                .tokens
                .min(queue.hot.queued_bytes)
                .min(cos_guarantee_visit_cap_bytes())
                .max(head_len);
            let worker_id = queue.v_min.worker_id as usize;
            let shaping_rate = root.shaping_rate_bytes;
            let outcome = acquire_nonexact_batch_root(
                root,
                worker_id,
                shaping_rate,
                visit,
                head_len,
                root_limit,
                now_ns,
            );
            if !matches!(outcome, NonExactRootOutcome::Granted) {
                handle_nonexact_root_shortfall(
                    root, queue_idx, head_len, now_ns, root_limit, outcome,
                );
                continue;
            }
        } else if root.tokens < head_len {
            if let Some(wake_tick) = estimate_cos_queue_wakeup_tick(
                root.tokens,
                root.shaping_rate_bytes,
                queue.hot.tokens,
                queue.transmit_rate_bytes(),
                head_len,
                now_ns,
                false,
            ) {
                count_park_reason(root, queue_idx, ParkReason::RootTokenStarvation);
                park_cos_queue(root, queue_idx, wake_tick);
            }
            continue;
        }
        let queue = &mut root.queues[queue_idx];
        if queue.hot.tokens < head_len {
            continue;
        }
        root.nonexact_guarantee_rr = (start + offset + 1) % queue_count;
        let guarantee_budget = queue
            .hot
            .tokens
            .min(cos_guarantee_visit_cap_bytes())
            .max(head_len);
        if let Some(batch) = build_cos_batch_from_queue(
            queue,
            queue_idx,
            root.tokens,
            guarantee_budget,
            CoSServicePhase::Guarantee,
            local_scratch,
            prepared_scratch,
        ) {
            return Some(batch);
        }
    }
    None
}
