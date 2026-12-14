use super::*;

// Local-frame service stage of the worker CoS service pipeline. The two
// fns here orchestrate the per-queue token-gate / drain / TX-submit /
// settle handshake for the local (FIFO | MQFQ flow-fair) exact-queue
// variants; the prepared variants live in sibling `service_prepared.rs`
// (#18803, mirroring `submit_local.rs` / `submit_prepared.rs`). They sit
// between the `select_*` fns (in queue_service/selectors.rs) which pick
// a batch and the `drain_*` fns (in queue_service/drain.rs) which move
// items into worker scratch buffers.

#[cfg(test)]
#[inline]
pub(super) fn service_exact_local_queue_direct(
    binding: &mut BindingWorker,
    root_ifindex: i32,
    queue_idx: usize,
    secondary_budget: u64,
    now_ns: u64,
    shared_recycles: &mut Vec<(u32, u64)>,
) -> ExactServiceOutcome {
    service_exact_local_queue_direct_with_wfq(
        binding,
        root_ifindex,
        queue_idx,
        secondary_budget,
        false,
        0,
        now_ns,
        shared_recycles,
    )
}

#[inline]
#[allow(clippy::too_many_arguments)]
pub(super) fn service_exact_local_queue_direct_with_wfq(
    binding: &mut BindingWorker,
    root_ifindex: i32,
    queue_idx: usize,
    secondary_budget: u64,
    wfq_spare: bool,
    wfq_rebase_floor_ns: u64,
    now_ns: u64,
    shared_recycles: &mut Vec<(u32, u64)>,
) -> ExactServiceOutcome {
    let flow_fair = binding
        .cos
        .cos_interfaces
        .get(&root_ifindex)
        .and_then(|root| root.queues.get(queue_idx))
        .map(|queue| queue.flow_fair())
        .unwrap_or(false);
    if flow_fair {
        return service_exact_local_queue_direct_flow_fair(
            binding,
            root_ifindex,
            queue_idx,
            secondary_budget,
            wfq_spare,
            wfq_rebase_floor_ns,
            now_ns,
            shared_recycles,
        );
    }
    if binding.tx_pipeline.free_tx_frames.is_empty() {
        let _ = reap_tx_completions_fields(
            binding.slot,
            binding.ifindex,
            binding.queue_id,
            (binding.umem.total_frames() as u64) * (crate::afxdp::UMEM_FRAME_SIZE as u64),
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
        );
    }
    binding.scratch.scratch_exact_local_tx.clear();
    let root_budget = binding
        .cos
        .cos_interfaces
        .get(&root_ifindex)
        .map(|root| root.tokens)
        .unwrap_or(0);
    let build = {
        let root = match binding.cos.cos_interfaces.get_mut(&root_ifindex) {
            Some(root) => root,
            None => return ExactServiceOutcome::NoProgress,
        };
        let queue = match root.queues.get_mut(queue_idx) {
            Some(queue) => queue,
            None => return ExactServiceOutcome::NoProgress,
        };
        drain_exact_local_fifo_items_to_scratch(
            queue,
            &mut binding.tx_pipeline.free_tx_frames,
            &mut binding.scratch.scratch_exact_local_tx,
            binding.umem.area(),
            root_budget,
            secondary_budget,
        )
    };
    match build {
        ExactCoSScratchBuild::Ready => {}
        ExactCoSScratchBuild::VMinSkipped => unreachable!("FIFO queues have no V_min brake"),
        ExactCoSScratchBuild::Drop {
            error,
            dropped_bytes,
        } => {
            release_exact_local_scratch_frames(
                &mut binding.tx_pipeline.free_tx_frames,
                &mut binding.scratch.scratch_exact_local_tx,
            );
            if dropped_bytes > 0 {
                subtract_direct_cos_queue_bytes(
                    &mut binding.cos.cos_interfaces,
                    root_ifindex,
                    queue_idx,
                    dropped_bytes,
                );
            }
            refresh_cos_interface_activity_on_cos(&mut binding.cos, root_ifindex, Some(binding.slot), now_ns);
            binding.live.tx_errors.fetch_add(1, Ordering::Relaxed);
            // #710: the scratch-build fell through `ExactCoSScratchBuild::Drop`
            // with a frame-level error (capacity or slice). Subset of
            // tx_errors.
            binding
                .live
                .tx_submit_error_drops
                .fetch_add(1, Ordering::Relaxed);
            binding.live.set_error(error);
            return ExactServiceOutcome::NoProgress;
        }
        ExactCoSScratchBuild::MirrorTxFrameReserve { dropped_bytes } => {
            if dropped_bytes > 0 {
                subtract_direct_cos_queue_bytes(
                    &mut binding.cos.cos_interfaces,
                    root_ifindex,
                    queue_idx,
                    dropped_bytes,
                );
            }
            refresh_cos_interface_activity_on_cos(&mut binding.cos, root_ifindex, Some(binding.slot), now_ns);
            binding
                .live
                .mirror_drops_tx_frame_reserve
                .fetch_add(1, Ordering::Relaxed);
            return ExactServiceOutcome::NoProgress;
        }
    }
    if binding.scratch.scratch_exact_local_tx.is_empty() {
        if binding.tx_pipeline.free_tx_frames.is_empty() {
            maybe_wake_tx_fields(
                &binding.live,
                &binding.xsk,
                &mut binding.timers,
                &mut binding.telemetry,
                &mut binding.tx_pipeline,
                true,
                now_ns,
            );
            // #4971: expected TX backpressure — lock-free status, no mutex.
            binding
                .live
                .set_tx_retry_status(TxRetryReason::NoFreeTxFrame);
            return ExactServiceOutcome::NoProgress;
        }
        return ExactServiceOutcome::EmptyBuild;
    }

    let prof_span = crate::afxdp::stage_profile::start_binding_stage_span(
        binding,
        crate::afxdp::stage_profile::ProfileStage::CosTx,
        now_ns,
    );
    let mut writer = binding
        .xsk
        .tx
        .transmit(binding.scratch.scratch_exact_local_tx.len() as u32);
    let inserted =
        writer.insert(
            binding
                .scratch
                .scratch_exact_local_tx
                .iter()
                .map(|req| XdpDesc {
                    addr: req.offset,
                    len: req.len,
                    options: 0,
                }),
        );
    writer.commit();
    drop(writer);
    // #812 Codex round-1 HIGH #1: sample the submit stamp AFTER
    // `writer.commit()` so a scheduler preemption between `insert`
    // and the ring submit does NOT inflate the measured latency.
    // Pre-commit stamping attributed the preemption window to the
    // kernel (submit→completion), which is exactly the opposite of
    // what we want to observe. A reused caller `now_ns` would still
    // leak up to ~1 ms of worker-loop staleness, so we take a fresh
    // `monotonic_nanos()` here rather than re-using one from the
    // outer scope. Only the accepted prefix (`.take(inserted as
    // usize)`) is stamped — the retry tail returns to
    // `free_tx_frames` and MUST NOT be stamped.
    let ts_submit = monotonic_nanos();
    binding
        .tx_pipeline
        .in_flight_prepared_recycles
        .stamp_submits(
            binding
                .scratch
                .scratch_exact_local_tx
                .iter()
                .take(inserted as usize)
                .map(|req| req.offset),
            ts_submit,
        );
    // #16242: descriptors-per-commit sample for this ring commit.
    crate::afxdp::tx::record_tx_commit_fields(&binding.live, &mut binding.tx_pipeline, inserted);
    crate::afxdp::stage_profile::end_binding_stage_span(
        binding,
        crate::afxdp::stage_profile::ProfileStage::CosTx,
        prof_span,
        inserted as u64,
    );
    crate::afxdp::capture::capture_tx_exact_local_batch(binding, inserted, ts_submit);

    if inserted == 0 {
        let dropped = binding.scratch.scratch_exact_local_tx.len() as u64;
        binding.telemetry.dbg_tx_ring_full += 1;
        count_tx_ring_full_submit_stall_on_interfaces(
            &mut binding.cos.cos_interfaces,
            root_ifindex,
            queue_idx,
            dropped,
        );
        maybe_wake_tx_fields(
            &binding.live,
            &binding.xsk,
            &mut binding.timers,
            &mut binding.telemetry,
            &mut binding.tx_pipeline,
            true,
            now_ns,
        );
        release_exact_local_scratch_frames(
            &mut binding.tx_pipeline.free_tx_frames,
            &mut binding.scratch.scratch_exact_local_tx,
        );
        refresh_cos_interface_activity_on_cos(&mut binding.cos, root_ifindex, Some(binding.slot), now_ns);
        // #4971: expected TX backpressure — lock-free status, no mutex.
        binding
            .live
            .set_tx_retry_status(TxRetryReason::TxRingInsertFailed);
        return ExactServiceOutcome::NoProgress;
    }
    binding.telemetry.dbg_tx_ring_submitted += inserted as u64;
    if binding.tx_pipeline.outstanding_tx == 0 {
        binding.timers.last_tx_completion_ns = now_ns;
    }
    binding.tx_pipeline.outstanding_tx =
        binding.tx_pipeline.outstanding_tx.saturating_add(inserted);

    let Some(queue) = binding
        .cos
        .cos_interfaces
        .get_mut(&root_ifindex)
        .and_then(|root| root.queues.get_mut(queue_idx))
    else {
        // #17186 settle-miss: queue resolved at build above; disappearance
        // here is unreachable in production (single &mut BindingWorker per
        // pass), but if it ever happens the kernel already owns the
        // `inserted` prefix. Record that prefix in the untracked tracker,
        // clear the scratch (suffix offsets are NOT recycled — the FIFO
        // scratch holds only copies and its suffix was never popped from
        // a queue; see settle.rs queue-gone helpers), and do NOT roll
        // `outstanding_tx` back: the reap path drains kernel-owned frames
        // and a subtract here would double-subtract on later completions.
        settle_exact_local_fifo_submission_queue_gone(
            &mut binding.scratch.scratch_exact_local_tx,
            &mut binding.tx_pipeline.in_flight_untracked_tx,
            inserted as usize,
        );
        publish_cos_exact_backlog_on_cos(&binding.cos, binding.slot, root_ifindex);
        return ExactServiceOutcome::NoProgress;
    };
    let (sent_packets, sent_bytes) = settle_exact_local_fifo_submission(
        queue,
        &mut binding.tx_pipeline.free_tx_frames,
        &mut binding.scratch.scratch_exact_local_tx,
        &mut binding.tx_pipeline.in_flight_untracked_tx,
        inserted as usize,
    );
    // #940: post-settle V_min publish. FIFO queues currently have
    // vtime_floor=None so this is a no-op; kept for uniformity and
    // to shield future flow_fair-FIFO adoption.
    publish_committed_queue_vtime(
        binding
            .cos
            .cos_interfaces
            .get(&root_ifindex)
            .and_then(|root| root.queues.get(queue_idx)),
    );
    apply_direct_exact_send_result_fields(
        &binding.live,
        &mut binding.cos,
        binding.slot,
        root_ifindex,
        queue_idx,
        sent_packets,
        sent_bytes,
        now_ns,
    );
    record_exact_consumable_drain(
        &mut binding.cos,
        binding.slot,
        root_ifindex,
        queue_idx,
        sent_bytes,
        now_ns,
    );
    record_exact_oversub_commit(
        &binding.cos,
        root_ifindex,
        queue_idx,
        sent_bytes,
        wfq_spare,
        wfq_rebase_floor_ns,
        now_ns,
    );
    maybe_wake_tx_or_defer_fields(
        &binding.live,
        &binding.xsk,
        &mut binding.timers,
        &mut binding.telemetry,
        &mut binding.tx_pipeline,
        now_ns,
    );
    (sent_packets > 0 || sent_bytes > 0).into()
}

#[inline]
#[allow(clippy::too_many_arguments)]
fn service_exact_local_queue_direct_flow_fair(
    binding: &mut BindingWorker,
    root_ifindex: i32,
    queue_idx: usize,
    secondary_budget: u64,
    wfq_spare: bool,
    wfq_rebase_floor_ns: u64,
    now_ns: u64,
    shared_recycles: &mut Vec<(u32, u64)>,
) -> ExactServiceOutcome {
    if binding.tx_pipeline.free_tx_frames.is_empty() {
        let _ = reap_tx_completions_fields(
            binding.slot,
            binding.ifindex,
            binding.queue_id,
            (binding.umem.total_frames() as u64) * (crate::afxdp::UMEM_FRAME_SIZE as u64),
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
        );
    }
    binding.scratch.scratch_local_tx.clear();
    let root_budget = binding
        .cos
        .cos_interfaces
        .get(&root_ifindex)
        .map(|root| root.tokens)
        .unwrap_or(0);
    let build = {
        let root = match binding.cos.cos_interfaces.get_mut(&root_ifindex) {
            Some(root) => root,
            None => return ExactServiceOutcome::NoProgress,
        };
        let queue = match root.queues.get_mut(queue_idx) {
            Some(queue) => queue,
            None => return ExactServiceOutcome::NoProgress,
        };
        drain_exact_local_items_to_scratch_flow_fair(
            queue,
            &mut binding.tx_pipeline.free_tx_frames,
            &mut binding.scratch.scratch_local_tx,
            binding.umem.area(),
            root_budget,
            secondary_budget,
        )
    };
    match build {
        ExactCoSScratchBuild::Ready => {}
        ExactCoSScratchBuild::VMinSkipped => return ExactServiceOutcome::VMinSkipped,
        ExactCoSScratchBuild::Drop {
            error,
            dropped_bytes,
        } => {
            // Restore scratch offsets even on a (unreachable) queue miss:
            // the popped TxRequests' UMEM offsets leak if we return first.
            if let Some(queue) = binding
                .cos
                .cos_interfaces
                .get_mut(&root_ifindex)
                .and_then(|root| root.queues.get_mut(queue_idx))
            {
                restore_exact_local_scratch_to_queue_head_flow_fair(
                    queue,
                    &mut binding.tx_pipeline.free_tx_frames,
                    &mut binding.scratch.scratch_local_tx,
                );
            } else {
                restore_exact_local_scratch_to_queue_head_flow_fair_queue_gone(
                    &mut binding.tx_pipeline.free_tx_frames,
                    &mut binding.scratch.scratch_local_tx,
                );
            }
            if dropped_bytes > 0 {
                subtract_direct_cos_queue_bytes(
                    &mut binding.cos.cos_interfaces,
                    root_ifindex,
                    queue_idx,
                    dropped_bytes,
                );
            }
            refresh_cos_interface_activity_on_cos(&mut binding.cos, root_ifindex, Some(binding.slot), now_ns);
            binding.live.tx_errors.fetch_add(1, Ordering::Relaxed);
            // #710: the scratch-build fell through `ExactCoSScratchBuild::Drop`
            // with a frame-level error (capacity or slice). Subset of
            // tx_errors.
            binding
                .live
                .tx_submit_error_drops
                .fetch_add(1, Ordering::Relaxed);
            binding.live.set_error(error);
            return ExactServiceOutcome::NoProgress;
        }
        ExactCoSScratchBuild::MirrorTxFrameReserve { dropped_bytes } => {
            if dropped_bytes > 0 {
                subtract_direct_cos_queue_bytes(
                    &mut binding.cos.cos_interfaces,
                    root_ifindex,
                    queue_idx,
                    dropped_bytes,
                );
            }
            refresh_cos_interface_activity_on_cos(&mut binding.cos, root_ifindex, Some(binding.slot), now_ns);
            binding
                .live
                .mirror_drops_tx_frame_reserve
                .fetch_add(1, Ordering::Relaxed);
            return ExactServiceOutcome::NoProgress;
        }
    }
    if binding.scratch.scratch_local_tx.is_empty() {
        if binding.tx_pipeline.free_tx_frames.is_empty() {
            maybe_wake_tx_fields(
                &binding.live,
                &binding.xsk,
                &mut binding.timers,
                &mut binding.telemetry,
                &mut binding.tx_pipeline,
                true,
                now_ns,
            );
            // #4971: expected TX backpressure — lock-free status, no mutex.
            binding
                .live
                .set_tx_retry_status(TxRetryReason::NoFreeTxFrame);
            return ExactServiceOutcome::NoProgress;
        }
        return ExactServiceOutcome::EmptyBuild;
    }

    let prof_span = crate::afxdp::stage_profile::start_binding_stage_span(
        binding,
        crate::afxdp::stage_profile::ProfileStage::CosTx,
        now_ns,
    );
    let mut writer = binding
        .xsk
        .tx
        .transmit(binding.scratch.scratch_local_tx.len() as u32);
    let inserted = writer.insert(
        binding
            .scratch
            .scratch_local_tx
            .iter()
            .map(|(offset, req)| XdpDesc {
                addr: *offset,
                len: req.bytes.len() as u32,
                options: 0,
            }),
    );
    writer.commit();
    drop(writer);
    // #812 Codex round-1 HIGH #1: submit stamp AFTER commit — see plan
    // §3.1 submit-site table (this is the
    // service_exact_local_queue_direct_flow_fair variant). Stamping
    // post-commit prevents a preemption window between `insert` and
    // ring submit from being attributed to submit→completion latency.
    let ts_submit = monotonic_nanos();
    binding
        .tx_pipeline
        .in_flight_prepared_recycles
        .stamp_submits(
            binding
                .scratch
                .scratch_local_tx
                .iter()
                .take(inserted as usize)
                .map(|(offset, _)| *offset),
            ts_submit,
        );
    // #16242: descriptors-per-commit sample for this ring commit.
    crate::afxdp::tx::record_tx_commit_fields(&binding.live, &mut binding.tx_pipeline, inserted);
    crate::afxdp::stage_profile::end_binding_stage_span(
        binding,
        crate::afxdp::stage_profile::ProfileStage::CosTx,
        prof_span,
        inserted as u64,
    );
    crate::afxdp::capture::capture_tx_local_batch(binding, inserted, ts_submit);

    if inserted == 0 {
        let dropped = binding.scratch.scratch_local_tx.len() as u64;
        binding.telemetry.dbg_tx_ring_full += 1;
        count_tx_ring_full_submit_stall_on_interfaces(
            &mut binding.cos.cos_interfaces,
            root_ifindex,
            queue_idx,
            dropped,
        );
        maybe_wake_tx_fields(
            &binding.live,
            &binding.xsk,
            &mut binding.timers,
            &mut binding.telemetry,
            &mut binding.tx_pipeline,
            true,
            now_ns,
        );
        if let Some(queue) = binding
            .cos
            .cos_interfaces
            .get_mut(&root_ifindex)
            .and_then(|root| root.queues.get_mut(queue_idx))
        {
            restore_exact_local_scratch_to_queue_head_flow_fair(
                queue,
                &mut binding.tx_pipeline.free_tx_frames,
                &mut binding.scratch.scratch_local_tx,
            );
        } else {
            restore_exact_local_scratch_to_queue_head_flow_fair_queue_gone(
                &mut binding.tx_pipeline.free_tx_frames,
                &mut binding.scratch.scratch_local_tx,
            );
        }
        refresh_cos_interface_activity_on_cos(&mut binding.cos, root_ifindex, Some(binding.slot), now_ns);
        // #4971: expected TX backpressure — lock-free status, no mutex.
        binding
            .live
            .set_tx_retry_status(TxRetryReason::TxRingInsertFailed);
        return ExactServiceOutcome::NoProgress;
    }
    binding.telemetry.dbg_tx_ring_submitted += inserted as u64;
    if binding.tx_pipeline.outstanding_tx == 0 {
        binding.timers.last_tx_completion_ns = now_ns;
    }
    binding.tx_pipeline.outstanding_tx =
        binding.tx_pipeline.outstanding_tx.saturating_add(inserted);

    let Some(queue) = binding
        .cos
        .cos_interfaces
        .get_mut(&root_ifindex)
        .and_then(|root| root.queues.get_mut(queue_idx))
    else {
        // #17186 settle-miss (flow-fair local): kernel owns the inserted
        // prefix — record it, recycle the uninserted suffix offsets, and
        // leave `outstanding_tx` for the reap path (see FIFO arm above).
        settle_exact_local_scratch_submission_flow_fair_queue_gone(
            &mut binding.tx_pipeline.free_tx_frames,
            &mut binding.scratch.scratch_local_tx,
            &mut binding.tx_pipeline.in_flight_untracked_tx,
            inserted as usize,
        );
        publish_cos_exact_backlog_on_cos(&binding.cos, binding.slot, root_ifindex);
        return ExactServiceOutcome::NoProgress;
    };
    let (sent_packets, sent_bytes) = settle_exact_local_scratch_submission_flow_fair(
        queue,
        &mut binding.tx_pipeline.free_tx_frames,
        &mut binding.scratch.scratch_local_tx,
        &mut binding.tx_pipeline.in_flight_untracked_tx,
        inserted as usize,
        now_ns,
    );
    // #940: post-settle V_min publish. Settle has already applied
    // any partial-rollback push_fronts (which republished via the
    // rollback hook), so the queue's flow-fair vtime now reflects only the
    // actually-shipped frames.
    publish_committed_queue_vtime(
        binding
            .cos
            .cos_interfaces
            .get(&root_ifindex)
            .and_then(|root| root.queues.get(queue_idx)),
    );
    apply_direct_exact_send_result_fields(
        &binding.live,
        &mut binding.cos,
        binding.slot,
        root_ifindex,
        queue_idx,
        sent_packets,
        sent_bytes,
        now_ns,
    );
    record_exact_consumable_drain(
        &mut binding.cos,
        binding.slot,
        root_ifindex,
        queue_idx,
        sent_bytes,
        now_ns,
    );
    record_exact_oversub_commit(
        &binding.cos,
        root_ifindex,
        queue_idx,
        sent_bytes,
        wfq_spare,
        wfq_rebase_floor_ns,
        now_ns,
    );
    maybe_wake_tx_or_defer_fields(
        &binding.live,
        &binding.xsk,
        &mut binding.timers,
        &mut binding.telemetry,
        &mut binding.tx_pipeline,
        now_ns,
    );
    (sent_packets > 0 || sent_bytes > 0).into()
}
