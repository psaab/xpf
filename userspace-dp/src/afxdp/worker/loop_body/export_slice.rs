// #13075 (D4-12) — #9856 multi-pass CommandExport slice + steady-state
// delta drain, extracted from `worker_loop` in loop_body/mod.rs (pure code
// motion; see housekeeping.rs for the shared rationale).
//
// One budgeted slice per tick: adopt newly kicked export sequences into
// the resumable `WorkerExportState` window, drain-first, walk one slice,
// flush the echo batch; otherwise drain one steady-state 256-delta batch.
// Returns `true` when the old in-loop `continue` sites fired (a requeued
// suffix must retry before the next poll): the caller skips the rest of
// the tick. `did_work` is returned via the second tuple element — the
// export slice marks the tick as work exactly where the in-loop code set
// `did_work = true`.
//
// The loop-local macros (`drain_and_flush_all!`,
// `flush_drained_session_deltas!`) arrive as the `drain_and_flush_all` /
// `flush_deltas` closures over their fn equivalents in mod.rs, so the
// #5468 lossless-wedge and #2874 delta-loss latches keep loop semantics.
// `#[inline(never)]`: per-tick control work, never the packet path.
//
// `use super::*;` chains through loop_body/mod.rs to worker/mod.rs.

use super::slice_pacing::{EXPORT_SLICE_BUDGET, EXPORT_SLICE_DEADLINE_NS, EXPORT_SLICE_EMITS};
use super::*;

#[expect(
    clippy::too_many_arguments,
    reason = "#17200: wide dataplane signature; census in docs/log/17200.md"
)]
#[inline(never)]
pub(super) fn run_export_slice(
    sessions: &mut crate::session::SessionTable,
    bindings: &mut [BindingWorker],
    binding_lookup: &WorkerBindingLookup,
    forwarding: &ForwardingState,
    worker_export: &mut Option<WorkerExportState>,
    export_window_sequences: Vec<u64>,
    export_owner_rgs: Vec<i32>,
    export_kick_epoch: Option<u64>,
    export_buffer: &crate::afxdp::binding_state::ExportBufferState,
    export_echo_scratch: &mut Vec<(
        crate::session::SessionKey,
        crate::session::SessionDecision,
        crate::session::SessionMetadata,
        crate::session::SessionOrigin,
    )>,
    shared_recycles: &mut Vec<(u32, u64)>,
    shared_runtime: &RuntimeViewReader,
    shared_sessions: &Arc<crate::afxdp::shared_ops::ShardedSharedSessions>,
    shared_owner_rg_indexes: &SharedSessionOwnerRgIndexes,
    session_export_ack: &Arc<AtomicU64>,
    worker_id: u32,
    flush_deltas: &mut dyn FnMut(
        &mut crate::session::SessionTable,
        &mut [BindingWorker],
        &mut bool,
        &[SessionDelta],
    ),
    worker_lossless_wedged: &mut bool,
) -> (bool, bool) {
    run_export_slice_at(
        sessions,
        bindings,
        binding_lookup,
        forwarding,
        worker_export,
        export_window_sequences,
        export_owner_rgs,
        export_kick_epoch,
        export_buffer,
        export_echo_scratch,
        shared_recycles,
        shared_runtime,
        shared_sessions,
        shared_owner_rg_indexes,
        session_export_ack,
        worker_id,
        flush_deltas,
        worker_lossless_wedged,
        None,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "#17200: wide dataplane signature; census in docs/log/17200.md"
)]
#[inline(never)]
pub(super) fn run_export_slice_at(
    sessions: &mut crate::session::SessionTable,
    bindings: &mut [BindingWorker],
    binding_lookup: &WorkerBindingLookup,
    forwarding: &ForwardingState,
    worker_export: &mut Option<WorkerExportState>,
    export_window_sequences: Vec<u64>,
    export_owner_rgs: Vec<i32>,
    export_kick_epoch: Option<u64>,
    export_buffer: &crate::afxdp::binding_state::ExportBufferState,
    export_echo_scratch: &mut Vec<(
        crate::session::SessionKey,
        crate::session::SessionDecision,
        crate::session::SessionMetadata,
        crate::session::SessionOrigin,
    )>,
    shared_recycles: &mut Vec<(u32, u64)>,
    shared_runtime: &RuntimeViewReader,
    shared_sessions: &Arc<crate::afxdp::shared_ops::ShardedSharedSessions>,
    shared_owner_rg_indexes: &SharedSessionOwnerRgIndexes,
    session_export_ack: &Arc<AtomicU64>,
    worker_id: u32,
    flush_deltas: &mut dyn FnMut(
        &mut crate::session::SessionTable,
        &mut [BindingWorker],
        &mut bool,
        &[SessionDelta],
    ),
    worker_lossless_wedged: &mut bool,
    now_ns_override: Option<u64>,
) -> (bool, bool) {
    let mut did_work = false;
    // Pacing limits are imported from the shared slice_pacing module.
    if !export_window_sequences.is_empty() || worker_export.is_some() {
        let now_ns = now_ns_override.unwrap_or_else(monotonic_nanos);
        // Adopt: a timeout-then-rekick overwrites with purge-foreign (a
        // superseded window's leftovers must not poison the new one).
        // #15950 (H39-02 arm 2): `export_window_sequences` names exactly
        // one window by construction (last-command-wins at command
        // accept), so this adopt never merges two kicked commands' RG
        // sets. (`exported_sequences` remains the never-reset #7201
        // dispatch log and plays no part here.)
        // #19224: never adopt a queued command whose window was already
        // cancelled on the coordinator (e.g. partial-worker queue refusal,
        // immediate abandon, or ack timeout before this worker drained its
        // command queue).
        if !export_window_sequences.is_empty() {
            if let Some(token) = export_window_sequences.iter().copied().max() {
                if export_buffer.is_cancelled(token) {
                    export_buffer.purge_through(token);
                    sessions.discard_tombstones_for_export();
                    if worker_export
                        .as_ref()
                        .is_some_and(|state| export_buffer.is_cancelled(state.token))
                    {
                        *worker_export = None;
                        did_work = true;
                    }
                } else {
                    // M2c: the window token IS the kicked command sequence
                    // (M3 replaces this with the opaque continuation token).
                    export_buffer.purge_foreign(token);
                    *worker_export = Some(WorkerExportState {
                        cursor: 0,
                        kick_epoch: export_kick_epoch.unwrap_or(u64::MAX),
                        owner_rgs: export_owner_rgs.clone(),
                        sequences: export_window_sequences.clone(),
                        token,
                        adopted_at_ns: now_ns,
                    });
                }
            }
        }
        // #19224: cancel an orphaned worker export immediately when the
        // coordinator/collector cancelled its token, OR when no coordinator
        // liveness activity has arrived for `EXPORT_WINDOW_IDLE_EXPIRY_NS`
        // (client vanished without sending `abandon_owner_rg_export` and no
        // future kick arrives while the peer is down). Clearing here frees
        // buffered entries + `tombstone_log` and unblocks `#2442` LossResync.
        if let Some(state) = worker_export.as_ref() {
            let cancelled = export_buffer.is_cancelled(state.token);
            let last_activity_ns = export_buffer.last_activity_ns().max(state.adopted_at_ns);
            let idle_expired = !cancelled
                && now_ns.saturating_sub(last_activity_ns)
                    >= crate::afxdp::coordinator::EXPORT_WINDOW_IDLE_EXPIRY_NS;
            if cancelled || idle_expired {
                if idle_expired {
                    export_buffer.cancel_window(state.token);
                } else {
                    export_buffer.purge_through(state.token);
                }
                sessions.discard_tombstones_for_export();
                *worker_export = None;
                did_work = true;
            }
        }
    }
    if worker_export.is_some() {
        // Drain-first ALWAYS: the ring starts empty before echo emits.
        if !{
            let mut deferred = false;
            crate::afxdp::worker::loop_body::housekeeping::drain_and_flush_all_impl(
                sessions,
                bindings,
                binding_lookup,
                shared_recycles,
                shared_runtime,
                shared_sessions,
                shared_owner_rg_indexes,
                &mut deferred,
                worker_lossless_wedged,
                flush_deltas,
            )
        } {
            return (true, did_work);
        }
        let mut export_done = false;
        if let Some(state) = worker_export.as_mut() {
            use crate::session::ExportWalkOutcome::{Complete, ResumeAt};
            let old_cursor = state.cursor;
            let token = state.token;
            let kick = state.kick_epoch;
            if export_buffer.is_cancelled(token) {
                export_buffer.purge_through(token);
                sessions.discard_tombstones_for_export();
                export_done = true;
                did_work = true;
            } else {
                let mut emitted: usize = 0;
                export_echo_scratch.clear();
                let tombstone_drops = sessions.take_tombstone_drops_for_export();
                if tombstone_drops != 0 {
                    // #19224: token-gated drop transfer under `pending` so
                    // drops from a cancelled window can never pollute
                    // `export_dropped` after a newer window begins.
                    export_buffer.note_export_tombstone_drops_for(token, tombstone_drops);
                }
                // #19224: lock-free full-buffer short-circuit. When the
                // per-worker export FIFO is already at cap, pause immediately
                // BEFORE constructing `export_ident` or sampling a second
                // `monotonic_nanos()`: zero mutex locks, zero heap/Arc
                // allocations, and zero O(MAX_TOMBSTONES_FOR_EXPORT) scans.
                let outcome = if export_buffer.is_full() {
                    ResumeAt(state.cursor)
                } else {
                    // Ident: the first binding's, else synthesized (mirrors the
                    // flush macro's no-binding arm — binding-less workers export
                    // too).
                    let export_ident = match bindings.first() {
                        Some(binding) => binding.identity(),
                        None => BindingIdentity {
                            slot: 0,
                            queue_id: 0,
                            worker_id,
                            interface: Arc::<str>::from(""),
                            ifindex: -1,
                        },
                    };
                    let zone_names = &forwarding.zone_id_to_name;
                    let slice_start_ns = monotonic_nanos();
                    // #19224: bound tombstone conversion/push with the same
                    // `EXPORT_SLICE_EMITS` / `EXPORT_SLICE_DEADLINE_NS` budget
                    // as the open walk, and stop before building a delta if
                    // the buffer filled or the window was cancelled.
                    let tombstones_complete =
                        sessions.take_tombstones_for_export(kick, &state.owner_rgs, |tombstone| {
                            if emitted >= EXPORT_SLICE_EMITS {
                                return false;
                            }
                            if emitted > 0
                                && emitted & 63 == 0
                                && monotonic_nanos().saturating_sub(slice_start_ns)
                                    > EXPORT_SLICE_DEADLINE_NS
                            {
                                return false;
                            }
                            if export_buffer.is_full() || export_buffer.is_cancelled(token) {
                                return false;
                            }
                            let info = crate::afxdp::export_close_direct(
                                &export_ident,
                                zone_names,
                                tombstone,
                            );
                            if export_buffer.push_export_tombstone(token, info).is_ok() {
                                emitted += 1;
                                true
                            } else {
                                false
                            }
                        });
                    // A full export buffer or exhausted slice budget leaves
                    // remaining tombstones queued and pauses the cursor. Do
                    // not re-walk completed open slots until close repairs
                    // have been admitted.
                    if tombstones_complete
                        && !export_buffer.is_full()
                        && !export_buffer.is_cancelled(token)
                    {
                        sessions.iter_export_budgeted(
                            state.cursor,
                            EXPORT_SLICE_BUDGET,
                            kick,
                            &state.owner_rgs,
                            |key, decision, metadata, origin| {
                                // Emit cap FIRST: never exceed the slice, even once.
                                if emitted >= EXPORT_SLICE_EMITS {
                                    return false;
                                }
                                // Slice deadline, sampled every 64 emits (vdso-cheap).
                                if emitted > 0
                                    && emitted & 63 == 0
                                    && monotonic_nanos().saturating_sub(slice_start_ns)
                                        > EXPORT_SLICE_DEADLINE_NS
                                {
                                    return false;
                                }
                                if export_buffer.is_full() || export_buffer.is_cancelled(token) {
                                    return false;
                                }
                                let Some(info) = crate::afxdp::export_open_direct(
                                    &sessions,
                                    &export_ident,
                                    zone_names,
                                    key.clone(),
                                    decision,
                                    metadata.clone(),
                                    origin,
                                    crate::session::ExportProvenance::CommandExport(token),
                                ) else {
                                    // Reverse (unreachable: the walk predicate skips
                                    // them) — skip, never pause (pausing would
                                    // livelock on one slot forever).
                                    return false;
                                };
                                // Full: pause, retry this slot next pass — never a drop.
                                if export_buffer.push_export_open(token, info).is_err() {
                                    return false;
                                }
                                emitted += 1;
                                export_echo_scratch.push((
                                    key.clone(),
                                    decision,
                                    metadata.clone(),
                                    origin,
                                ));
                                true
                            },
                        )
                    } else {
                        ResumeAt(state.cursor)
                    }
                };
                if export_buffer.is_cancelled(token) {
                    export_echo_scratch.clear();
                    export_buffer.purge_through(token);
                    sessions.discard_tombstones_for_export();
                    export_done = true;
                    did_work = true;
                } else {
                    // Echo leg: the SAME visited opens through the ring+flush path
                    // (binding/recent consumers identical); the event-stream echo
                    // is suppressed for CommandExport provenance (#9630).
                    if !export_echo_scratch.is_empty() {
                        for (key, decision, metadata, origin) in export_echo_scratch.drain(..) {
                            sessions.emit_open_delta_with_provenance(
                                key,
                                decision,
                                metadata,
                                origin,
                                true,
                                crate::session::ExportProvenance::CommandExport(token),
                            );
                        }
                        if !{
                            let mut deferred = false;
                            crate::afxdp::worker::loop_body::housekeeping::drain_and_flush_all_impl(
                                sessions,
                                bindings,
                                binding_lookup,
                                shared_recycles,
                                shared_runtime,
                                shared_sessions,
                                shared_owner_rg_indexes,
                                &mut deferred,
                                worker_lossless_wedged,
                                flush_deltas,
                            )
                        } {
                            return (true, did_work);
                        }
                    }
                    match outcome {
                        Complete => {
                            // Ack only after the complete export has shipped.
                            if let Some(sequence) = state.sequences.iter().copied().max() {
                                session_export_ack.store(sequence, Ordering::Release);
                            }
                            export_done = true;
                            did_work = true;
                        }
                        ResumeAt(cursor) => {
                            if emitted > 0 || cursor != old_cursor {
                                did_work = true;
                            }
                            state.cursor = cursor;
                        }
                    }
                }
            }
        }
        if export_done {
            *worker_export = None;
        }
    } else if sessions.has_pending_deltas()
        // #19026 (R13 F2): a head Close that housekeeping found blocked is
        // housekeeping's to retry (it keeps first claim before RX). Re-draining
        // it here only re-requeued it and `continue`d past the loop bottom
        // (telemetry, idle accounting) on every tick of the episode.
        && !super::close_barrier::front_close_still_blocked(sessions)
    {
        let deltas = sessions.drain_deltas(256);
        let handled = purge_queued_flows_for_closed_deltas(
            bindings,
            binding_lookup,
            shared_recycles,
            shared_runtime,
            &shared_sessions,
            &shared_owner_rg_indexes,
            &deltas,
            Some(&mut *sessions),
        );
        if handled < deltas.len() {
            // Match drain_and_flush_all_impl: requeue the blocked suffix with
            // its exact saved sequence numbers BEFORE flushing the handled
            // prefix so any flush permit-race requeue lands strictly ahead of
            // the suffix, preserving FIFO order and `delta_seqs` monotonicity.
            super::housekeeping::flush_partial_prefix_and_requeue_suffix(
                sessions,
                bindings,
                worker_lossless_wedged,
                flush_deltas,
                &deltas,
                handled,
            );
            return (true, did_work);
        }
        // #2669: flush unconditionally — see flush_drained_session_deltas!.
        flush_deltas(sessions, bindings, worker_lossless_wedged, &deltas);
        sessions.clear_last_drained_seqs();
    }
    (false, did_work)
}
