// #13075 (D4-12) — per-tick delta-loss recovery + stale-session sweeps,
// extracted from `worker_loop` in loop_body/mod.rs (pure code motion; see
// housekeeping.rs for the shared rationale).
//
// Per tick: fold per-binding RPC-fallback loss latches (#5290), drive the
// #2442 loss-of-sync resync (drain-as-you-export owner-RG re-emit), run
// one budgeted slice of the #8586/#9327 delete-drop sweep and the #9752
// installing-table purge. Returns `true` when the old in-loop `continue`
// fired (deferred cleanup during the resync drain): skip the rest of the
// tick. `validation` is read for its fib generation (purge arming) — the
// caller passes the live validation state by value (Copy).
//
// The loop-local `drain_and_flush_all!` macro arrives as the
// `drain_and_flush_all` closure over `drain_and_flush_all_impl`, and the
// flush as `flush_deltas` over `flush_session_deltas_loop` (mod.rs), so
// the #5468/#2874 latches keep loop semantics. `#[inline(never)]`.
//
// `use super::*;` chains through loop_body/mod.rs to worker/mod.rs.

use super::*;

// #18780 / #19048 / #19225: canonical stall-pacing constants live in
// `crate::afxdp` so both `delta_recovery` (bulk LossResync) and
// `session_delta` (incremental flushes) share one definition.
pub(super) use crate::afxdp::{LOSS_RESYNC_PROBE_HORIZON_NS, LOSS_RESYNC_RETRY_INTERVAL_NS};

/// Fast-path idle predicate for `run_delta_recovery`: returns `false` with
/// zero `LOCK XCHG` and zero allocations when no binding has delta loss, the
/// session table has no delta loss pending, no delete-drop epoch changed or
/// sweep is running, and no install-table purge is flagged or running.
#[inline]
pub(super) fn delta_recovery_needed(
    sessions: &crate::session::SessionTable,
    bindings: &[BindingWorker],
    worker_id: u32,
    last_delete_drop_epoch: u64,
    delete_drop_sweep: &crate::afxdp::session_glue::DeleteDropSweep,
    install_table_purge: &crate::afxdp::session_glue::InstallTablePurge,
) -> bool {
    bindings.iter().any(|b| b.live.has_delta_loss())
        || sessions.delta_loss_pending()
        || crate::afxdp::session_glue::session_delete_drop_epoch(worker_id)
            != last_delete_drop_epoch
        || delete_drop_sweep.is_running()
        || crate::afxdp::session_glue::has_install_table_purge_flag(worker_id)
        || install_table_purge.is_running()
}

#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
#[inline(never)]
pub(super) fn run_delta_recovery(
    mut sessions: &mut crate::session::SessionTable,
    bindings: &mut [BindingWorker],
    binding_lookup: &WorkerBindingLookup,
    forwarding: &ForwardingState,
    validation_fib_generation: u32,
    worker_id: u32,
    loop_now_ns: u64,
    conntrack_v4_fd: c_int,
    conntrack_v6_fd: c_int,
    peer_worker_commands: &[Arc<crate::afxdp::WorkerCommandQueue>],
    worker_export_is_none: bool,
    session_map: crate::afxdp::bpf_map::SteeringMap<'_>,
    shared_sessions: &Arc<crate::afxdp::shared_ops::ShardedSharedSessions>,
    shared_nat_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_forward_wire_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_owner_rg_indexes: &SharedSessionOwnerRgIndexes,
    last_delete_drop_epoch: &mut u64,
    delete_drop_sweep: &mut crate::afxdp::session_glue::DeleteDropSweep,
    install_table_purge: &mut crate::afxdp::session_glue::InstallTablePurge,
    shared_recycles: &mut Vec<(u32, u64)>,
    shared_runtime: &RuntimeViewReader,
    worker_lossless_wedged: &mut bool,
    flush_deltas: &mut dyn FnMut(
        &mut crate::session::SessionTable,
        &mut [BindingWorker],
        &mut bool,
        &[SessionDelta],
    ),
) -> bool {
    if !delta_recovery_needed(
        sessions,
        bindings,
        worker_id,
        *last_delete_drop_epoch,
        delete_drop_sweep,
        install_table_purge,
    ) && !shared_owner_rg_indexes
        .sweeper_resync
        .has_worker_pending(worker_id)
    {
        return false;
    }
    // #2442: loss-of-sync resync. If `push_delta` dropped any delta since
    // the last drain, the in-worker session-delta ring overflowed and the
    // downstream session-sync consumer missed HA-relevant open/close
    // events — its view may have silently diverged from the table truth.
    // Re-emit an open delta for every owned forward session (the same
    // table-truth walk `ExportOwnerRGSessions` performs) so the peer
    // re-derives a complete snapshot.
    //
    // DRAIN-AS-YOU-EXPORT: a worker can own up to DEFAULT_MAX_SESSIONS
    // (131072) forward sessions — 32× the 4096-slot delta ring. A naive
    // "drain then push all N" overflows the ring at delta 4097, drops
    // sessions 4097..N, re-latches the loss, and never converges (a
    // permanent per-cycle resync storm). Instead, collect the candidates
    // once, then emit them in ring-sized chunks, draining+flushing each
    // chunk to the peer before emitting the next. The ring is empty before
    // every chunk and a chunk is < cap, so push_delta NEVER overflows
    // during a resync — the complete snapshot ships and the latch is not
    // spuriously re-armed. A genuinely new drop after the resync still
    // re-arms a fresh episode on a later cycle.
    //
    // Emit at most this many open deltas before draining. Comfortably
    // under MAX_SESSION_DELTAS (4096) so a freshly-emptied ring never
    // overflows mid-chunk. Shared by the #2442 loss-of-sync resync and the
    // #2653 single-shot `ExportOwnerRGSessions` command path.
    const RESYNC_EXPORT_CHUNK: usize = 2048;
    // Chunked drain-as-you-export: collect the owned forward candidates
    // for `$owner_rgs` once, then emit them in ring-sized chunks, draining
    // and flushing each chunk to the peer before emitting the next. The
    // ring is empty before every chunk and a chunk is < cap, so
    // `push_delta` NEVER overflows during the export — the complete
    // snapshot ships and the loss latch is not spuriously re-armed. A
    // worker can own up to DEFAULT_MAX_SESSIONS (131072) forward sessions
    // — 32x the 4096-slot delta ring — so a naive "emit all N then drain
    // once" drops sessions 4097..N (the #2653 command-path bug, sibling of
    // #2442's worker-loop bug).
    macro_rules! chunked_drain_as_you_export {
        ($owner_rgs:expr, $flag:ident) => {{
            let owner_rgs = $owner_rgs;
            let mut refused = false;
            let mut pushed_any = false;
            // #18780 (review cycle 3) / #19048: DURABLE progress with
            // stream-scoped probe-first. Begin/end unconditionally so an empty
            // `all_owner_rg_ids()` still consumes any stale resume slot and
            // sweeps any expired probe horizon without allocating a chunk Vec.
            let (resume, mut probing) = sessions.begin_loss_resync_export(loop_now_ns);
            if !owner_rgs.is_empty() {
                // #9856 M2c: LossResync keeps this unfiltered full-rescan
                // (`u64::MAX` preserves today's re-announce-everything
                // behavior); CommandExport moved to the accept-captured
                // kick_epoch + multi-pass cursor in the branch below. M4
                // forks the two legs (provenance) properly.
                //
                // The walk is paged (`forward_export_candidates_page`) and
                // starts where a refused export of this episode stopped
                // (`begin_loss_resync_export`), at the refused row's own slab
                // slot; a fresh loss episode or RG activate/demote restarts it
                // at slot 0. Rows are read live per page, so a removed or
                // replaced row is never re-exported from a stale copy.
                // Owed continuations (`resume.is_some()`), as well as any
                // export within `LOSS_RESYNC_PROBE_HORIZON_NS` of a prior
                // connected refusal, first PROBE the stream with a single
                // zero-wait push (`arm_loss_resync_probe`); a still-stalled
                // consumer then costs no bulk budget, and full-chunk export
                // only proceeds once the probe gets through.
                let mut cursor = resume.unwrap_or(0);
                let mut chunk = Vec::with_capacity(RESYNC_EXPORT_CHUNK);
                loop {
                    chunk.clear();
                    let limit = if probing { 1 } else { RESYNC_EXPORT_CHUNK };
                    let outcome = crate::afxdp::forward_export_candidates_page(
                        &sessions,
                        &owner_rgs,
                        u64::MAX,
                        cursor,
                        limit,
                        &mut chunk,
                    );
                    if !chunk.is_empty() {
                        pushed_any = true;
                        if probing {
                            sessions.arm_loss_resync_probe();
                        }
                        for (key, decision, metadata, origin) in chunk.drain(..) {
                            sessions.emit_open_delta_with_origin(key, decision, metadata, origin, true);
                        }
                        let drained =
                            crate::afxdp::worker::loop_body::housekeeping::drain_and_flush_all_impl(
                                sessions,
                                bindings,
                                binding_lookup,
                                shared_recycles,
                                shared_runtime,
                                shared_sessions,
                                shared_owner_rg_indexes,
                                &mut $flag,
                                worker_lossless_wedged,
                                flush_deltas,
                            );
                        // #18780: the CONNECTED stream refused a push of this
                        // page (`owe_resync_after_refused_export` re-armed the
                        // resync and recorded the refused row's slot). Stop:
                        // the rest would only fill the bounded RPC fallback,
                        // whose bulk overflow drops without arming (#8593).
                        if sessions.take_resync_export_refused() {
                            refused = true;
                            break;
                        }
                        if !drained {
                            break;
                        }
                        probing = false;
                    }
                    match outcome {
                        crate::session::ExportWalkOutcome::ResumeAt(next) => cursor = next,
                        crate::session::ExportWalkOutcome::Complete => break,
                    }
                }
            }
            sessions.end_loss_resync_export();
            (refused, pushed_any)
        }};
    }
    // #5290: fold the per-binding RPC-fallback loss-of-sync latch into the
    // SessionTable latch. The control-thread fair drain
    // (`Coordinator::drain_session_deltas`) arms `BindingLiveState`'s latch
    // when the caller-wide budget overflowed and left this worker's deltas
    // undrained, and `push_session_delta` arms it when the per-binding
    // fallback buffer overflowed and dropped a delta. Either way the standby
    // missed HA-relevant open/close events, so drive the SAME #2442 owner-RG
    // resync below (table-truth rescan) — deliver-or-resync, never a silent
    // drop. A single AtomicBool per binding, so a burst raises exactly one
    // resync (debounced by the swap in `take_delta_loss`).
    for binding in bindings.iter() {
        if binding.live.take_delta_loss() {
            sessions.set_delta_loss();
        }
    }
    // #20305: fold any failed SharedSessionSweeper lossless Close into the
    // exact same worker loss-of-sync/full-resync machinery.
    if shared_owner_rg_indexes
        .sweeper_resync
        .take_worker_pending(worker_id)
    {
        sessions.set_delta_loss();
    }
    // #8586: a cross-worker `DeleteSynced` for THIS worker was refused by a
    // full queue, so this worker never learned the session is gone. Its NAT
    // holder bit was already released on its behalf (#8576); what is left is
    // its own local table entry and its per-binding flow-cache slots, which
    // only this loop can reach — and the signal could not travel through the
    // queue that refused the command, hence the out-of-band epoch.
    //
    // KEYED ON THE DELETE DROP, NOT ON QUEUE PRESSURE, and that distinction
    // is measured rather than assumed: ordinary session establishment pins
    // the queue at the 4096 cap and discards 85,668 commands over 32,768
    // creates while dropping ZERO deletes (#8586). A trigger on queue depth
    // would run this walk continuously through normal traffic and reconcile
    // nothing.
    //
    // One relaxed load per pass. A burst raises exactly ONE reconcile per
    // pass however many refusals it caused, because the epoch is compared,
    // not counted down.
    let delete_drop_epoch = crate::afxdp::session_glue::session_delete_drop_epoch(worker_id);
    if delete_drop_epoch != *last_delete_drop_epoch {
        *last_delete_drop_epoch = delete_drop_epoch;
        // #9327: ARM the sweep; do not run it here. The whole-table walk
        // measured 6.47 ms at 60k sessions even when it finds NOTHING, and
        // 39 ms when everything is stale — against a ~1.97 ms RX-ring fill.
        // The epoch gate bounds how often this fires, not what one firing
        // costs, and one refused cross-worker DeleteSynced arms it.
        delete_drop_sweep.arm();
    }
    // Step the sweep every pass while it is running, bounded by
    // DELETE_DROP_SWEEP_BUDGET slab slots. A no-op with no sweep armed.
    {
        let mut evicted_keys: Vec<crate::session::SessionKey> = Vec::new();
        let reconciled = delete_drop_sweep.step_with_nat(
            &mut sessions,
            &shared_sessions,
            session_map,
            &forwarding,
            loop_now_ns,
            worker_id,
            &mut evicted_keys,
        );
        if reconciled > 0 {
            crate::afxdp::worker::invalidate_flow_cache_slots_for_keys(bindings, &evicted_keys);
            debug_log!(
                "DELETE_DROP_RECONCILE: worker={} epoch={} swept={}",
                worker_id,
                delete_drop_epoch,
                reconciled,
            );
        }
    }
    // #9752: purge sessions whose installing table is unresolvable. The
    // flag is set by re-resolve terminal observations (cold); the walk is
    // paced like the sweep above (never whole-table in one pass) and
    // restarts on generation change inside `step`.
    if crate::afxdp::session_glue::take_install_table_purge_flag(worker_id) {
        install_table_purge.arm(validation_fib_generation);
    }
    {
        let mut evicted_keys: Vec<crate::session::SessionKey> = Vec::new();
        let purged = install_table_purge.step(
            &mut sessions,
            session_map,
            conntrack_v4_fd,
            conntrack_v6_fd,
            &shared_sessions,
            &shared_nat_sessions,
            &shared_forward_wire_sessions,
            &shared_owner_rg_indexes,
            &peer_worker_commands,
            &forwarding,
            &shared_runtime,
            validation_fib_generation,
            loop_now_ns,
            worker_id,
            &mut evicted_keys,
        );
        if purged > 0 {
            crate::afxdp::worker::invalidate_flow_cache_slots_for_keys(bindings, &evicted_keys);
            debug_log!(
                "INSTALL_TABLE_PURGE: worker={} purged={}",
                worker_id,
                purged,
            );
        }
    }
    // #9856: defer while a CommandExport window is open — the export
    // slice owns this pass's drain/emit budget, and the short-circuit
    // leaves the latch armed so the resync runs once it completes.
    // #18780 (review cycle 3): an export the stream refused defers its owed
    // retry by `LOSS_RESYNC_RETRY_INTERVAL_NS` (`loss_resync_ready`), so a
    // stalled consumer is probed at a bounded rate rather than every loop
    // iteration; the latch stays armed meanwhile.
    // #19026 (R13 F2): while the ring's head Close is marked blocked on its
    // tuple permit the drain-first below cannot complete, so the latch is left
    // armed instead of consumed. Both gates only DEFER: neither consumes the
    // latch, and `take_delta_loss` (which does) stays last.
    // #19063 (R21 F1 on 28b7bf2ebf): the blocked-head gate is DEFENSIVE ONLY.
    // In the worker loop it never sees the bit set: every `false` return of
    // `run_session_housekeeping` ends in `ClosePermitBarrier::clear`, which
    // resets it, and a held tick `continue`s before this slice runs. So a
    // Close that RX queued behind a held permit is met by the drain-first
    // below, which fails and re-arms the resync, keeping its #18780 resume
    // slot (`rearm_loss_resync_after_blocked_drain`).
    if worker_export_is_none
        && sessions.loss_resync_ready(loop_now_ns)
        && !super::close_barrier::front_close_still_blocked(sessions)
        && sessions.take_delta_loss()
    {
        // #2442 loss-of-sync resync. If `push_delta` dropped any delta
        // since the last drain, the in-worker session-delta ring
        // overflowed and the downstream session-sync consumer missed
        // HA-relevant open/close events — its view may have silently
        // diverged from the table truth. Re-emit an open delta for every
        // owned forward session so the peer re-derives a complete snapshot.
        //
        // Drain the existing backlog so the ring starts empty.
        let mut deferred_delta_cleanup = false;
        if !crate::afxdp::worker::loop_body::housekeeping::drain_and_flush_all_impl(
            sessions,
            bindings,
            binding_lookup,
            shared_recycles,
            shared_runtime,
            shared_sessions,
            shared_owner_rg_indexes,
            &mut deferred_delta_cleanup,
            worker_lossless_wedged,
            flush_deltas,
        ) {
            // #19063 (R21 F1): a blocked drain loses no delta, so this is not
            // a fresh loss episode; the owed retry keeps its resume slot and
            // its zero-wait probe (see the gate comment above).
            sessions.rearm_loss_resync_after_blocked_drain();
            return true;
        }
        // (#18780: `begin_loss_resync_export` inside starts the refusal flag
        // clean for this export.)
        let (refused, pushed_any) =
            chunked_drain_as_you_export!(sessions.all_owner_rg_ids(), deferred_delta_cleanup);
        if refused {
            let next_probe_ns = loop_now_ns.saturating_add(LOSS_RESYNC_RETRY_INTERVAL_NS);
            sessions.defer_loss_resync_until(next_probe_ns);
            sessions.defer_incremental_lossless_until(next_probe_ns);
            sessions.arm_loss_resync_probe_horizon(
                loop_now_ns.saturating_add(LOSS_RESYNC_PROBE_HORIZON_NS),
            );
        } else if pushed_any && !deferred_delta_cleanup {
            sessions.clear_loss_resync_probe_horizon();
        }
        if deferred_delta_cleanup {
            sessions.set_delta_loss();
            return true;
        }
        // #8593: that claim was TRUE OF ONE RING AND FALSE OF THE OTHER,
        // and #5290 widened its scope without re-checking it. An earlier
        // revision read: "The export drained to empty without overflowing,
        // so any latch set during this resync was a genuinely-new local
        // drop, not the export re-flooding itself."
        //
        // `chunked_drain_as_you_export!` does keep the SessionTable ring
        // (`sessions.push_delta`) under its cap — that half is right. But
        // every chunk is then flushed through `flush_session_deltas` into
        // the PER-BINDING RPC-fallback buffer, which the chunking does not
        // drain and which the Go side polls on the ~5 s
        // `DrainSessionDeltas` cadence. #5290 later made THAT buffer's
        // overflow arm this same latch, so the export re-armed the trigger
        // that produced it.
        //
        // Measured on `loss:xpf-userspace-fw0`: 125,780 session creates
        // produced 25.26M deltas of which 23.29M (92%) were dropped, and
        // with the generator stopped and `active_flow_count = 0` the helper
        // kept generating ~149k deltas/s for ~90 s, ending only as the
        // owned sessions aged out. 32.68M dropped session-CREATE deltas
        // against 52k dropped closes, from 32,768 real creates — the
        // signature of re-exported opens, not of traffic.
        //
        // The export's own deltas now carry `SessionDelta::bulk_resync`
        // (set by their sole producer, `emit_open_delta_with_origin`), and
        // `flush_session_deltas` routes those to
        // `push_session_delta_bulk_export`, which counts a drop but does not
        // arm. The marker is on the DELTA rather than passed at this call
        // site on purpose: a future drain site that passed the flag wrongly
        // would SUPPRESS a genuine arm, silently, and here it does not
        // choose. So the claim above is true again, and for both rings: any
        // latch set from here on is a genuinely-new incremental drop — or,
        // since #18780, this export's own bulk push timing out on a CONNECTED
        // stream (`owe_resync_after_refused_export`). That re-arm is
        // deliberate and rate-bounded: the owed retry waits
        // `LOSS_RESYNC_RETRY_INTERVAL_NS`, then probes with one zero-wait push
        // and resumes at the refused row, and a disconnected stream never
        // re-arms (#14646).
    }
    false
}
