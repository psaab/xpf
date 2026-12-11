// #1354 phase split: FINALISE — apply post-commit accounting and
// recovery. On `inserted == 0` (ring full): bump the ring-full
// telemetry, kick TX, push the entire staged scratch back to the
// front of `pending`, and return Retry. On success: bump
// `outstanding_tx`, walk the staged scratch counting sent bytes/
// packets, call `remember_prepared_recycle` for entries the kernel
// accepted, push the un-accepted tail back to `pending` front in the
// right order, and kick TX.

use std::collections::VecDeque;

use crate::afxdp::types::PreparedTxRequest;
use crate::afxdp::worker::BindingWorker;

use super::super::rings::{maybe_wake_tx, maybe_wake_tx_or_defer};
use super::{remember_prepared_recycle, TxError, TxRetryReason};

#[inline]
pub(super) fn finalise_prepared(
    binding: &mut BindingWorker,
    pending: &mut VecDeque<PreparedTxRequest>,
    now_ns: u64,
    inserted: u32,
) -> Result<(u64, u64), TxError> {
    if inserted == 0 {
        binding.telemetry.dbg_tx_ring_full += 1;
        maybe_wake_tx(binding, true, now_ns);
        while let Some(req) = binding.scratch.scratch_prepared_tx.pop() {
            pending.push_front(req);
        }
        // #15786: validation-phase drops were already recycled +
        // counted in `record_prepared_drop`; the caller's Retry arm
        // unwinds their pop snapshots before restoring `pending`.
        return Err(TxError::Retry(TxRetryReason::PreparedTxRingInsertFailed));
    }
    binding.telemetry.dbg_tx_ring_submitted += inserted as u64;
    if binding.tx_pipeline.outstanding_tx == 0 {
        binding.timers.last_tx_completion_ns = now_ns;
    }
    binding.tx_pipeline.outstanding_tx =
        binding.tx_pipeline.outstanding_tx.saturating_add(inserted);

    let mut sent_packets = 0u64;
    let mut sent_bytes = 0u64;
    // #4971: reverse-pop the staged scratch instead of collecting the
    // un-inserted tail into a fresh `Vec` per drain pass. After each
    // `pop()` the scratch's new `len()` equals the popped item's index,
    // so the sent-prefix / retry-tail split needs no side buffer.
    // Pushing the tail with `push_front` in this reverse order restores
    // the ORIGINAL front-to-back FIFO at the head of `pending` —
    // identical ordering to the prior `retry_tail` + `.rev()`, now
    // allocation-free.
    //
    // #15786: `scratch_prepared_tx_orig_idx[idx]` (read after the pop;
    // the new `len()` equals the popped item's index) is the committed
    // entry's ORIGINAL position — pushed into
    // `scratch_prepared_committed_orig_idx` so the CoS submit path
    // charges accounting by identity, not by a prefix shifted by an
    // interior validation drop.
    while let Some(mut req) = binding.scratch.scratch_prepared_tx.pop() {
        let idx = binding.scratch.scratch_prepared_tx.len();
        if idx < inserted as usize {
            if let Some(mut admissions) = req.overlap_admissions.take() {
                admissions.commit();
            }
            remember_prepared_recycle(
                &mut binding.tx_pipeline.in_flight_prepared_recycles,
                &mut binding.tx_pipeline.in_flight_untracked_tx,
                &req,
            );
            binding
                .scratch
                .scratch_prepared_committed_orig_idx
                .push(binding.scratch.scratch_prepared_tx_orig_idx[idx]);
            sent_packets += 1;
            sent_bytes += req.len as u64;
        } else {
            pending.push_front(req);
        }
    }

    // Prepared cross-binding forwards need the same TX kick (coalesced to a
    // single wake at drain_pending_tx exit when deferred).
    maybe_wake_tx_or_defer(binding, now_ns);
    Ok((sent_packets, sent_bytes))
}
