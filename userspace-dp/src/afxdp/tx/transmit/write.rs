// #1354 / #19855: Canonical TX descriptor publication primitive.
//
// All six TX submit sites (backup local, backup prepared, exact local,
// exact local flow-fair, exact prepared, exact prepared flow-fair) share
// one `ProfileStage::CosTx` publication boundary:
//
//   1. `start_cos_tx_span` (`ProfileStage::CosTx`)
//   2. `reserve_insert_commit` (reserve XSK TX slots, insert descriptors,
//      commit writer, drop writer)
//   3. `sample_submit_ns` (post-commit `monotonic_nanos()` per #812)
//   4. `stamp_accepted_submits` (stamp submit-timestamp sidecar for the
//      accepted prefix `[..inserted]` only; rejected tail stays unstamped)
//   5. `record_commit` (record descriptors-per-commit sample per #16242)
//   6. `end_cos_tx_span` (`ProfileStage::CosTx`, packets = `inserted`)
//   7. `capture_submitted` (armed-only TX capture, strictly outside `CosTx`)
//
// Compile-time ZST marker types (`LocalPublish`, `PreparedPublish`,
// `ExactLocalPublish`, `ExactPreparedPublish`) monomorphize each call site
// to its single scratch buffer and capture tap with zero runtime enum
// dispatch and zero dead-arm I-cache footprint.

use core::marker::PhantomData;

use crate::afxdp::neighbor::monotonic_nanos;
use crate::afxdp::stage_profile::{
    BindingStageSpan, ProfileStage, end_binding_stage_span, start_binding_stage_span,
};
use crate::afxdp::worker::BindingWorker;
use crate::xsk_ffi::xdp::XdpDesc;

/// Compile-time scratch/capture selector for [`publish_tx_scratch_batch`].
pub(in crate::afxdp) trait TxPublishKind {
    fn reserve_insert_commit(binding: &mut BindingWorker) -> u32;
    fn stamp_accepted_submits(binding: &mut BindingWorker, inserted: u32, ts_submit: u64);
    fn capture_submitted(binding: &mut BindingWorker, inserted: u32, ts_submit: u64);
}

#[derive(Clone, Copy, Debug)]
pub(in crate::afxdp) struct LocalPublish;

#[derive(Clone, Copy, Debug)]
pub(in crate::afxdp) struct PreparedPublish;

#[derive(Clone, Copy, Debug)]
pub(in crate::afxdp) struct ExactLocalPublish;

#[derive(Clone, Copy, Debug)]
pub(in crate::afxdp) struct ExactPreparedPublish;

impl TxPublishKind for LocalPublish {
    #[inline(always)]
    fn reserve_insert_commit(binding: &mut BindingWorker) -> u32 {
        let mut writer = binding
            .xsk
            .tx
            .transmit(binding.scratch.scratch_local_tx.len() as u32);
        let n = writer.insert(binding.scratch.scratch_local_tx.iter().map(
            |(offset, req)| XdpDesc {
                addr: *offset,
                len: req.bytes.len() as u32,
                options: 0,
            },
        ));
        writer.commit();
        drop(writer);
        n
    }

    #[inline(always)]
    fn stamp_accepted_submits(binding: &mut BindingWorker, inserted: u32, ts_submit: u64) {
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
    }

    #[inline(always)]
    fn capture_submitted(binding: &mut BindingWorker, inserted: u32, ts_submit: u64) {
        crate::afxdp::capture::capture_tx_local_batch(binding, inserted, ts_submit);
    }
}

impl TxPublishKind for PreparedPublish {
    #[inline(always)]
    fn reserve_insert_commit(binding: &mut BindingWorker) -> u32 {
        let mut writer = binding
            .xsk
            .tx
            .transmit(binding.scratch.scratch_prepared_tx.len() as u32);
        let n = writer.insert(binding.scratch.scratch_prepared_tx.iter().map(|req| {
            XdpDesc {
                addr: req.offset,
                len: req.len,
                options: 0,
            }
        }));
        writer.commit();
        drop(writer);
        n
    }

    #[inline(always)]
    fn stamp_accepted_submits(binding: &mut BindingWorker, inserted: u32, ts_submit: u64) {
        binding
            .tx_pipeline
            .in_flight_prepared_recycles
            .stamp_submits(
                binding
                    .scratch
                    .scratch_prepared_tx
                    .iter()
                    .take(inserted as usize)
                    .map(|req| req.offset),
                ts_submit,
            );
    }

    #[inline(always)]
    fn capture_submitted(binding: &mut BindingWorker, inserted: u32, ts_submit: u64) {
        crate::afxdp::capture::capture_tx_prepared_batch(binding, inserted, ts_submit);
    }
}

impl TxPublishKind for ExactLocalPublish {
    #[inline(always)]
    fn reserve_insert_commit(binding: &mut BindingWorker) -> u32 {
        let mut writer = binding
            .xsk
            .tx
            .transmit(binding.scratch.scratch_exact_local_tx.len() as u32);
        let n = writer.insert(binding.scratch.scratch_exact_local_tx.iter().map(|req| {
            XdpDesc {
                addr: req.offset,
                len: req.len,
                options: 0,
            }
        }));
        writer.commit();
        drop(writer);
        n
    }

    #[inline(always)]
    fn stamp_accepted_submits(binding: &mut BindingWorker, inserted: u32, ts_submit: u64) {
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
    }

    #[inline(always)]
    fn capture_submitted(binding: &mut BindingWorker, inserted: u32, ts_submit: u64) {
        crate::afxdp::capture::capture_tx_exact_local_batch(binding, inserted, ts_submit);
    }
}

impl TxPublishKind for ExactPreparedPublish {
    #[inline(always)]
    fn reserve_insert_commit(binding: &mut BindingWorker) -> u32 {
        let mut writer = binding
            .xsk
            .tx
            .transmit(binding.scratch.scratch_exact_prepared_tx.len() as u32);
        let n = writer.insert(
            binding
                .scratch
                .scratch_exact_prepared_tx
                .iter()
                .map(|req| XdpDesc {
                    addr: req.offset,
                    len: req.len,
                    options: 0,
                }),
        );
        writer.commit();
        drop(writer);
        n
    }

    #[inline(always)]
    fn stamp_accepted_submits(binding: &mut BindingWorker, inserted: u32, ts_submit: u64) {
        binding
            .tx_pipeline
            .in_flight_prepared_recycles
            .stamp_submits(
                binding
                    .scratch
                    .scratch_exact_prepared_tx
                    .iter()
                    .take(inserted as usize)
                    .map(|req| req.offset),
                ts_submit,
            );
    }

    #[inline(always)]
    fn capture_submitted(binding: &mut BindingWorker, inserted: u32, ts_submit: u64) {
        crate::afxdp::capture::capture_tx_exact_prepared_batch(binding, inserted, ts_submit);
    }
}

/// Trait abstracting the seven ordered publication operations so both
/// production bindings and bounded instrumentation tests drive the exact
/// same control flow in [`publish_tx_batch`].
pub(in crate::afxdp) trait TxPublishBackend {
    type Span;

    fn start_cos_tx_span(&mut self, now_ns: u64) -> Self::Span;
    fn reserve_insert_commit(&mut self) -> u32;
    fn sample_submit_ns(&mut self) -> u64;
    fn stamp_accepted_submits(&mut self, inserted: u32, ts_submit: u64);
    fn record_commit(&mut self, inserted: u32);
    fn end_cos_tx_span(&mut self, span: Self::Span, inserted: u32);
    fn capture_submitted(&mut self, inserted: u32, ts_submit: u64);
}

/// Execute the canonical TX publication sequence against `backend`.
/// Returns the number of descriptors inserted and committed to the TX ring.
#[inline(always)]
pub(in crate::afxdp) fn publish_tx_batch<B: TxPublishBackend>(
    backend: &mut B,
    now_ns: u64,
) -> u32 {
    let span = backend.start_cos_tx_span(now_ns);
    let inserted = backend.reserve_insert_commit();
    let ts_submit = backend.sample_submit_ns();
    backend.stamp_accepted_submits(inserted, ts_submit);
    backend.record_commit(inserted);
    backend.end_cos_tx_span(span, inserted);
    backend.capture_submitted(inserted, ts_submit);
    inserted
}

struct BindingTxPublish<'a, K: TxPublishKind> {
    binding: &'a mut BindingWorker,
    _kind: PhantomData<K>,
}

impl<K: TxPublishKind> TxPublishBackend for BindingTxPublish<'_, K> {
    type Span = Option<BindingStageSpan>;

    #[inline(always)]
    fn start_cos_tx_span(&mut self, now_ns: u64) -> Self::Span {
        start_binding_stage_span(self.binding, ProfileStage::CosTx, now_ns)
    }

    #[inline(always)]
    fn reserve_insert_commit(&mut self) -> u32 {
        K::reserve_insert_commit(self.binding)
    }

    #[inline(always)]
    fn sample_submit_ns(&mut self) -> u64 {
        monotonic_nanos()
    }

    #[inline(always)]
    fn stamp_accepted_submits(&mut self, inserted: u32, ts_submit: u64) {
        K::stamp_accepted_submits(self.binding, inserted, ts_submit);
    }

    #[inline(always)]
    fn record_commit(&mut self, inserted: u32) {
        crate::afxdp::tx::record_tx_commit(self.binding, inserted);
    }

    #[inline(always)]
    fn end_cos_tx_span(&mut self, span: Self::Span, inserted: u32) {
        end_binding_stage_span(self.binding, ProfileStage::CosTx, span, inserted as u64);
    }

    #[inline(always)]
    fn capture_submitted(&mut self, inserted: u32, ts_submit: u64) {
        K::capture_submitted(self.binding, inserted, ts_submit);
    }
}

/// Publish one staged scratch buffer on `binding` using the single canonical
/// `ProfileStage::CosTx` publication boundary, monomorphized per scratch kind
/// (#19855).
#[inline(always)]
pub(in crate::afxdp) fn publish_tx_scratch_batch<K: TxPublishKind>(
    binding: &mut BindingWorker,
    now_ns: u64,
) -> u32 {
    let mut backend = BindingTxPublish::<K> {
        binding,
        _kind: PhantomData,
    };
    publish_tx_batch(&mut backend, now_ns)
}

#[inline(always)]
pub(super) fn reserve_and_write_descriptors(binding: &mut BindingWorker, now_ns: u64) -> u32 {
    publish_tx_scratch_batch::<PreparedPublish>(binding, now_ns)
}
