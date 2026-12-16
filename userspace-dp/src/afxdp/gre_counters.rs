//! Per-forwarding-state GRE decap refusal counters and thread-local probe scratch
//! (split from `gre.rs` for modularity; #10865, #15095, #15249, #16028, #20314).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// Per-forwarding-state GRE decap refusal counters.
///
/// Kept on `ForwardingState` (rather than process-wide atomics) so concurrent
/// tests and independent forwarding snapshots never cross-contaminate counts.
#[derive(Clone, Debug, Default)]
pub(in crate::afxdp) struct GreDecapCounters {
    unsupported_version_refusals: Arc<AtomicU64>,
    /// #10865: PT/nibble mismatch refusals offered to a configured GRE endpoint.
    pt_nibble_mismatch_refusals: Arc<AtomicU64>,
    /// #15095/#20314: complete outer-fragmented GRE datagrams that reassembled
    /// but whose decap then refused. Counted once per completed datagram;
    /// pre-reassembly QinQ/head refusals and sequence drops are excluded.
    reassembled_decap_refusals: Arc<AtomicU64>,
    /// #15249: decap candidates matching tuple/key/transport-VRF whose ingress
    /// matched no live member of the selected transport route row.
    transport_egress_refusals: Arc<AtomicU64>,
    /// #20314: pre-reassembly unresolved-QinQ fragment refusals.
    pre_reassembly_qinq_refusals: Arc<AtomicU64>,
    /// #20314: pre-reassembly head-admission refusals.
    pre_reassembly_head_refusals: Arc<AtomicU64>,
}

std::thread_local! {
    /// #16028: ONE scratch store per worker thread, reused by every
    /// head-admission probe to avoid per-packet `Arc<AtomicU64>` allocation.
    static GRE_PROBE_SCRATCH: GreDecapCounters = GreDecapCounters::default();
}

impl GreDecapCounters {
    /// #16028: run a head-admission probe against the thread-local throwaway
    /// counter store so a refused head charges no production counter.
    pub(in crate::afxdp) fn with_scratch<R>(f: impl FnOnce(&GreDecapCounters) -> R) -> R {
        GRE_PROBE_SCRATCH.with(|scratch| f(scratch))
    }

    pub(in crate::afxdp) fn note_unsupported_version_refusal(&self) {
        self.unsupported_version_refusals
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(in crate::afxdp) fn unsupported_version_refusals(&self) -> u64 {
        self.unsupported_version_refusals.load(Ordering::Relaxed)
    }

    pub(in crate::afxdp) fn note_pt_nibble_mismatch_refusal(&self) {
        self.pt_nibble_mismatch_refusals
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(in crate::afxdp) fn pt_nibble_mismatch_refusals(&self) -> u64 {
        self.pt_nibble_mismatch_refusals.load(Ordering::Relaxed)
    }

    /// #15095/#20314: account one completed reassembled-but-decap-refused datagram.
    pub(in crate::afxdp) fn note_reassembled_decap_refusal(&self) {
        self.reassembled_decap_refusals
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(in crate::afxdp) fn reassembled_decap_refusals(&self) -> u64 {
        self.reassembled_decap_refusals.load(Ordering::Relaxed)
    }

    /// #15249: account one transport-egress binding refusal.
    pub(in crate::afxdp) fn note_transport_egress_refusal(&self) {
        self.transport_egress_refusals
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(in crate::afxdp) fn transport_egress_refusals(&self) -> u64 {
        self.transport_egress_refusals.load(Ordering::Relaxed)
    }

    /// #20314: pre-reassembly QinQ refusal (separate from completed-datagram contract).
    pub(in crate::afxdp) fn note_pre_reassembly_qinq_refusal(&self) {
        self.pre_reassembly_qinq_refusals
            .fetch_add(1, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(in crate::afxdp) fn pre_reassembly_qinq_refusals(&self) -> u64 {
        self.pre_reassembly_qinq_refusals.load(Ordering::Relaxed)
    }

    /// #20314: pre-reassembly head-admission refusal (separate from completed-datagram contract).
    pub(in crate::afxdp) fn note_pre_reassembly_head_refusal(&self) {
        self.pre_reassembly_head_refusals
            .fetch_add(1, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(in crate::afxdp) fn pre_reassembly_head_refusals(&self) -> u64 {
        self.pre_reassembly_head_refusals.load(Ordering::Relaxed)
    }
}
