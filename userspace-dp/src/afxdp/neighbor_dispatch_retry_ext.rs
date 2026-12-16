//! Extended deferred neighbor-retry dispatch helpers (#19972 MPLS imposition,
//! #20159 IRB/BVI bridging). Extracted as a sibling submodule of
//! `neighbor_dispatch.rs` to keep `neighbor_dispatch.rs` concise.

use super::*;

/// #19972: deferred neighbor retry for a labelled route. Label stack imposition
/// grows L2 headroom and rewrites EtherType to 0x8847, so in-place UMEM rewrite
/// is invalid; build through the generic labelled builder into `pending_tx_local`.
/// Returns `true` when the labelled frame was enqueued on `target_idx`.
#[expect(
    clippy::too_many_arguments,
    reason = "#19972: mirrors retry_pending_neigh dispatch tail context"
)]
pub(super) fn dispatch_retry_mpls_labelled(
    left: &mut [BindingWorker],
    binding_index: usize,
    binding: &mut BindingWorker,
    right: &mut [BindingWorker],
    target_idx: usize,
    forwarding: &ForwardingState,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    source_frame: &[u8],
    pkt: &PendingNeighPacket,
    decision: &SessionDecision,
    cos_queue_id: Option<u8>,
    dscp_rewrite: Option<u8>,
    expected_ports: Option<(u16, u16)>,
    retry_overlap_admissions: &mut Option<Box<crate::fragment_overlap::OverlapAdmissionTokens>>,
    counters: &mut BatchCounters,
    recent_exceptions: &Arc<Mutex<ExceptionEventRing>>,
    dbg: &mut DebugPollCounters,
) -> bool {
    #[cfg(not(any(test, feature = "debug-log")))]
    let _ = dbg;
    let Some((built_bytes, _)) =
        crate::afxdp::frame::build_forwarded_frame_from_frame_with_options(
            source_frame,
            pkt.meta,
            decision,
            forwarding,
            ForwardFrameBuildOptions {
                apply_nat_on_fabric: false,
                expected_ports,
                dscp_rewrite,
                allow_sub1280_outer_frag: false,
            },
            Some(dynamic_neighbors),
        )
    else {
        counters.record_forward_build_failure();
        record_exception(
            recent_exceptions,
            &binding.identity(),
            "forward_build_failed",
            pkt.meta.pkt_len as u32,
            Some(pkt.meta),
            None,
            forwarding,
        );
        binding.tx_pipeline.pending_fill_frames.push_back(pkt.addr);
        return false;
    };
    let mut enqueued = false;
    if let Some(target) = binding_by_index_mut(left, binding_index, binding, right, target_idx) {
        #[cfg(any(test, feature = "debug-log"))]
        let len = built_bytes.len();
        target.tx_pipeline.pending_tx_local.push_back(TxRequest {
            bytes: built_bytes,
            expected_ports: None,
            expected_addr_family: pkt.meta.addr_family,
            expected_protocol: pkt.meta.protocol,
            flow_key: pkt.flow_key.clone(),
            egress_ifindex: decision.resolution.egress_ifindex,
            cos_queue_id,
            dscp_rewrite: None,
            mirror_clone: false,
            overlap_admissions: retry_overlap_admissions.take(),
            enqueue_ns: 0,
        });
        bound_pending_tx_local(target);
        target.tx_counters.pending_copy_tx_packets += 1;
        dbg_count! {
            dbg.enqueue_ok += 1;
            dbg.enqueue_copy += 1;
            dbg.tx_bytes_total += len as u64;
            dbg.tx_max_frame = dbg.tx_max_frame.max(len as u32);
        }
        counters.touched = true;
        enqueued = true;
    } else {
        crate::afxdp::cos::redirect_pool::recycle(built_bytes);
    }
    binding.tx_pipeline.pending_fill_frames.push_back(pkt.addr);
    enqueued
}

/// #20159: L3 -> IRB/BVI egress bridging on deferred neighbor replay.
/// Mirrors `tx/dispatch/mod.rs` before generic `target_index` lookup so
/// virtual `irb.<unit>` egress bridges onto its member port(s) instead of
/// dropping as `missing_egress_binding`. `dispatch_l3_to_bvi_forward`
/// unconditionally recycles `pkt.addr`.
#[expect(
    clippy::too_many_arguments,
    reason = "#20159: bridges retry_pending_neigh state into dispatch_l3_to_bvi_forward"
)]
pub(super) fn dispatch_retry_bvi(
    left: &mut [BindingWorker],
    binding: &mut BindingWorker,
    right: &mut [BindingWorker],
    ingress_umem: &UmemAreaHandle,
    ingress_queue: u32,
    pkt: PendingNeighPacket,
    decision: SessionDecision,
    cos_queue_id: Option<u8>,
    dscp_rewrite: Option<u8>,
    expected_ports: Option<(u16, u16)>,
    retry_overlap_admissions: &mut Option<Box<crate::fragment_overlap::OverlapAdmissionTokens>>,
    now_ns: u64,
    forwarding: &ForwardingState,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    counters: &mut BatchCounters,
    recent_exceptions: &Arc<Mutex<ExceptionEventRing>>,
) {
    let ingress_ident = binding.identity();
    let mut bvi_request = PendingForwardRequest {
        target_ifindex: decision.resolution.egress_ifindex,
        target_binding_index: None,
        ingress_queue_id: ingress_queue,
        desc: pkt.desc,
        frame: PendingForwardFrame::Live,
        meta: pkt.meta.into(),
        decision,
        apply_nat_on_fabric: false,
        expected_ports,
        flow_key: pkt.flow_key,
        nat64_reverse: None,
        overlap_admissions: None,
        cos_queue_id,
        dscp_rewrite,
        cos_tx_selection_resolved: true,
    };
    let enqueued = crate::afxdp::poll_descriptor::l2_bridge::dispatch_l3_to_bvi_forward(
        left,
        binding,
        right,
        ingress_umem,
        &mut bvi_request,
        pkt.addr,
        now_ns,
        forwarding,
        &ingress_ident,
        recent_exceptions,
        Some(dynamic_neighbors),
    );
    if enqueued {
        if let Some(mut admissions) = retry_overlap_admissions.take() {
            admissions.commit();
        }
        counters.touched = true;
    }
}
