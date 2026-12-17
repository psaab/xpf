//! Observability helpers for `poll_descriptor` (`#19586`).
//!
//! Keeps capture, stage-trace, and cycle-profiler scaffolding out of the
//! `[REFACTOR]`-tier `poll_descriptor/mod.rs` hot loop while maintaining a
//! single relaxed cache-line-0 byte load (`any_armed_mask()`) and zero
//! `Arc::clone` / stack-accumulator initialization when disarmed.

use crate::afxdp::capture::{CAP_DIR_RX, CAP_DIR_TUNNEL_IN, LINKTYPE_ETHERNET, LINKTYPE_RAW};
use crate::afxdp::flow_cache::FlowCache;
use crate::afxdp::stage_profile::{
    BatchStageAccumulator, OBS_BIT_CAPTURE, OBS_BIT_PROFILE, OBS_BIT_TRACE, ObservabilityHub,
    ProfileStage,
};
use crate::afxdp::trace::{PacketTraceBuilder, TraceDropReason, TraceStageKind, TraceStageOutcome};
use crate::afxdp::types::{ForwardingState, SessionFlow, UserspaceDpMeta};
use crate::afxdp::worker::BindingWorker;
use crate::session::{SessionDecision, SessionTable};

/// Bounded terminal outcome reported by `stage_flow_cache_hit` when tracing is
/// armed so `trace_flow_cache_hit_cold` records what actually happened to the
/// packet instead of re-reading a static cached forwarding entry (#19685).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum FlowCacheTraceOutcome {
    #[default]
    Unknown,
    Forwarded,
    TtlExceededReply,
    TtlExceededDrop,
    OutputFilterDrop,
    OutputPolicerDrop,
    PolicyDeny,
    PolicyReject,
    DiscardRoute,
    MartianDrop,
    IpsecFenceDrop,
}

/// Borrowed per-RX-batch observability state.
///
/// When `obs` is `None` or `mask == 0`, every method collapses to a single
/// predicted-not-taken branch with zero `Arc` refcount traffic, zero heap
/// allocations, and <= 32 bytes on the poll-loop stack (`BatchStageAccumulator`
/// is boxed inside `#[cold] begin_profile_batch_cold` only when profiling is
/// armed).
pub(in crate::afxdp) struct PollBatchObs<'a> {
    obs: Option<&'a ObservabilityHub>,
    prof: Option<Box<BatchStageAccumulator>>,
    now_ns: u64,
    worker_id: u32,
    mask: u8,
}

const _: () = assert!(
    core::mem::size_of::<Option<Box<PacketTraceBuilder>>>() == core::mem::size_of::<usize>()
);
const _: () = assert!(core::mem::size_of::<PollBatchObs<'_>>() <= 32);

impl<'a> PollBatchObs<'a> {
    #[inline]
    pub(in crate::afxdp) fn begin(
        obs: Option<&'a ObservabilityHub>,
        binding: &mut BindingWorker,
        worker_id: u32,
        now_ns: u64,
    ) -> Self {
        let mask = obs.map_or(0, ObservabilityHub::any_armed_mask);
        let prof = if (mask & OBS_BIT_PROFILE) != 0 {
            begin_profile_batch_cold(obs, &mut binding.telemetry.profile_batch_seq, now_ns)
        } else {
            None
        };
        Self {
            obs,
            prof,
            now_ns,
            worker_id,
            mask,
        }
    }

    #[inline]
    pub(super) fn start_stage(&self) -> u64 {
        match self.prof.as_deref() {
            Some(p) => p.start_span(),
            None => 0,
        }
    }

    #[inline]
    pub(super) fn end_stage(&mut self, stage: ProfileStage, start_tick: u64, packets: u64) {
        if let Some(p) = self.prof.as_deref_mut() {
            p.end_span(stage, start_tick, packets);
        }
    }

    #[inline]
    pub(super) fn profile_acc_mut(&mut self) -> Option<&mut BatchStageAccumulator> {
        self.prof.as_deref_mut()
    }

    #[inline]
    pub(super) fn capture_rx(&self, ifindex: i32, queue_id: u32, raw_frame: &[u8]) {
        if (self.mask & OBS_BIT_CAPTURE) != 0
            && let Some(obs) = self.obs
        {
            capture_rx_cold(
                obs,
                self.worker_id,
                ifindex,
                queue_id,
                raw_frame,
                self.now_ns,
            );
        }
    }

    #[inline]
    pub(super) fn capture_tunnel_in(
        &self,
        ifindex: i32,
        queue_id: u32,
        packet_frame: &[u8],
        l3_offset: u16,
    ) {
        if (self.mask & OBS_BIT_CAPTURE) != 0
            && let Some(obs) = self.obs
        {
            capture_tunnel_in_cold(
                obs,
                self.worker_id,
                ifindex,
                queue_id,
                packet_frame,
                l3_offset,
                self.now_ns,
            );
        }
    }

    /// #19812: armed-only IRB/BVI L2->L3 ingress tap using the batch-cached
    /// `self.mask & OBS_BIT_CAPTURE` check (zero extra loads when disarmed).
    #[inline]
    pub(super) fn capture_bvi_in(&self, irb_ifindex: i32, queue_id: u32, eth_frame: &[u8]) {
        if (self.mask & OBS_BIT_CAPTURE) != 0 {
            crate::afxdp::capture::capture_bvi_in(
                self.obs,
                self.worker_id,
                queue_id,
                irb_ifindex,
                eth_frame,
                self.now_ns,
            );
        }
    }

    #[inline]
    pub(super) fn capture_armed(&self) -> bool {
        (self.mask & OBS_BIT_CAPTURE) != 0
    }

    /// #19812: armed-only IRB/BVI L3->L2 egress tap using the batch-cached
    /// `self.mask & OBS_BIT_CAPTURE` check (zero extra loads when disarmed).
    #[inline]
    pub(super) fn capture_bvi_out(&self, irb_ifindex: i32, queue_id: u32, eth_frame: &[u8]) {
        if (self.mask & OBS_BIT_CAPTURE) != 0 {
            crate::afxdp::capture::capture_bvi_out(
                self.obs,
                self.worker_id,
                queue_id,
                irb_ifindex,
                eth_frame,
                self.now_ns,
            );
        }
    }

    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub(super) fn start_trace(
        &self,
        ingress_ifindex: i32,
        physical_ingress_ifindex: i32,
        ingress_queue: u32,
        meta: UserspaceDpMeta,
        forwarding: &ForwardingState,
        ingress_zone_override: Option<u32>,
        flow: Option<&SessionFlow>,
        was_decapped: bool,
    ) -> Option<Box<PacketTraceBuilder>> {
        if (self.mask & OBS_BIT_TRACE) == 0 {
            return None;
        }
        let obs = self.obs?;
        start_trace_cold(
            obs,
            self.now_ns,
            self.worker_id,
            ingress_ifindex,
            physical_ingress_ifindex,
            ingress_queue,
            meta,
            forwarding,
            ingress_zone_override,
            flow,
            was_decapped,
        )
    }

    #[inline]
    pub(super) fn trace_screen_drop(&self, pkt_trace: &mut Option<Box<PacketTraceBuilder>>) {
        if let (Some(t), Some(obs)) = (pkt_trace.take(), self.obs) {
            trace_screen_drop_cold(obs, t, self.now_ns);
        }
    }

    #[inline]
    pub(super) fn trace_screen_pass(pkt_trace: &mut Option<Box<PacketTraceBuilder>>) {
        if let Some(t) = pkt_trace.as_deref_mut() {
            trace_screen_pass_cold(t);
        }
    }

    #[inline]
    pub(super) fn trace_input_filter_pass(pkt_trace: &mut Option<Box<PacketTraceBuilder>>) {
        if let Some(t) = pkt_trace.as_deref_mut() {
            trace_input_filter_pass_cold(t);
        }
    }

    #[inline]
    pub(super) fn trace_input_filter_drop(
        &self,
        pkt_trace: &mut Option<Box<PacketTraceBuilder>>,
        action: crate::filter::FilterAction,
        session_hit_id: Option<u64>,
    ) {
        if let (Some(t), Some(obs)) = (pkt_trace.take(), self.obs) {
            trace_input_filter_drop_cold(obs, t, action, session_hit_id, self.now_ns);
        }
    }

    #[inline]
    pub(super) fn trace_martian_drop(&self, pkt_trace: &mut Option<Box<PacketTraceBuilder>>) {
        self.trace_drop(pkt_trace, TraceDropReason::MartianDrop);
    }

    /// #20053: commit an armed packet trace with an explicit drop reason on
    /// post-start terminal exits (host-inbound deny, junos-host policy, NAT
    /// allocation failure, fragment drop, etc.). No-op if already committed.
    #[inline]
    pub(super) fn trace_drop(
        &self,
        pkt_trace: &mut Option<Box<PacketTraceBuilder>>,
        reason: TraceDropReason,
    ) {
        if let (Some(t), Some(obs)) = (pkt_trace.take(), self.obs) {
            trace_drop_cold(obs, t, reason, self.now_ns);
        }
    }

    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub(super) fn trace_flow_cache_hit(
        &self,
        pkt_trace: &mut Option<Box<PacketTraceBuilder>>,
        flow_cache: &FlowCache,
        physical_ingress_ifindex: i32,
        sessions: &SessionTable,
        logical_ingress_ifindex: i32,
        flow: Option<&SessionFlow>,
        outcome: FlowCacheTraceOutcome,
    ) {
        if let (Some(t), Some(obs)) = (pkt_trace.take(), self.obs) {
            trace_flow_cache_hit_cold(
                obs,
                t,
                flow_cache,
                physical_ingress_ifindex,
                sessions,
                logical_ingress_ifindex,
                flow,
                outcome,
                self.now_ns,
            );
        }
    }

    #[inline]
    pub(super) fn trace_decision(
        &self,
        pkt_trace: &mut Option<Box<PacketTraceBuilder>>,
        decision: &SessionDecision,
        flow: Option<&SessionFlow>,
        sessions: &SessionTable,
        session_hit: bool,
        policy_trace: Option<(TraceStageOutcome, u32, u32)>,
    ) {
        self.trace_decision_with_cos(
            pkt_trace,
            decision,
            flow,
            sessions,
            session_hit,
            policy_trace,
            0,
        );
    }

    /// #20049: slow-path terminal trace commit carrying the actual selected
    /// egress CoS queue id (instead of hardcoded 0).
    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub(super) fn trace_decision_with_cos(
        &self,
        pkt_trace: &mut Option<Box<PacketTraceBuilder>>,
        decision: &SessionDecision,
        flow: Option<&SessionFlow>,
        sessions: &SessionTable,
        session_hit: bool,
        policy_trace: Option<(TraceStageOutcome, u32, u32)>,
        cos_queue: u8,
    ) {
        if let (Some(t), Some(obs)) = (pkt_trace.take(), self.obs) {
            trace_decision_cold_inner(
                obs,
                t,
                decision,
                flow,
                sessions,
                session_hit,
                policy_trace,
                cos_queue,
                None,
                false,
                self.now_ns,
            );
        }
    }

    /// #20049: slow-path terminal drop trace commit after post-resolution gates
    /// (IPsec fence, fabric TTL expiry, overlap, output filter / CoS policer).
    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub(super) fn trace_decision_drop(
        &self,
        pkt_trace: &mut Option<Box<PacketTraceBuilder>>,
        decision: &SessionDecision,
        flow: Option<&SessionFlow>,
        sessions: &SessionTable,
        session_hit: bool,
        policy_trace: Option<(TraceStageOutcome, u32, u32)>,
        drop_reason: TraceDropReason,
    ) {
        if let (Some(t), Some(obs)) = (pkt_trace.take(), self.obs) {
            trace_decision_cold_inner(
                obs,
                t,
                decision,
                flow,
                sessions,
                session_hit,
                policy_trace,
                0,
                Some(drop_reason),
                false,
                self.now_ns,
            );
        }
    }

    /// #20049: slow-path non-drop trace commit when a `MissingNeighbor` packet
    /// is buffered in `pending_neigh` or admitted on slow-path TUN (records
    /// `TraceVerdict::SlowPath` instead of a false `Drop(MissingNeighbor)`).
    #[inline]
    pub(super) fn trace_decision_slow_path_buffered(
        &self,
        pkt_trace: &mut Option<Box<PacketTraceBuilder>>,
        decision: &SessionDecision,
        flow: Option<&SessionFlow>,
        sessions: &SessionTable,
        session_hit: bool,
        policy_trace: Option<(TraceStageOutcome, u32, u32)>,
    ) {
        if let (Some(t), Some(obs)) = (pkt_trace.take(), self.obs) {
            trace_decision_cold_inner(
                obs,
                t,
                decision,
                flow,
                sessions,
                session_hit,
                policy_trace,
                0,
                None,
                true,
                self.now_ns,
            );
        }
    }

    #[inline]
    pub(super) fn finish(self) {
        if let (Some(prof), Some(obs)) = (self.prof, self.obs) {
            finish_profile_batch_cold(obs, prof, self.worker_id);
        }
    }
}

#[cold]
#[inline(never)]
fn begin_profile_batch_cold(
    obs: Option<&ObservabilityHub>,
    batch_seq: &mut u64,
    now_ns: u64,
) -> Option<Box<BatchStageAccumulator>> {
    let obs = obs?;
    let seq = *batch_seq;
    *batch_seq = seq.wrapping_add(1);
    obs.maybe_begin_profile_batch(seq, now_ns).map(Box::new)
}

#[cold]
#[inline(never)]
fn finish_profile_batch_cold(
    obs: &ObservabilityHub,
    prof: Box<BatchStageAccumulator>,
    worker_id: u32,
) {
    obs.flush_profile_batch(*prof, worker_id);
}

#[cold]
#[inline(never)]
fn capture_rx_cold(
    obs: &ObservabilityHub,
    worker_id: u32,
    ifindex: i32,
    queue_id: u32,
    raw_frame: &[u8],
    now_ns: u64,
) {
    obs.capture_packet(
        worker_id,
        ifindex,
        queue_id,
        CAP_DIR_RX,
        LINKTYPE_ETHERNET,
        raw_frame,
        now_ns,
    );
}

#[cold]
#[inline(never)]
fn capture_tunnel_in_cold(
    obs: &ObservabilityHub,
    worker_id: u32,
    ifindex: i32,
    queue_id: u32,
    packet_frame: &[u8],
    l3_offset: u16,
    now_ns: u64,
) {
    let l3_off = (l3_offset as usize).min(packet_frame.len());
    if l3_off < packet_frame.len() {
        obs.capture_packet(
            worker_id,
            ifindex,
            queue_id,
            CAP_DIR_TUNNEL_IN,
            LINKTYPE_RAW,
            &packet_frame[l3_off..],
            now_ns,
        );
    }
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn start_trace_cold(
    obs: &ObservabilityHub,
    now_ns: u64,
    worker_id: u32,
    ingress_ifindex: i32,
    physical_ingress_ifindex: i32,
    ingress_queue: u32,
    meta: UserspaceDpMeta,
    forwarding: &ForwardingState,
    ingress_zone_override: Option<u32>,
    flow: Option<&SessionFlow>,
    was_decapped: bool,
) -> Option<Box<PacketTraceBuilder>> {
    PacketTraceBuilder::start_from_flow(
        obs,
        now_ns,
        worker_id,
        ingress_ifindex,
        physical_ingress_ifindex,
        ingress_queue,
        meta,
        forwarding,
        ingress_zone_override,
        flow,
        was_decapped,
    )
    .map(Box::new)
}

#[cold]
#[inline(never)]
fn trace_screen_drop_cold(obs: &ObservabilityHub, mut t: Box<PacketTraceBuilder>, now_ns: u64) {
    t.record_screen(false, 1);
    t.record_drop(TraceDropReason::ScreenDrop);
    obs.commit_trace(*t, now_ns);
}

#[cold]
#[inline(never)]
fn trace_screen_pass_cold(t: &mut PacketTraceBuilder) {
    t.record_screen(true, 0);
}

#[cold]
#[inline(never)]
fn trace_input_filter_pass_cold(t: &mut PacketTraceBuilder) {
    t.record_input_filter(TraceStageOutcome::Permit, 0, 0);
}

#[cold]
#[inline(never)]
fn trace_input_filter_drop_cold(
    obs: &ObservabilityHub,
    mut t: Box<PacketTraceBuilder>,
    action: crate::filter::FilterAction,
    session_hit_id: Option<u64>,
    now_ns: u64,
) {
    if let Some(sid) = session_hit_id {
        t.record_session(true, sid, false);
    }
    let (outcome, reason) = match action {
        crate::filter::FilterAction::Reject(_) => (
            TraceStageOutcome::Reject,
            TraceDropReason::InputFilterReject,
        ),
        crate::filter::FilterAction::Discard | crate::filter::FilterAction::Accept => {
            (TraceStageOutcome::Deny, TraceDropReason::InputFilterDiscard)
        }
    };
    t.record_input_filter(outcome, 0, 0);
    t.record_drop(reason);
    obs.commit_trace(*t, now_ns);
}

#[cold]
#[inline(never)]
fn trace_drop_cold(
    obs: &ObservabilityHub,
    mut t: Box<PacketTraceBuilder>,
    reason: TraceDropReason,
    now_ns: u64,
) {
    t.record_drop(reason);
    obs.commit_trace(*t, now_ns);
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn trace_flow_cache_hit_cold(
    obs: &ObservabilityHub,
    mut t: Box<PacketTraceBuilder>,
    flow_cache: &FlowCache,
    physical_ingress_ifindex: i32,
    sessions: &SessionTable,
    logical_ingress_ifindex: i32,
    flow: Option<&SessionFlow>,
    outcome: FlowCacheTraceOutcome,
    now_ns: u64,
) {
    let sid = flow
        .map(|f| sessions.session_id_for(&f.forward_key))
        .unwrap_or(0);
    let saved_session_meta = flow.and_then(|f| sessions.synced_entry_for(&f.forward_key));
    let (saved_policy_id, saved_egress_zone) = saved_session_meta
        .as_ref()
        .map(|e| (e.metadata.policy_id, e.metadata.egress_zone))
        .unwrap_or((0, 0));
    t.record_session(true, sid, true);

    let peek = flow.and_then(|f| {
        flow_cache.peek_trace_info(
            &f.forward_key,
            physical_ingress_ifindex,
            logical_ingress_ifindex,
        )
    });
    let policy_id = peek
        .map(|i| i.policy_id)
        .filter(|&id| id != 0)
        .unwrap_or(saved_policy_id);
    let egress_zone = peek
        .map(|i| i.egress_zone)
        .filter(|&z| z != 0)
        .unwrap_or(saved_egress_zone);
    if policy_id != 0 || egress_zone != 0 {
        let policy_outcome = match outcome {
            FlowCacheTraceOutcome::PolicyDeny => TraceStageOutcome::Deny,
            FlowCacheTraceOutcome::PolicyReject => TraceStageOutcome::Reject,
            _ => TraceStageOutcome::Permit,
        };
        t.record_policy(policy_outcome, policy_id, egress_zone);
    }

    match outcome {
        FlowCacheTraceOutcome::Forwarded => {
            if let (Some(f), Some(info)) = (flow, peek) {
                t.record_decision(
                    &info.decision,
                    f.src_ip,
                    f.dst_ip,
                    f.forward_key.src_port,
                    f.forward_key.dst_port,
                    info.cos_queue,
                );
            }
        }
        FlowCacheTraceOutcome::TtlExceededReply | FlowCacheTraceOutcome::TtlExceededDrop => {
            t.record_drop(TraceDropReason::TtlExceeded);
        }
        FlowCacheTraceOutcome::OutputFilterDrop | FlowCacheTraceOutcome::OutputPolicerDrop => {
            t.push_stage(
                TraceStageKind::OutputFilter,
                TraceStageOutcome::Drop,
                u32::from(matches!(outcome, FlowCacheTraceOutcome::OutputPolicerDrop)),
                0,
                0,
                None,
            );
            t.record_drop(TraceDropReason::OutputFilterDiscard);
        }
        FlowCacheTraceOutcome::PolicyDeny | FlowCacheTraceOutcome::IpsecFenceDrop => {
            t.record_drop(TraceDropReason::PolicyDeny);
        }
        FlowCacheTraceOutcome::PolicyReject => {
            t.record_drop(TraceDropReason::PolicyReject);
        }
        FlowCacheTraceOutcome::DiscardRoute => {
            t.record_drop(TraceDropReason::DiscardRoute);
        }
        FlowCacheTraceOutcome::MartianDrop => {
            t.record_drop(TraceDropReason::MartianDrop);
        }
        FlowCacheTraceOutcome::Unknown => {
            // Never silently manufacture Forward when outcome/entry is unknown (#19685).
        }
    }
    obs.commit_trace(*t, now_ns);
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn trace_decision_cold(
    obs: &ObservabilityHub,
    t: PacketTraceBuilder,
    decision: &SessionDecision,
    flow: Option<&SessionFlow>,
    sessions: &SessionTable,
    session_hit: bool,
    policy_trace: Option<(TraceStageOutcome, u32, u32)>,
    now_ns: u64,
) {
    trace_decision_cold_inner(
        obs,
        Box::new(t),
        decision,
        flow,
        sessions,
        session_hit,
        policy_trace,
        0,
        None,
        false,
        now_ns,
    );
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn trace_decision_cold_inner(
    obs: &ObservabilityHub,
    mut t: Box<PacketTraceBuilder>,
    decision: &SessionDecision,
    flow: Option<&SessionFlow>,
    sessions: &SessionTable,
    session_hit: bool,
    policy_trace: Option<(TraceStageOutcome, u32, u32)>,
    cos_queue: u8,
    override_drop: Option<TraceDropReason>,
    buffered_slow_path: bool,
    now_ns: u64,
) {
    let Some(f) = flow else {
        if let Some(reason) = override_drop {
            if reason == TraceDropReason::OutputFilterDiscard {
                t.push_stage(
                    TraceStageKind::OutputFilter,
                    TraceStageOutcome::Drop,
                    0,
                    0,
                    0,
                    None,
                );
            }
            t.record_drop(reason);
            obs.commit_trace(*t, now_ns);
        }
        return;
    };
    let sid = sessions.session_id_for(&f.forward_key);
    if session_hit || sid != 0 {
        t.record_session(session_hit, sid, false);
    }
    if let Some((outcome, policy_id, egress_zone_id)) = policy_trace
        && (policy_id != 0 || egress_zone_id != 0)
    {
        t.record_policy(outcome, policy_id, egress_zone_id);
    } else if let Some(synced) = sessions.synced_entry_for(&f.forward_key)
        && (synced.metadata.policy_id != 0 || synced.metadata.egress_zone != 0)
    {
        t.record_policy(
            TraceStageOutcome::Permit,
            synced.metadata.policy_id,
            synced.metadata.egress_zone,
        );
    }
    if let Some(reason) = override_drop {
        if reason == TraceDropReason::OutputFilterDiscard {
            t.push_stage(
                TraceStageKind::OutputFilter,
                TraceStageOutcome::Drop,
                0,
                0,
                0,
                None,
            );
        }
        t.record_drop(reason);
    } else if buffered_slow_path {
        t.record_fib(
            TraceStageOutcome::SlowPath,
            decision.install_table_domain,
            decision.resolution.egress_ifindex,
            decision.resolution.next_hop,
        );
        t.record_egress(
            crate::afxdp::trace::TraceVerdict::SlowPath,
            decision.resolution.egress_ifindex,
            cos_queue,
        );
    } else if decision.resolution.disposition == crate::afxdp::types::ForwardingDisposition::PolicyDenied
        && matches!(policy_trace, Some((TraceStageOutcome::Reject, _, _)))
    {
        t.record_drop(TraceDropReason::PolicyReject);
    } else {
        t.record_decision(
            decision,
            f.src_ip,
            f.dst_ip,
            f.forward_key.src_port,
            f.forward_key.dst_port,
            cos_queue,
        );
    }
    obs.commit_trace(*t, now_ns);
}

#[cfg(test)]
#[path = "observability_tests.rs"]
mod tests;
