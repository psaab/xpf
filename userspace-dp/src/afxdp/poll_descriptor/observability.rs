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
use crate::afxdp::trace::{PacketTraceBuilder, TraceDropReason, TraceVerdict};
use crate::afxdp::types::{ForwardingState, SessionFlow, UserspaceDpMeta};
use crate::afxdp::worker::BindingWorker;
use crate::session::{SessionDecision, SessionTable};

/// Borrowed per-RX-batch observability state.
///
/// When `obs` is `None` or `mask == 0`, every method collapses to a single
/// predicted-not-taken branch with zero `Arc` refcount traffic and zero
/// stack-accumulator initialization.
pub(super) struct PollBatchObs<'a> {
    obs: Option<&'a ObservabilityHub>,
    mask: u8,
    prof: Option<BatchStageAccumulator>,
    worker_id: u32,
    now_ns: u64,
}

impl<'a> PollBatchObs<'a> {
    #[inline]
    pub(super) fn begin(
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
            mask,
            prof,
            worker_id,
            now_ns,
        }
    }

    #[inline]
    pub(super) fn start_stage(&self) -> u64 {
        match self.prof.as_ref() {
            Some(p) => p.start_span(),
            None => 0,
        }
    }

    #[inline]
    pub(super) fn end_stage(&mut self, stage: ProfileStage, start_tick: u64, packets: u64) {
        if let Some(p) = self.prof.as_mut() {
            p.end_span(stage, start_tick, packets);
        }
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
    ) -> Option<PacketTraceBuilder> {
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
    pub(super) fn trace_screen_drop(&self, pkt_trace: &mut Option<PacketTraceBuilder>) {
        if let (Some(mut t), Some(obs)) = (pkt_trace.take(), self.obs) {
            t.record_screen(false, 1);
            t.record_drop(TraceDropReason::ScreenDrop);
            obs.commit_trace(t, self.now_ns);
        }
    }

    #[inline]
    pub(super) fn trace_screen_pass(pkt_trace: &mut Option<PacketTraceBuilder>) {
        if let Some(t) = pkt_trace.as_mut() {
            t.record_screen(true, 0);
        }
    }

    #[inline]
    pub(super) fn trace_martian_drop(&self, pkt_trace: &mut Option<PacketTraceBuilder>) {
        if let (Some(mut t), Some(obs)) = (pkt_trace.take(), self.obs) {
            t.record_drop(TraceDropReason::MartianDrop);
            obs.commit_trace(t, self.now_ns);
        }
    }

    #[inline]
    pub(super) fn trace_flow_cache_hit(
        &self,
        pkt_trace: &mut Option<PacketTraceBuilder>,
        flow_cache: &FlowCache,
        physical_ingress_ifindex: i32,
        sessions: &SessionTable,
        logical_ingress_ifindex: i32,
        flow: Option<&SessionFlow>,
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
                self.now_ns,
            );
        }
    }

    #[inline]
    pub(super) fn trace_decision(
        &self,
        pkt_trace: &mut Option<PacketTraceBuilder>,
        decision: &SessionDecision,
        flow: Option<&SessionFlow>,
        sessions: &SessionTable,
    ) {
        if let (Some(t), Some(obs)) = (pkt_trace.take(), self.obs) {
            trace_decision_cold(obs, t, decision, flow, sessions, self.now_ns);
        }
    }

    #[inline]
    pub(super) fn finish(self) {
        if let (Some(prof), Some(obs)) = (self.prof, self.obs) {
            obs.flush_profile_batch(prof, self.worker_id);
        }
    }
}

#[inline(never)]
fn begin_profile_batch_cold(
    obs: Option<&ObservabilityHub>,
    batch_seq: &mut u64,
    now_ns: u64,
) -> Option<BatchStageAccumulator> {
    let obs = obs?;
    let seq = *batch_seq;
    *batch_seq = seq.wrapping_add(1);
    obs.maybe_begin_profile_batch(seq, now_ns)
}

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
) -> Option<PacketTraceBuilder> {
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
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn trace_flow_cache_hit_cold(
    obs: &ObservabilityHub,
    mut t: PacketTraceBuilder,
    flow_cache: &FlowCache,
    physical_ingress_ifindex: i32,
    sessions: &SessionTable,
    logical_ingress_ifindex: i32,
    flow: Option<&SessionFlow>,
    now_ns: u64,
) {
    let sid = flow
        .map(|f| sessions.session_id_for(&f.forward_key))
        .unwrap_or(0);
    t.record_session(true, sid, true);
    if let Some(f) = flow
        && let Some((decision, cos_queue, is_drop)) = flow_cache.peek_trace_info(
            &f.forward_key,
            physical_ingress_ifindex,
            logical_ingress_ifindex,
        )
    {
        if is_drop {
            t.record_drop(TraceDropReason::PolicyDeny);
        } else {
            t.record_decision(
                &decision,
                f.src_ip,
                f.dst_ip,
                f.forward_key.src_port,
                f.forward_key.dst_port,
                cos_queue,
            );
        }
    } else {
        t.record_egress(TraceVerdict::Forward, 0, 0);
    }
    obs.commit_trace(t, now_ns);
}

#[inline(never)]
fn trace_decision_cold(
    obs: &ObservabilityHub,
    mut t: PacketTraceBuilder,
    decision: &SessionDecision,
    flow: Option<&SessionFlow>,
    sessions: &SessionTable,
    now_ns: u64,
) {
    let Some(f) = flow else {
        return;
    };
    let sid = sessions.session_id_for(&f.forward_key);
    if sid != 0 {
        t.record_session(true, sid, false);
    }
    t.record_decision(
        decision,
        f.src_ip,
        f.dst_ip,
        f.forward_key.src_port,
        f.forward_key.dst_port,
        0,
    );
    obs.commit_trace(t, now_ns);
}
