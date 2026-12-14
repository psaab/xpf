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
use crate::afxdp::trace::{
    PacketTraceBuilder, TraceDropReason, TraceStageKind, TraceStageOutcome, TraceVerdict,
};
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
    pub(super) fn profile_acc_mut(&mut self) -> Option<&mut BatchStageAccumulator> {
        self.prof.as_mut()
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
    pub(super) fn trace_input_filter_pass(pkt_trace: &mut Option<PacketTraceBuilder>) {
        if let Some(t) = pkt_trace.as_mut() {
            t.record_input_filter(TraceStageOutcome::Permit, 0, 0);
        }
    }

    #[inline]
    pub(super) fn trace_input_filter_drop(
        &self,
        pkt_trace: &mut Option<PacketTraceBuilder>,
        action: crate::filter::FilterAction,
        sessions: Option<&SessionTable>,
        flow: Option<&SessionFlow>,
    ) {
        if let (Some(mut t), Some(obs)) = (pkt_trace.take(), self.obs) {
            if let (Some(sessions), Some(f)) = (sessions, flow) {
                let sid = sessions.session_id_for(&f.forward_key);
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
            obs.commit_trace(t, self.now_ns);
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
    #[allow(clippy::too_many_arguments)]
    pub(super) fn trace_flow_cache_hit(
        &self,
        pkt_trace: &mut Option<PacketTraceBuilder>,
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
        pkt_trace: &mut Option<PacketTraceBuilder>,
        decision: &SessionDecision,
        flow: Option<&SessionFlow>,
        sessions: &SessionTable,
        session_hit: bool,
        policy_trace: Option<(TraceStageOutcome, u32, u16)>,
    ) {
        if let (Some(t), Some(obs)) = (pkt_trace.take(), self.obs) {
            trace_decision_cold(
                obs,
                t,
                decision,
                flow,
                sessions,
                session_hit,
                policy_trace,
                self.now_ns,
            );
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
    outcome: FlowCacheTraceOutcome,
    now_ns: u64,
) {
    let sid = flow
        .map(|f| sessions.session_id_for(&f.forward_key))
        .unwrap_or(0);
    let saved_session_meta = flow.and_then(|f| sessions.synced_entry_for(&f.forward_key));
    let (saved_policy_id, saved_egress_zone) = saved_session_meta
        .as_ref()
        .map(|e| (e.metadata.policy_id, e.metadata.egress_zone as u16))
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
    obs.commit_trace(t, now_ns);
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn trace_decision_cold(
    obs: &ObservabilityHub,
    mut t: PacketTraceBuilder,
    decision: &SessionDecision,
    flow: Option<&SessionFlow>,
    sessions: &SessionTable,
    session_hit: bool,
    policy_trace: Option<(TraceStageOutcome, u32, u16)>,
    now_ns: u64,
) {
    let Some(f) = flow else {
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
            synced.metadata.egress_zone as u16,
        );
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::afxdp::trace::{TraceSessionConfig, TraceStageKind, TraceStageOutcome};
    use crate::afxdp::types::{ForwardingDisposition, ForwardingResolution, ForwardingState};
    use crate::nat::NatDecision;
    use crate::session::{SessionKey, SessionMetadata, SessionOrigin, TunnelDiscriminator};
    use std::net::{IpAddr, Ipv4Addr};

    fn test_forward_decision(egress_ifindex: i32) -> SessionDecision {
        SessionDecision {
            resolution: ForwardingResolution {
                disposition: ForwardingDisposition::ForwardCandidate,
                local_ifindex: 0,
                egress_ifindex,
                tx_ifindex: egress_ifindex,
                tunnel_endpoint_id: 0,
                next_hop: None,
                neighbor_mac: None,
                src_mac: None,
                tx_vlan_id: 0,
                source_ifindex: 0,
                route_mtu: 0,
                transport_route_mtu: 0,
                outer_egress_ifindex: 0,
            },
            nat: NatDecision::default(),
            install_table_domain: 0,
            install_table_check: 0,
        }
    }

    fn test_session_metadata(policy_id: u32, egress_zone: u32) -> SessionMetadata {
        SessionMetadata {
            peer_egress_ifindex: None,
            forward_wire_alias_origin: false,
            ingress_zone: 1,
            egress_zone,
            ingress_zone_check: 0,
            egress_zone_check: 0,
            ingress_ifindex: 10,
            ingress_vlan_id: 0,
            forward_ingress_vlan_id: None,
            owner_rg_id: 0,
            fabric_ingress: false,
            is_reverse: false,
            nat64_reverse: None,
            log_session_init: false,
            log_session_close: false,
            policy_id,
            inactivity_timeout_ns: None,
            policy_counter_idx: 0,
            policy_counter: None,
            nat_scope_ifindex: None,
        }
    }

    #[test]
    fn trace_decision_cold_reports_miss_on_newly_installed_session_then_hit_on_warm_19681() {
        let obs = ObservabilityHub::new();
        obs.arm_trace(TraceSessionConfig::default(), 1_000_000_000);

        let src = IpAddr::V4(Ipv4Addr::new(10, 0, 1, 5));
        let dst = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
        let key = SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: 6,
            src_ip: src,
            dst_ip: dst,
            src_port: 40000,
            dst_port: 443,
            routing_domain: 0,
            discriminator: TunnelDiscriminator::None,
        };
        let flow = SessionFlow {
            src_ip: src,
            dst_ip: dst,
            forward_key: key.clone(),
        };
        let decision = test_forward_decision(20);

        // Simulate the cold-miss path: session is installed in SessionTable BEFORE
        // trace_decision_cold runs, while pre-install lookup returned Miss.
        let mut sessions = SessionTable::new();
        assert!(sessions.install_with_protocol_with_origin_and_source_nat(
            key.clone(),
            decision,
            test_session_metadata(0, 0),
            SessionOrigin::ForwardFlow,
            1_000_000_100,
            6,
            0x02,
            None,
        ));
        let installed_sid = sessions.session_id_for(&key);
        assert_ne!(installed_sid, 0);

        let fwd = ForwardingState::default();
        let meta = UserspaceDpMeta {
            ingress_ifindex: 10,
            protocol: 6,
            pkt_len: 128,
            ..UserspaceDpMeta::default()
        };

        // Packet 1 (cold miss + install): must record SessionLookup::Miss with installed_sid.
        let b1 = PacketTraceBuilder::start_from_flow(
            &obs,
            1_000_000_200,
            0,
            10,
            10,
            0,
            meta,
            &fwd,
            None,
            Some(&flow),
            false,
        )
        .expect("start trace 1");
        trace_decision_cold(
            &obs,
            b1,
            &decision,
            Some(&flow),
            &sessions,
            false,
            None,
            1_000_000_300,
        );

        // Packet 2 (warm session hit): must record SessionLookup::Hit with the same installed_sid.
        let b2 = PacketTraceBuilder::start_from_flow(
            &obs,
            1_000_000_400,
            0,
            10,
            10,
            0,
            meta,
            &fwd,
            None,
            Some(&flow),
            false,
        )
        .expect("start trace 2");
        trace_decision_cold(
            &obs,
            b2,
            &decision,
            Some(&flow),
            &sessions,
            true,
            None,
            1_000_000_500,
        );

        let snap = obs.trace_snapshot(1_000_000_600);
        assert_eq!(snap.records.len(), 2);

        let cold = &snap.records[0];
        assert!(
            !cold.session_hit,
            "first packet must NOT be labeled session_hit=true"
        );
        assert_eq!(cold.session_id, installed_sid);
        let cold_stage = cold.stages[..cold.stage_count as usize]
            .iter()
            .find(|s| s.stage == TraceStageKind::SessionLookup)
            .expect("SessionLookup stage present on cold packet");
        assert_eq!(cold_stage.outcome, TraceStageOutcome::Miss);

        let warm = &snap.records[1];
        assert!(
            warm.session_hit,
            "warm table-hit packet must be session_hit=true"
        );
        assert_eq!(warm.session_id, installed_sid);
        let warm_stage = warm.stages[..warm.stage_count as usize]
            .iter()
            .find(|s| s.stage == TraceStageKind::SessionLookup)
            .expect("SessionLookup stage present on warm packet");
        assert_eq!(warm_stage.outcome, TraceStageOutcome::Hit);
    }

    #[test]
    fn live_trace_records_policy_id_and_egress_zone_on_cold_and_cached_hits_19682() {
        let obs = ObservabilityHub::new();
        obs.arm_trace(TraceSessionConfig::default(), 1_000_000_000);

        let src = IpAddr::V4(Ipv4Addr::new(10, 0, 1, 5));
        let dst = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
        let key = SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: 6,
            src_ip: src,
            dst_ip: dst,
            src_port: 41000,
            dst_port: 443,
            routing_domain: 0,
            discriminator: TunnelDiscriminator::None,
        };
        let flow = SessionFlow {
            src_ip: src,
            dst_ip: dst,
            forward_key: key.clone(),
        };
        let decision = test_forward_decision(20);
        let sess_meta = test_session_metadata(77, 4);

        let mut sessions = SessionTable::new();
        assert!(sessions.install_with_protocol_with_origin_and_source_nat(
            key.clone(),
            decision,
            sess_meta,
            SessionOrigin::ForwardFlow,
            1_000_000_100,
            6,
            0x02,
            None,
        ));

        let fwd = ForwardingState::default();
        let meta = UserspaceDpMeta {
            ingress_ifindex: 10,
            protocol: 6,
            pkt_len: 128,
            ..UserspaceDpMeta::default()
        };

        // 1. Cold new-flow trace carrying evaluated policy_id=77, egress_zone=4.
        let b_cold = PacketTraceBuilder::start_from_flow(
            &obs,
            1_000_000_200,
            0,
            10,
            10,
            0,
            meta,
            &fwd,
            None,
            Some(&flow),
            false,
        )
        .expect("start cold");
        trace_decision_cold(
            &obs,
            b_cold,
            &decision,
            Some(&flow),
            &sessions,
            false,
            Some((TraceStageOutcome::Permit, 77, 4)),
            1_000_000_300,
        );

        // 2. Flow-cache hit trace recovers saved policy_id=77 and egress_zone=4
        // from session metadata without reevaluating policy.
        let cache = FlowCache::new();
        let b_cached = PacketTraceBuilder::start_from_flow(
            &obs,
            1_000_000_400,
            0,
            10,
            10,
            0,
            meta,
            &fwd,
            None,
            Some(&flow),
            false,
        )
        .expect("start cached");
        trace_flow_cache_hit_cold(
            &obs,
            b_cached,
            &cache,
            10,
            &sessions,
            10,
            Some(&flow),
            FlowCacheTraceOutcome::Forwarded,
            1_000_000_500,
        );

        let snap = obs.trace_snapshot(1_000_000_600);
        assert_eq!(snap.records.len(), 2);
        for (idx, rec) in snap.records.iter().enumerate() {
            assert_eq!(rec.policy_id, 77, "record {idx} missing policy_id");
            assert_eq!(rec.egress_zone_id, 4, "record {idx} missing egress_zone_id");
            let pstage = rec.stages[..rec.stage_count as usize]
                .iter()
                .find(|s| s.stage == TraceStageKind::Policy)
                .expect("Policy stage must be recorded");
            assert_eq!(pstage.outcome, TraceStageOutcome::Permit);
            assert_eq!(pstage.detail_a, 77);
            assert_eq!(pstage.detail_c, 4);
        }
    }

    #[test]
    fn input_filter_accept_discard_and_reject_commit_exact_trace_verdicts_19684() {
        let obs = ObservabilityHub::new();
        obs.arm_trace(TraceSessionConfig::default(), 1_000_000_000);

        let src = IpAddr::V4(Ipv4Addr::new(10, 0, 1, 5));
        let dst = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
        let key = SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: 6,
            src_ip: src,
            dst_ip: dst,
            src_port: 42000,
            dst_port: 443,
            routing_domain: 0,
            discriminator: TunnelDiscriminator::None,
        };
        let flow = SessionFlow {
            src_ip: src,
            dst_ip: dst,
            forward_key: key.clone(),
        };
        let decision = test_forward_decision(20);
        let mut sessions = SessionTable::new();
        assert!(sessions.install_with_protocol_with_origin_and_source_nat(
            key.clone(),
            decision,
            test_session_metadata(0, 0),
            SessionOrigin::ForwardFlow,
            1_000_000_050,
            6,
            0x02,
            None,
        ));
        let sid = sessions.session_id_for(&key);
        let fwd = ForwardingState::default();
        let meta = UserspaceDpMeta {
            ingress_ifindex: 10,
            protocol: 6,
            pkt_len: 128,
            ..UserspaceDpMeta::default()
        };
        let batch = PollBatchObs {
            obs: Some(&obs),
            mask: OBS_BIT_TRACE,
            prof: None,
            worker_id: 0,
            now_ns: 1_000_000_200,
        };

        // 1. Cold-path discard commits exactly once with InputFilter:Deny + InputFilterDiscard.
        let mut t1 = batch.start_trace(10, 10, 0, meta, &fwd, None, Some(&flow), false);
        batch.trace_input_filter_drop(
            &mut t1,
            crate::filter::FilterAction::Discard,
            None,
            Some(&flow),
        );
        assert!(t1.is_none(), "builder must be consumed after drop commit");

        // 2. Established-path reject commits with SessionLookup:Hit + InputFilter:Reject + InputFilterReject.
        let mut t2 = batch.start_trace(10, 10, 0, meta, &fwd, None, Some(&flow), false);
        batch.trace_input_filter_drop(
            &mut t2,
            crate::filter::FilterAction::Reject(crate::filter::RejectMessage::ADMIN_PROHIBITED),
            Some(&sessions),
            Some(&flow),
        );
        assert!(t2.is_none());

        // 3. Accepted input filter records InputFilter:Permit and continues to trace_decision.
        let mut t3 = batch.start_trace(10, 10, 0, meta, &fwd, None, Some(&flow), false);
        PollBatchObs::trace_input_filter_pass(&mut t3);
        batch.trace_decision(&mut t3, &decision, Some(&flow), &sessions, true, None);
        assert!(t3.is_none());

        let snap = obs.trace_snapshot(1_000_000_300);
        assert_eq!(snap.records.len(), 3);

        // Verify cold discard
        let r1 = &snap.records[0];
        assert_eq!(r1.verdict, TraceVerdict::Drop);
        assert_eq!(r1.drop_reason, TraceDropReason::InputFilterDiscard);
        let s1 = r1.stages[..r1.stage_count as usize]
            .iter()
            .find(|s| s.stage == TraceStageKind::InputFilter)
            .expect("InputFilter stage on cold discard");
        assert_eq!(s1.outcome, TraceStageOutcome::Deny);

        // Verify established reject
        let r2 = &snap.records[1];
        assert_eq!(r2.verdict, TraceVerdict::Drop);
        assert_eq!(r2.drop_reason, TraceDropReason::InputFilterReject);
        assert!(r2.session_hit);
        assert_eq!(r2.session_id, sid);
        let s2 = r2.stages[..r2.stage_count as usize]
            .iter()
            .find(|s| s.stage == TraceStageKind::InputFilter)
            .expect("InputFilter stage on established reject");
        assert_eq!(s2.outcome, TraceStageOutcome::Reject);

        // Verify accepted packet includes InputFilter:Permit and Forward verdict
        let r3 = &snap.records[2];
        assert_eq!(r3.verdict, TraceVerdict::Forward);
        let s3 = r3.stages[..r3.stage_count as usize]
            .iter()
            .find(|s| s.stage == TraceStageKind::InputFilter)
            .expect("InputFilter stage on accepted packet");
        assert_eq!(s3.outcome, TraceStageOutcome::Permit);
    }

    #[test]
    fn flow_cache_trace_reports_ttl_expiry_policer_drop_and_unknown_truthfully_19685() {
        let obs = ObservabilityHub::new();
        obs.arm_trace(TraceSessionConfig::default(), 1_000_000_000);

        let src = IpAddr::V4(Ipv4Addr::new(10, 0, 1, 5));
        let dst = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
        let key = SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: 17,
            src_ip: src,
            dst_ip: dst,
            src_port: 43000,
            dst_port: 53,
            routing_domain: 0,
            discriminator: TunnelDiscriminator::None,
        };
        let flow = SessionFlow {
            src_ip: src,
            dst_ip: dst,
            forward_key: key.clone(),
        };
        let decision = test_forward_decision(20);
        let mut sessions = SessionTable::new();
        let sess_meta = test_session_metadata(55, 3);
        assert!(sessions.install_with_protocol_with_origin_and_source_nat(
            key.clone(),
            decision,
            sess_meta,
            SessionOrigin::ForwardFlow,
            1_000_000_050,
            17,
            0,
            None,
        ));
        let cache = FlowCache::new();
        let fwd = ForwardingState::default();
        let meta = UserspaceDpMeta {
            ingress_ifindex: 10,
            protocol: 17,
            pkt_len: 128,
            ..UserspaceDpMeta::default()
        };

        let outcomes = [
            FlowCacheTraceOutcome::TtlExceededReply,
            FlowCacheTraceOutcome::OutputPolicerDrop,
            FlowCacheTraceOutcome::Unknown,
        ];
        for (i, outcome) in outcomes.into_iter().enumerate() {
            let b = PacketTraceBuilder::start_from_flow(
                &obs,
                1_000_000_100 + i as u64,
                0,
                10,
                10,
                0,
                meta,
                &fwd,
                None,
                Some(&flow),
                false,
            )
            .expect("start trace");
            trace_flow_cache_hit_cold(
                &obs,
                b,
                &cache,
                10,
                &sessions,
                10,
                Some(&flow),
                outcome,
                1_000_000_200 + i as u64,
            );
        }

        let snap = obs.trace_snapshot(1_000_000_300);
        assert_eq!(snap.records.len(), 3);

        let ttl_rec = &snap.records[0];
        assert!(ttl_rec.session_hit);
        assert_eq!(ttl_rec.verdict, TraceVerdict::Drop);
        assert_eq!(ttl_rec.drop_reason, TraceDropReason::TtlExceeded);
        assert_eq!(ttl_rec.policy_id, 55);

        let pol_rec = &snap.records[1];
        assert!(pol_rec.session_hit);
        assert_eq!(pol_rec.verdict, TraceVerdict::Drop);
        assert_eq!(pol_rec.drop_reason, TraceDropReason::OutputFilterDiscard);
        assert!(
            pol_rec.stages[..pol_rec.stage_count as usize]
                .iter()
                .any(|s| s.stage == TraceStageKind::OutputFilter
                    && s.outcome == TraceStageOutcome::Drop)
        );

        let unk_rec = &snap.records[2];
        assert_eq!(unk_rec.verdict, TraceVerdict::Unknown);
    }

    #[test]
    fn flow_cache_hit_attributes_session_lookup_filter_and_rewrite_separately_19689() {
        use super::super::flow_cache_hit::{
            FlowCacheHitHints, FlowCacheOutcome, InlineTxBindings, InlineTxTarget,
            stage_flow_cache_hit,
        };
        use crate::afxdp::flow_cache::{FlowCacheEntry, FlowCacheStamp, RewriteDescriptor};
        use crate::afxdp::types::{
            DebugPollCounters, EgressInterface, LearnedNeighborDedup, MirrorTargetMap,
            ValidationState, WorkerBindingLookup,
        };
        use crate::afxdp::umem::UmemAreaHandle;
        use crate::afxdp::worker::BindingWorker;
        use crate::afxdp::{
            BatchCounters, CachedTxSelectionDescriptor, ExceptionEventRing, ForwardingActiveRgs,
            HAGroupRuntime, LocalTunnelDelivery, MAX_RG_EPOCHS, ShardedNeighborMap,
            ShardedSharedSessions, SharedSessionOwnerRgIndexes, TelemetryContext,
            USERSPACE_META_MAGIC, USERSPACE_META_VERSION, WorkerCommandQueues, WorkerContext,
        };
        use crate::xsk_ffi::xdp::XdpDesc;
        use arc_swap::ArcSwap;
        use std::collections::BTreeMap;
        use std::sync::atomic::AtomicU32;
        use std::sync::{Arc, Mutex};

        let src = IpAddr::V4(Ipv4Addr::new(10, 0, 1, 100));
        let dst = IpAddr::V4(Ipv4Addr::new(172, 16, 50, 200));
        let key = SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: 17,
            src_ip: src,
            dst_ip: dst,
            src_port: 41000,
            dst_port: 53,
            routing_domain: 0,
            discriminator: TunnelDiscriminator::None,
        };
        let flow = SessionFlow {
            src_ip: src,
            dst_ip: dst,
            forward_key: key.clone(),
        };

        // Build minimal valid Ethernet + IPv4 + UDP frame.
        let mut frame = Vec::new();
        frame.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef, 0x00, 0x01]);
        frame.extend_from_slice(&[0x02, 0xbf, 0x72, 0x00, 0x01, 0x01]);
        frame.extend_from_slice(&0x0800u16.to_be_bytes());
        let total_len = (20 + 8 + 4) as u16;
        let mut ip = [0u8; 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&total_len.to_be_bytes());
        ip[8] = 64;
        ip[9] = 17;
        ip[12..16].copy_from_slice(&[10, 0, 1, 100]);
        ip[16..20].copy_from_slice(&[172, 16, 50, 200]);
        frame.extend_from_slice(&ip);
        frame.extend_from_slice(&41000u16.to_be_bytes());
        frame.extend_from_slice(&53u16.to_be_bytes());
        frame.extend_from_slice(&12u16.to_be_bytes());
        frame.extend_from_slice(&0u16.to_be_bytes());
        frame.extend_from_slice(b"prof");

        let meta = UserspaceDpMeta {
            magic: USERSPACE_META_MAGIC,
            version: USERSPACE_META_VERSION,
            length: std::mem::size_of::<UserspaceDpMeta>() as u16,
            l3_offset: 14,
            l4_offset: 34,
            addr_family: libc::AF_INET as u8,
            protocol: 17,
            pkt_len: frame.len() as u16,
            ingress_ifindex: 10,
            ..UserspaceDpMeta::default()
        };

        let mut decision = test_forward_decision(10);
        decision.resolution.neighbor_mac = Some([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        decision.resolution.src_mac = Some([0x02, 0xbf, 0x72, 0x00, 0x01, 0x01]);
        decision.resolution.route_mtu = 1500;
        let sess_meta = test_session_metadata(10, 2);

        let mut forwarding = ForwardingState::default();
        forwarding.egress.insert(
            10,
            EgressInterface {
                bind_ifindex: 10,
                vlan_id: 0,
                mtu: 1500,
                src_mac: [0x02, 0xbf, 0x72, 0x00, 0x01, 0x01],
                zone_id: 2,
                redundancy_group: 0,
                primary_v4: Some(Ipv4Addr::new(10, 0, 1, 1)),
                primary_v6: None,
            },
        );
        let descriptor = RewriteDescriptor {
            dst_mac: [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
            src_mac: [0x02, 0xbf, 0x72, 0x00, 0x01, 0x01],
            fabric_redirect: false,
            tx_vlan_id: 0,
            ether_type: 0x0800,
            eth_header: [0; 18],
            eth_len: 0,
            rewrite_src_ip: None,
            rewrite_dst_ip: None,
            rewrite_src_port: None,
            rewrite_dst_port: None,
            ip_csum_delta: 0,
            l4_csum_delta: 0,
            egress_ifindex: 10,
            tx_ifindex: 10,
            target_binding_index: Some(0),
            input_filter_log: None,
            input_filter_counters: crate::filter::CachedFilterCounters::default(),
            tx_selection: CachedTxSelectionDescriptor::default(),
            nat64: false,
            nptv6: false,
            apply_nat_on_fabric: false,
            last_queue_id: None,
        };

        let mut sessions = SessionTable::new();
        assert!(sessions.install_with_protocol_with_origin_and_source_nat(
            key.clone(),
            decision,
            sess_meta.clone(),
            SessionOrigin::ForwardFlow,
            1_000_000_000,
            17,
            0,
            None,
        ));
        let mut b_in = BindingWorker::new_for_mirror_test(0, 0, 10, 0);
        b_in.flow.flow_cache.insert(FlowCacheEntry {
            key: key.clone(),
            ingress_ifindex: 10,
            logical_ingress_ifindex: 10,
            decision,
            metadata: sess_meta,
            descriptor,
            stamp: FlowCacheStamp {
                config_generation: 0,
                fib_generation: 0,
                owner_rg_id: 0,
                owner_rg_epoch: 0,
                owner_rg_lease_until: 0,
            },
            policy_deny: None,
            deny_expires_at_secs: 0,
            cluster_terminal_source_ifindex: 0,
            cluster_terminal_stamp_owner_rg: 0,
            observed_bytes: 0,
            last_used_epoch: 0,
            neighbor_mac_epoch: 0,
            neighbor_shard: crate::afxdp::flow_cache::NEIGHBOR_SHARD_NONE,
            fabric_established: false,
            dest_owner_memo: Default::default(),
            backing_install_epoch: crate::session::PROBE_ANY_INCARNATION,
            backing_handle_hint: std::cell::Cell::new(u32::MAX),
            backing_fwd_handle_hint: std::cell::Cell::new(u32::MAX),
        });

        let area = UmemAreaHandle::from_umem(&b_in.umem);
        let frame_offset = 0u64;
        unsafe {
            area.area()
                .slice_mut_unchecked(frame_offset as usize, frame.len())
                .expect("umem slice")
                .copy_from_slice(&frame);
        }
        let desc = XdpDesc {
            addr: frame_offset,
            len: frame.len() as u32,
            options: 0,
        };
        let lookup = WorkerBindingLookup::from_bindings(std::slice::from_ref(&b_in));
        let mirror_targets = MirrorTargetMap::default();
        let ident = b_in.identity();
        let live = Arc::clone(&b_in.live);
        let ha_state = BTreeMap::<i32, HAGroupRuntime>::new();
        let dynamic_neighbors = Arc::new(ShardedNeighborMap::default());
        let shared_sessions = Arc::new(ShardedSharedSessions::new());
        let shared_nat_sessions = Arc::new(Mutex::new(crate::afxdp::FastMap::default()));
        let shared_forward_wire_sessions = Arc::new(Mutex::new(crate::afxdp::FastMap::default()));
        let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
        let ike_exchanges = Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new());
        let local_tunnel_deliveries: Arc<ArcSwap<BTreeMap<i32, LocalTunnelDelivery>>> =
            Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
        let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
        let last_resolution = Arc::new(Mutex::new(None));
        let peer_worker_commands = Vec::new();
        let worker_commands_by_id = WorkerCommandQueues::new(BTreeMap::new());
        let pptp_control = Arc::new(crate::session::pptp_control::PptpControlInbox::default());
        let rg_epochs: [AtomicU32; MAX_RG_EPOCHS] = std::array::from_fn(|_| AtomicU32::new(0));
        let fresh_active_rgs = ForwardingActiveRgs::new();
        let worker_ctx = WorkerContext {
            ident: &ident,
            binding_lookup: &lookup,
            mirror_targets: &mirror_targets,
            forwarding: &forwarding,
            ha_state: &ha_state,
            forwarding_active_rgs: &fresh_active_rgs,
            dynamic_neighbors: &dynamic_neighbors,
            pptp_control: &pptp_control,
            neighbor_resolver: None,
            shared_sessions: &shared_sessions,
            shared_nat_sessions: &shared_nat_sessions,
            shared_forward_wire_sessions: &shared_forward_wire_sessions,
            shared_owner_rg_indexes: &shared_owner_rg_indexes,
            ike_exchanges: &ike_exchanges,
            slow_path: None,
            event_stream: None,
            local_tunnel_deliveries: &local_tunnel_deliveries,
            recent_exceptions: &recent_exceptions,
            last_resolution: &last_resolution,
            peer_worker_commands: &peer_worker_commands,
            worker_commands_by_id: &worker_commands_by_id,
            rg_epochs: &rg_epochs,
            cold_path_sample_mask: 0,
        };

        let obs = ObservabilityHub::new();
        obs.arm_profile(1, 10, true, 1_000_000_000);
        let mut acc = obs
            .maybe_begin_profile_batch(0, 1_000_000_100)
            .expect("begin profile batch");

        let mut inline_tx = InlineTxBindings {
            ingress: InlineTxTarget {
                tx_pipeline: &mut b_in.tx_pipeline,
                tx_counters: &mut b_in.tx_counters,
            },
            left: &mut [],
            right: &mut [],
        };
        let mut mirror_sample_counter = 0u64;
        let mut owned_packet_frame = None;
        let mut last_learned_neighbor = LearnedNeighborDedup::default();
        let mut dbg = DebugPollCounters::default();
        let mut counters = BatchCounters::default();
        let mut telemetry = TelemetryContext {
            dbg: &mut dbg,
            counters: &mut counters,
        };
        let raw_frame = area
            .area()
            .slice(frame_offset as usize, frame.len())
            .expect("raw frame");

        // 1. Flow-cache HIT must attribute SessionLookup, Filter, and Rewrite separately.
        let out_hit = stage_flow_cache_hit(
            &mut b_in.flow,
            &mut inline_tx,
            &mut b_in.scratch,
            &mut mirror_sample_counter,
            &live,
            0,
            0,
            &b_in.umem,
            desc,
            &area,
            raw_frame,
            &mut owned_packet_frame,
            meta,
            &flow,
            false,
            None,
            false,
            false,
            ValidationState::default(),
            &mut sessions,
            crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD,
            -1,
            1_000_000_200,
            1,
            &worker_ctx,
            &mut last_learned_neighbor,
            &mut telemetry,
            FlowCacheHitHints {
                logical_ingress_ifindex: Some(10),
                profile_acc: Some(&mut acc),
                ..FlowCacheHitHints::default()
            },
        );
        assert!(matches!(out_hit, FlowCacheOutcome::Consumed));

        // 2. Flow-cache MISS (FallThrough) must NOT charge Filter or Rewrite (nor double-charge SessionLookup).
        let mut miss_key = key.clone();
        miss_key.src_port = 49999;
        let miss_flow = SessionFlow {
            src_ip: src,
            dst_ip: dst,
            forward_key: miss_key,
        };
        let out_miss = stage_flow_cache_hit(
            &mut b_in.flow,
            &mut inline_tx,
            &mut b_in.scratch,
            &mut mirror_sample_counter,
            &live,
            0,
            0,
            &b_in.umem,
            desc,
            &area,
            raw_frame,
            &mut owned_packet_frame,
            meta,
            &miss_flow,
            false,
            None,
            false,
            false,
            ValidationState::default(),
            &mut sessions,
            crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD,
            -1,
            1_000_000_300,
            1,
            &worker_ctx,
            &mut last_learned_neighbor,
            &mut telemetry,
            FlowCacheHitHints {
                logical_ingress_ifindex: Some(10),
                profile_acc: Some(&mut acc),
                ..FlowCacheHitHints::default()
            },
        );
        assert!(matches!(out_miss, FlowCacheOutcome::FallThrough));

        obs.flush_profile_batch(acc, 0);
        let snap = obs.profile_snapshot(1_000_000_400);
        let sl = snap
            .stages
            .iter()
            .find(|r| r.stage == "session_lookup")
            .unwrap();
        let flt = snap.stages.iter().find(|r| r.stage == "filter").unwrap();
        let rw = snap.stages.iter().find(|r| r.stage == "rewrite").unwrap();
        assert_eq!(sl.calls, 1, "exactly 1 SessionLookup call on cache hit");
        assert_eq!(sl.packets, 1);
        assert_eq!(
            flt.calls, 1,
            "cached filter replay must be charged to Filter"
        );
        assert_eq!(flt.packets, 1);
        assert_eq!(rw.calls, 1, "inline rewrite must be charged to Rewrite");
        assert_eq!(rw.packets, 1);
    }
}
