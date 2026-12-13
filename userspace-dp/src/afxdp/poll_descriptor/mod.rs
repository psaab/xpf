// Hot-path inner loop extracted from afxdp.rs (#1054). The body is
// byte-for-byte identical to its previous location; this PR only
// changes the enclosing module so afxdp.rs drops below the
// modularity-discipline LOC threshold. `use super::*;` brings every
// type, constant, and helper from afxdp.rs into scope, including
// the sibling submodules (parser, rst, sharded_neighbor, etc.)
// that the extracted fn references.
//
// #1327 Step 1 (Phase 1.5 follow-up to #946): converted from flat
// poll_descriptor.rs to a directory module. The flow-cache fast path
// extraction (`flow_cache_hit::stage_flow_cache_hit`) and the
// per-descriptor RX telemetry helper (`rx_telemetry::record_rx_descriptor_telemetry`)
// live as sibling modules. The post-flow-cache slow path (stages 12+)
// stays inline — see docs/pr/1327-poll-descriptor-stages/plan.md for
// the architectural verdict that further extraction is blocked by
// mutable-locals coupling.
//
// #6433: the flow-cache SEED (write) path joined the read half —
// `flow_cache_seed::stage_flow_cache_seed` carries the #1861 §5.4
// refused-install gate, the #3048/#3918/#5147 pre-resolve shard-epoch
// stamp, and the #3073/#3322 policy-counter stamps, colocated with
// `flow_cache_hit` so the cache's eviction invariants review as one
// contract. Pure code-motion (`#[inline]`, disjoint `&mut
// binding.flow.flow_cache` field borrow — the #1327 split-borrow
// discipline); the order-coupled slow-path arms stay inline.
//
// #4404 increment 1: the cold-path `debug-log` throttle predicates
// (`debug_log_throttle::{session_miss,policy_deny}_debug_log_allowed`,
// their #4120 caps, and the `debug_log_throttle_tests` pinned-contract
// tests) moved out to the `debug_log_throttle` sibling — a pure,
// dependency-free code-motion. Further decomposition of the
// `poll_binding_process_descriptor` god-function (the session-hit /
// session-miss / flowless arms it fuses) is tracked on #4404 and needs
// /triple-review because it touches the single-recycle and CoS
// guarantee-guard invariants.

mod cookie_reply;
#[cfg(any(test, feature = "debug-log"))]
mod debug_log_throttle;
mod dpi_hook;
mod embedded_icmp;
#[cfg(test)]
pub(in crate::afxdp) use embedded_icmp::restamp_embedded_fabric_redirect;
pub(in crate::afxdp) mod filter;
mod flow_cache_hit;
mod flow_cache_seed;
mod lb_stage;
mod observability;
mod flowless_verdict;
pub(in crate::afxdp) mod frag_assoc;
mod hit_policy;
mod host_inbound_policy;
pub(in crate::afxdp) mod l2_bridge;
mod nat64_icmp_error;
pub(in crate::afxdp) mod nat_exception;
pub(in crate::afxdp) use nat_exception::source_nat_decision_for_flow;
mod transit_policy;
mod prerouting_dnat;
mod prerouting_scope;

mod policy_revalidation;
#[cfg(test)]
pub(in crate::afxdp) use self::policy_revalidation::source_nat_revocation_for_test;
// #19171: the caller matrix drives the forward-companion revalidation directly.
#[cfg(test)]
pub(in crate::afxdp) use self::policy_revalidation::{
    judged_line_is_peer_egress_divergence_non_owner, post_activation_reverse_peer_egress_override,
    resolve_current_forward_companion, source_nat_revokes_on_session_hit_for_test,
};
pub(in crate::afxdp) use policy_revalidation::{
    ROUTE_CHANGE_UNREJUDGED_SESSIONS_TOTAL,
    should_alarm_route_change,
};
#[cfg(test)]
pub(crate) use policy_revalidation::{
    revalidate_zone_policy_canonical_key_for_test, revalidate_zone_policy_declines_for_test,
    revalidate_zone_policy_revocation_for_test, revalidate_zone_policy_revokes_for_test,
    revalidate_zone_policy_sessionless_denies_for_test,
};
#[cfg(test)]
#[path = "interface_nat_host_reply_19214_tests.rs"]
mod interface_nat_host_reply_19214_tests;
#[cfg(test)]
#[path = "no_syn_check_in_tunnel_19462_tests.rs"]
mod no_syn_check_in_tunnel_19462_tests;
#[cfg(test)]
#[path = "persistent_inbound_hold_16619_tests.rs"]
mod persistent_inbound_hold_16619_tests;
mod batch_memo;
pub(in crate::afxdp) use batch_memo::BatchHaTable;
use batch_memo::BatchIngressMemo;
mod pmech_replay;
#[cfg(test)]
#[path = "poll_descriptor_structure_13081_tests.rs"]
mod poll_descriptor_structure_13081_tests;
pub(in crate::afxdp) mod reject_reply;
mod resolver_enqueue;
mod rx_telemetry;
pub(in crate::afxdp) mod session_admission;
mod session_hit_authority;

#[cfg(feature = "debug-log")]
use debug_log_throttle::{policy_deny_debug_log_allowed, session_miss_debug_log_allowed};
#[cfg(test)]
pub(in crate::afxdp) use embedded_icmp::enforce_queued_embedded_icmp_policy;
pub(in crate::afxdp) use embedded_icmp::{
    EmbeddedIcmpArrival, EmbeddedIcmpReversal, QueuedEmbeddedIcmpPolicyVerdict,
    enforce_queued_embedded_icmp_policy_verdict, queued_embedded_icmp_identity,
    related_forward_zones, try_reverse_embedded_icmp_error,
};
use flow_cache_hit::{
    FlowCacheHitHints, FlowCacheOutcome, InlineTxBindings, InlineTxTarget, stage_flow_cache_hit,
};
use flow_cache_seed::{stage_flow_cache_deny_seed, stage_flow_cache_seed};
use flowless_verdict::{
    FlowlessLocalVerdict, flowless_base_resolution, flowless_local_delivery_verdict,
    ipv6_ext_header_over_limit_drop,
};
use frag_assoc::{
    flowbacked_no_route_requires_nat_translation, flowless_nat_rule_possible,
    flowless_nat_wire_info, flowless_no_route_requires_nat_translation,
    flowless_requires_nat_translation, flowless_source_nat_requires_translation,
    frag_ingress_authority_with_nat_scope, frag_ingress_zone, ipsec_passthrough_owner_rg,
    nat64_consult_forward_fragment_assoc, nat64_install_forward_fragment_assoc,
    same_family_or_plain_consult_forward_fragment_assoc,
    same_family_or_plain_install_forward_fragment_assoc,
    same_family_or_plain_install_ipsec_passthrough_fragment_assoc,
    session_gated_reverse_fragment_requires_nat_translation,
};
pub(in crate::afxdp) use host_inbound_policy::policy_packet_icmp;
use host_inbound_policy::{
    JunosHostLocalPolicy, emit_host_inbound_deny, host_bound_policy_dst, junos_host_local_policy,
    junos_host_policy_eval, session_host_bound_policy_dst,
};
use nat64_icmp_error::try_translate_nat64_icmp_error;
use transit_policy::{
    admission_zone_override, nat64_dest_only_v4, noroute_policy_protocol,
    post_translation_policy_dst, transit_policy_adjudication,
};
use rx_telemetry::{prefetch_rx_descriptor, record_rx_descriptor_telemetry};
use session_admission::{
    AdmissionInput, TransitClassDrop, new_flow_session_limit_drop, session_miss_is_tunnel,
    should_validate_tcp_closing_seq, strict_syn_check_drops_new_flow_tunnel_with_payload,
    strict_syn_check_drops_pre_handshake_data, transit_admission_verdict, transit_class_verdict,
};
use session_hit_authority::{
    ForeignHitVerdict, HitAuthority, HitPolicyDeny, OwnerHitIcmpVerdict, foreign_hit_verdict,
    owner_hit_icmp_verdict, session_hit_authority,
};

use super::poll_stages::{
    FabricIngressOutcome, IpsecPassthroughOutcome, ScreenCheckOutcome, StageOutcome,
    SynCookieAckOutcome, ike_host_inbound_gate_context_with_ambiguous,
    reinject_ipsec_passthrough, screen_zone_roles_with_logical,
    stage_classify_fabric_ingress_with_overlay, stage_ipsec_passthrough_check_with_scope,
    stage_link_layer_classify, stage_native_gre_decap, stage_parse_flow_and_learn,
    stage_screen_check_with_roles, stage_screen_syn_cookie_ack_on_session_miss_with_ambiguous,
    stage_wg_decap,
};
use super::*;
use crate::policy::evaluate_policy_result_with_icmp_at;

/// #16055: the routing domain the PPTP data-channel resolve must consult.
///
/// The association table is domain-keyed (`PptpCall::routing_domain`), and
/// associations are installed in the domain of the control flow that taught
/// them — which stage 9b stamps from the SAME claimed identity the flow is
/// subsequently keyed by (`ingress_zone_override.or(ambiguous_zone)`). The
/// resolve must therefore derive its domain from that claimed identity,
/// not from the bare fabric-link ingress: on a fabric arrival the two can
/// differ (the fabric link itself is in no routing instance, and an
/// ambiguous claimed zone resolves to its own per-zone quarantine band),
/// so resolving with the ingress-only domain looked the association up in
/// the wrong domain — it missed (or, worse, refreshed) a different
/// tenant's association and the flow was then re-keyed by stage 9b into
/// the claimed domain carrying no (or the wrong) discriminator.
///
/// Two fail-closed cases, both mirroring existing arms in the loop:
/// - `absent_fabric_ingress_suspect`: an RI node, unstamped fabric
///   arrival, no opt-in — domain 0 exactly as the pre-fix arm did (the
///   suspect arm below re-keys to a uniquely matched established
///   session's domain or drops; the resolve must not refresh any other
///   domain's association meanwhile).
/// - `packet_fabric_ingress` with NO claimed zone (unencoded fabric
///   frame, no stamp at all): the peer encoded no original-ingress
///   identity, so there is no claimed domain to resolve in — domain 0,
///   never the fabric link's own ifindex-derived domain.
///
/// Non-fabric arrivals keep the physical ingress derivation unchanged.
pub(super) fn pptp_resolve_routing_domain(
    forwarding: &ForwardingState,
    ingress_ifindex: i32,
    ingress_vlan_id: u16,
    packet_fabric_ingress: bool,
    ingress_zone_override: Option<u32>,
    ambiguous_zone: Option<u32>,
    absent_fabric_ingress_suspect: bool,
) -> u32 {
    if absent_fabric_ingress_suspect {
        return 0;
    }
    if packet_fabric_ingress {
        // Only a claimed (validated or ambiguous) zone names a domain.
        // `ingress_routing_domain(.., None)` on a fabric arrival would
        // fall through to the fabric link's logical ifindex, which is
        // not the flow's ingress identity — fail closed to 0 instead.
        return match ingress_zone_override.or(ambiguous_zone) {
            Some(zone) => crate::afxdp::forwarding::ingress_routing_domain(
                forwarding,
                ingress_ifindex,
                ingress_vlan_id,
                Some(zone),
            ),
            None => 0,
        };
    }
    crate::afxdp::forwarding::ingress_routing_domain(
        forwarding,
        ingress_ifindex,
        ingress_vlan_id,
        None,
    )
}

/// #11053 / #19303: close a PPTP control channel locally, purge buffered Reply
/// segments, and queue a channel-scoped forget for every live worker — ONLY
/// when this channel actually holds local PPTP state or previously taught a
/// call / had a pending install on this node. Untaught port-1723 closes short-
/// circuit with zero peer queue locks and zero retry rows (and zero inbox mutex
/// locks when no PPTP channel state is active).
#[cold]
#[cfg(test)]
pub(in crate::afxdp) fn forget_pptp_control_channel(
    sessions: &mut SessionTable,
    inbox: &crate::session::pptp_control::PptpControlInbox,
    self_worker_commands: Option<&Arc<crate::afxdp::WorkerCommandQueue>>,
    peer_worker_commands: &[Arc<crate::afxdp::WorkerCommandQueue>],
    control_key: &SessionKey,
    closed_ns: u64,
) -> (usize, usize) {
    forget_pptp_control_channel_with_liveness(
        sessions,
        inbox,
        self_worker_commands,
        peer_worker_commands,
        None,
        control_key,
        closed_ns,
    )
}

#[cold]
pub(in crate::afxdp) fn forget_pptp_control_channel_with_liveness(
    sessions: &mut SessionTable,
    inbox: &crate::session::pptp_control::PptpControlInbox,
    self_worker_commands: Option<&Arc<crate::afxdp::WorkerCommandQueue>>,
    peer_worker_commands: &[Arc<crate::afxdp::WorkerCommandQueue>],
    worker_command_queues: Option<&WorkerCommandQueues>,
    control_key: &SessionKey,
    closed_ns: u64,
) -> (usize, usize) {
    let control = crate::session::pptp::ControlChannelId::new_in_domain(
        control_key.routing_domain,
        control_key.src_ip,
        control_key.src_port,
        control_key.dst_ip,
        control_key.dst_port,
    );
    // #19303: lock-free fast path when neither this worker nor the node-wide
    // inbox holds any PPTP channel state.
    let local_has = sessions.pptp().has_control_channel(control);
    if !local_has && !inbox.has_any_channel_state() {
        return (0, 0);
    }
    let close_res = inbox.close_control_channel(control, closed_ns);
    if !local_has && !close_res.was_taught && close_res.cancelled_installs == 0 {
        return (0, 0);
    }

    let mut forgotten = 0;
    let mut queued = 0;
    let mut unsent = Vec::new();
    if let Some(queue) = self_worker_commands {
        if !worker_command_queues.is_some_and(|wq| wq.shed_if_dead(queue)) {
            let mut pending = crate::afxdp::worker_queue::lock_recover(queue);
            if pending.is_empty() {
                forgotten = sessions.pptp_mut().forget_control_channel(control);
            } else if crate::afxdp::worker_queue::push_bounded(
                &mut pending,
                WorkerCommand::ForgetPptpControlChannel { control, closed_ns },
            ) {
                queued += 1;
            } else {
                unsent.push(Arc::as_ptr(queue) as usize);
            }
        }
    } else {
        forgotten = sessions.pptp_mut().forget_control_channel(control);
    }
    for queue in peer_worker_commands {
        if worker_command_queues.is_some_and(|wq| wq.shed_if_dead(queue)) {
            continue;
        }
        let mut pending = crate::afxdp::worker_queue::lock_recover(queue);
        if crate::afxdp::worker_queue::push_bounded(
            &mut pending,
            WorkerCommand::ForgetPptpControlChannel { control, closed_ns },
        ) {
            queued += 1;
        } else {
            unsent.push(Arc::as_ptr(queue) as usize);
        }
    }
    if !unsent.is_empty() {
        inbox.record_channel_forget(control, closed_ns, unsent);
    }
    (forgotten, queued)
}

#[inline]
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
fn emit_session_hit_policy_deny_event(
    forwarding: &ForwardingState,
    event_stream: Option<&crate::event_stream::EventStreamWorkerHandle>,
    tx_pipeline: &mut crate::afxdp::worker::WorkerTxPipeline,
    ingress_ifindex: i32,
    packet_frame: &[u8],
    counters: &mut BatchCounters,
    decision: SessionDecision,
    flow: &SessionFlow,
    meta: UserspaceDpMeta,
    ingress_zone_id: u32,
    egress_zone_id: u32,
    deny: HitPolicyDeny,
    now_ns: u64,
) {
    // #15947 (H30-01): a session-hit `then reject` must answer like every
    // other deny site. The pre-fix helper hardcoded
    // reject_reply_enqueued=false with no TX pipeline, so the packet was
    // silently dropped and the event logged DENY instead of REJECT.
    // Enqueue FIRST (deny_reply_and_emit's contract), then emit with the
    // truthful outcome. Also credit the DENYING rule: the verdicts are
    // evaluated without counting (anti-double-count vs the admitting
    // rule), but the denying rule itself was never credited — the
    // codebase's own convention (host_inbound_policy recheck) credits it.
    let reject_reply_enqueued = reject_reply::enqueue_deny_reply(
        tx_pipeline,
        forwarding,
        event_stream,
        ingress_ifindex,
        packet_frame,
        meta,
        flow,
        counters,
        matches!(deny.result.action, crate::policy::PolicyAction::Reject),
    );
    if deny.result.policy_counter_idx != 0
        && matches!(
            deny.result.action,
            crate::policy::PolicyAction::Deny | crate::policy::PolicyAction::Reject
        )
        && let Some(counter) = forwarding
            .policy
            .hit_counter_by_idx(deny.result.policy_counter_idx)
    {
        crate::policy::record_policy_hit_counter(counter, meta.pkt_len as u64);
    }
    emit_policy_deny_event(
        event_stream,
        flow,
        &decision.nat,
        meta,
        ingress_zone_id,
        egress_zone_id,
        owner_rg_for_resolution(forwarding, decision.resolution),
        deny.result.policy_id,
        deny.result.action,
        resolve_policy_deny_app_id(&forwarding.app_catalog, flow, deny.policy_dst_port),
        reject_reply_enqueued,
        now_ns,
    );
}

#[inline]
fn transit_source_class_disposition(disposition: ForwardingDisposition) -> bool {
    matches!(
        disposition,
        ForwardingDisposition::ForwardCandidate
            | ForwardingDisposition::MissingNeighbor
            | ForwardingDisposition::FabricRedirect
    )
}

/// #18533 round 2: the routing domain both transit address-class gates judge
/// in, or `None` for a disposition neither gate applies to. Split out so a
/// caller running BOTH gates (the flow-cache hit) resolves the domain once —
/// `effective_routing_domain_for_flow` falls back to `ingress_routing_domain`
/// (two map probes) for every domain-0 flow.
#[inline]
pub(in crate::afxdp) fn transit_class_routing_domain(
    forwarding: &ForwardingState,
    disposition: ForwardingDisposition,
    flow_routing_domain: u32,
    meta: ForwardPacketMeta,
    fabric_ingress_zone: Option<u32>,
) -> Option<u32> {
    transit_source_class_disposition(disposition).then(|| {
        crate::afxdp::forwarding::effective_routing_domain_for_flow(
            forwarding,
            flow_routing_domain,
            meta.ingress_ifindex as i32,
            meta.ingress_vlan_id,
            fabric_ingress_zone,
        )
    })
}

/// #18533 round 2: [`transit_source_class_drop`] with the domain from
/// [`transit_class_routing_domain`].
#[inline]
pub(in crate::afxdp) fn transit_source_class_drop_in(
    forwarding: &ForwardingState,
    source: IpAddr,
    transit_domain: Option<u32>,
) -> bool {
    transit_domain.is_some_and(|routing_domain| {
        crate::afxdp::frame::transit_src_is_martian(forwarding, source, routing_domain)
    })
}

/// #18533 round 2: [`transit_destination_class_drop`] with the domain from
/// [`transit_class_routing_domain`].
#[inline]
pub(in crate::afxdp) fn transit_destination_class_drop_in(
    forwarding: &ForwardingState,
    destination: IpAddr,
    translated_destination: Option<IpAddr>,
    transit_domain: Option<u32>,
) -> bool {
    transit_domain.is_some_and(|routing_domain| {
        crate::afxdp::frame::transit_dst_is_martian(forwarding, destination, routing_domain)
            || translated_destination.is_some_and(|d| {
                crate::afxdp::frame::transit_dst_is_martian(forwarding, d, routing_domain)
            })
    })
}

#[inline]
pub(in crate::afxdp) fn transit_source_class_drop(
    forwarding: &ForwardingState,
    disposition: ForwardingDisposition,
    source: IpAddr,
    flow_routing_domain: u32,
    meta: ForwardPacketMeta,
    fabric_ingress_zone: Option<u32>,
) -> bool {
    transit_source_class_drop_in(
        forwarding,
        source,
        transit_class_routing_domain(
            forwarding,
            disposition,
            flow_routing_domain,
            meta,
            fabric_ingress_zone,
        ),
    )
}

#[inline]
pub(in crate::afxdp) fn transit_destination_class_drop(
    forwarding: &ForwardingState,
    disposition: ForwardingDisposition,
    destination: IpAddr,
    translated_destination: Option<IpAddr>,
    flow_routing_domain: u32,
    meta: ForwardPacketMeta,
    fabric_ingress_zone: Option<u32>,
) -> bool {
    transit_destination_class_drop_in(
        forwarding,
        destination,
        translated_destination,
        transit_class_routing_domain(
            forwarding,
            disposition,
            flow_routing_domain,
            meta,
            fabric_ingress_zone,
        ),
    )
}

#[inline]
fn session_miss_zone_pair_ids(
    forwarding: &ForwardingState,
    ingress_logical_ifindex: i32,
    ingress_zone_override: Option<u32>,
    resolution: ForwardingResolution,
) -> (u32, u32) {
    let (from_zone_id, to_zone_id) = zone_pair_ids_for_flow_with_override(
        forwarding,
        ingress_logical_ifindex,
        ingress_zone_override,
        resolution.egress_ifindex,
    );
    let to_zone_id = if to_zone_id == 0
        && resolution.disposition == ForwardingDisposition::ClusterTerminalHAInactive
        && resolution.source_ifindex > 0
    {
        forwarding.egress_zone_id(resolution.source_ifindex)
    } else {
        to_zone_id
    };
    (from_zone_id, to_zone_id)
}

#[inline]
pub(super) fn stage11_raw_protocol_requires_drop(protocol: u8) -> bool {
    protocol == crate::ip_proto::PROTO_ESP || protocol == crate::ip_proto::PROTO_AH
}
#[inline]
fn record_untranslated_pref64_drop(
    packet_frame: &[u8],
    meta: UserspaceDpMeta,
    forwarding: &ForwardingState,
    counters: &mut crate::afxdp::BatchCounters,
) -> bool {
    let Some(IpAddr::V6(dst_v6)) =
        crate::afxdp::frame::parse_packet_destination_from_frame(packet_frame, meta)
    else {
        return false;
    };
    if forwarding.nat64.match_ipv6_dest(dst_v6).is_none() {
        return false;
    }
    if crate::nat64::frame_is_nat64_exthdr_ineligible(packet_frame, meta.addr_family as i32) {
        counters.record_nat64_exthdr_ineligible();
    } else if crate::nat64::frame_is_nat64_fragment_drop(packet_frame, meta.addr_family as i32) {
        counters.record_nat64_frag_dropped();
    } else {
        counters.record_nat64_ineligible_protocol();
    }
    true
}
pub(in crate::afxdp) fn record_queued_embedded_icmp_refusal(
    resolution: Option<ForwardingResolution>,
    packet_length: u32,
    meta: UserspaceDpMeta,
    worker_ctx: &WorkerContext,
    telemetry: &mut TelemetryContext<'_>,
) {
    telemetry.counters.touched = true;
    let Some(resolution) = resolution else {
        return;
    };
    match resolution.disposition {
        ForwardingDisposition::LocalDelivery => dbg_count!(telemetry.dbg.local += 1),
        ForwardingDisposition::PolicyDenied => dbg_count!(telemetry.dbg.policy_deny += 1),
        ForwardingDisposition::HAInactive => dbg_count!(telemetry.dbg.ha_inactive += 1),
        ForwardingDisposition::NoRoute => dbg_count!(telemetry.dbg.no_route += 1),
        ForwardingDisposition::MissingNeighbor => dbg_count!(telemetry.dbg.missing_neigh += 1),
        // #17303: ForwardCandidate is not a PolicyDenied disposition; real
        // zone-policy denials on queued embedded-ICMP candidates rewrite
        // `resolution.disposition` to `PolicyDenied` before calling here so
        // both `dbg.policy_deny` and `counters.policy_denied_packets` bump.
        ForwardingDisposition::ForwardCandidate => {}
        _ => dbg_count!(telemetry.dbg.disposition_other += 1),
    }
    if resolution.disposition != ForwardingDisposition::ForwardCandidate {
        record_forwarding_disposition(
            worker_ctx.ident,
            DispositionCounters::Hot(telemetry.counters),
            resolution,
            packet_length,
            Some(meta),
            None,
            worker_ctx.recent_exceptions,
            worker_ctx.last_resolution,
            worker_ctx.forwarding,
        );
    }
}

#[inline]
fn stage11_declared_frame(packet_frame: &[u8], meta: UserspaceDpMeta) -> &[u8] {
    let Some(declared_end) =
        declared_l3_end(packet_frame, meta.l3_offset as usize, meta.addr_family)
    else {
        // A malformed/truncated L3 declaration cannot provide an authoritative
        // boundary. Give every Stage-11 classifier an empty view so UDP/IKE/
        // ESP-in-UDP parsing fails closed instead of borrowing Ethernet slack.
        return &packet_frame[..0];
    };
    packet_frame
        .get(..declared_end)
        .unwrap_or(&packet_frame[..0])
}

/// #14935: TCP payload length from the meta-stamped offsets, bounded
/// by the IP-declared datagram end so Ethernet slack never counts as
/// payload. Zero when the packet is not TCP, the offsets are
/// inconsistent, or the declared end is unavailable — the conservative
/// direction (no payload progress, no closing-state refresh).
#[inline]
pub(super) fn tcp_payload_len(packet_frame: &[u8], meta: UserspaceDpMeta) -> u32 {
    tcp_payload_len_with_l3_info(
        packet_frame,
        meta,
        crate::afxdp::frame::ParsedPacketL3Info::default(),
    )
}

#[inline]
pub(super) fn tcp_payload_len_with_l3_info(
    packet_frame: &[u8],
    meta: UserspaceDpMeta,
    l3_info: crate::afxdp::frame::ParsedPacketL3Info,
) -> u32 {
    if meta.protocol != crate::ip_proto::PROTO_TCP {
        return 0;
    }
    let declared_end = if l3_info.valid && l3_info.stamp_trusted {
        l3_info.declared_l3_end as usize
    } else {
        let Some(end) = declared_l3_end(packet_frame, meta.l3_offset as usize, meta.addr_family)
        else {
            return 0;
        };
        end
    };
    // #14937: an unstamped payload_offset (0) falls back to the
    // frame-derived TCP header end instead of reporting "unknown".
    // Some ingress/queue classes never stamp the offset; returning 0
    // there froze CLOSING entries on those workers while stamped
    // workers slid — the per-worker bimodal decay. The frame parse is
    // fail-closed (None on truncated/malformed), so the fallback never
    // invents payload.
    let payload_offset = if meta.payload_offset == 0 {
        match crate::afxdp::frame::tcp_payload_offset(packet_frame) {
            Some(offset) => offset,
            None => return 0,
        }
    } else {
        meta.payload_offset as usize
    };
    u32::try_from(declared_end.saturating_sub(payload_offset)).unwrap_or(0)
}

#[inline]
fn record_ipsec_sa_miss_sample(
    sample_phase: &mut u8,
    worker_ctx: &WorkerContext,
    meta: UserspaceDpMeta,
) {
    let current = *sample_phase;
    *sample_phase = current.wrapping_add(1);
    if current == 0 {
        // Keep sampled exceptions under one bounded key. The reason-specific
        // atomics above are authoritative; dynamically splitting this
        // deliberately sparse diagnostic stream would make its cardinality
        // unbounded without improving the packet-path verdict.
        record_exception(
            worker_ctx.recent_exceptions,
            &worker_ctx.ident,
            "ipsec_sa_miss",
            meta.pkt_len as u32,
            Some(meta),
            None,
            worker_ctx.forwarding,
        );
    }
}

use cookie_reply::{
    SynCookieReply, enqueue_syn_cookie_reply, syn_cookie_challenge_is_session_miss,
    syn_cookie_final_admission, syn_cookie_final_admission_with_fence, syn_cookie_host_admission,
};
use nat_exception::record_source_nat_failure;
use prerouting_dnat::{PreroutingDnatVerdict, prerouting_dnat_verdict};
use prerouting_scope::{
    PreroutingIngressScope, prerouting_ingress_scope, prerouting_ingress_scope_ambiguous,
};
pub(in crate::afxdp) use prerouting_dnat::PreroutingDnatVerdict as PreroutingDnatVerdictForStage11;
pub(in crate::afxdp) use prerouting_dnat::prerouting_dnat_verdict_peek as prerouting_dnat_verdict_peek_for_poll_stages;
pub(in crate::afxdp) use prerouting_scope::prerouting_ingress_scope as prerouting_ingress_scope_for_poll_stages;
pub(in crate::afxdp) use prerouting_scope::prerouting_ingress_scope_ambiguous as prerouting_ingress_scope_ambiguous_for_poll_stages;
use reject_reply::{deny_reply_and_emit, enqueue_filter_reject_reply, enqueue_session_miss_rst};
use resolver_enqueue::{
    claim_window_attempt, note_kernel_probe, probe_throttled,
    try_enqueue_resolver_with_priority,
};

use filter::{
    NonPbrInputFilterEval, SessionHitInputFilterEval,
    apply_lo0_filter_action, collect_revoked_flow_cache_keys, emit_input_filter_log_match,
    evaluate_input_filter_on_session_hit, evaluate_non_pbr_input_filter,
    evaluate_non_pbr_input_filter_counters_cached,
    evaluate_non_pbr_input_filter_policers_cached, filter_terminal,
    host_inbound_gated_lo0_action, input_filter_would_deny_before_screen,
    lo0_action_for_solicited_reply, policer_drop_action,
    revalidate_static_pbr_route_on_session_hit, stage11_input_filter_terminal,
};
use policy_revalidation::{
    revalidate_zone_policy_on_session_hit_with_demotion_window,
    source_nat_revocation_on_session_hit_with_demotion_window, tun_origin_forward,
    tun_origin_reverse, tun_origin_reverse_exempt,
};

// Per-batch packet processing lifted from `poll_binding` (#678).
//
// Runs `binding.xsk.rx.receive(available)` + the descriptor while-let +
// `received.release(); drop(received);` as its own compilation unit so
// it surfaces under its own symbol in `perf top`.
//
// #946 Phase 1 (commit ea8fa4e6) extracted seven per-packet
// sub-stages out of the while-let body into named helpers in
// `afxdp/poll_stages.rs`. The helpers are all `#[inline]` so the
// extracted bodies stay in the caller's CGU and the call/return
// overhead is amortized to zero — the refactor is pure
// code-motion at the IR level (modulo what rustc's inliner picks
// up; the explicit hint matches other hot-path extractions in
// this repo).
//
// `area` handle contract (#16184, supersedes the #1826 raw-pointer
// contract): the caller (worker/lifecycle.rs `poll_binding`) mints
// an owned `UmemAreaHandle` — an `Rc<WorkerUmemInner>` clone — from
// `binding.umem` BEFORE handing `binding` out as `&mut`, so every
// `area.area()` reborrow in this function is backed by an owned
// clone, not a threaded raw pointer. The pointee outlives this
// call for as long as the handle lives; the only `&mut Umem`
// escape hatch (`WorkerUmem::umem_mut`, a `RefCell` borrow —
// #15730) runs solely at bind time, never while a worker is
// polling, so each shared reborrow cannot alias a mutable borrow.
#[inline]
fn dns_reply_qr_set(packet_frame: &[u8], meta: UserspaceDpMeta) -> bool {
    if meta.protocol != PROTO_UDP {
        return false;
    }
    // #10664: bound the discriminator by the IP-DECLARED datagram end, not
    // the capture length. A short total_len/payload_len with trailing slack
    // (or a UDP length overrunning the datagram) must fail closed — a QR byte
    // past the declared end is out-of-datagram, never a reply signal. `None`
    // (truncated/malformed L3, unknown family) fails closed like every other
    // `declared_l3_end` consumer (#2361 ports, #5150 flex, #5141 segments).
    let Some(declared_end) =
        declared_l3_end(packet_frame, meta.l3_offset as usize, meta.addr_family)
    else {
        return false;
    };
    let l4 = meta.l4_offset as usize;
    let Some(udp_header) = packet_frame.get(l4..l4.checked_add(8).unwrap_or(usize::MAX)) else {
        return false;
    };
    let udp_len = u16::from_be_bytes([udp_header[4], udp_header[5]]) as usize;
    if udp_len < 8 + 12 {
        return false;
    }
    let Some(udp_end) = l4.checked_add(udp_len) else {
        return false;
    };
    let Some(dns_end) = l4.checked_add(8 + 12) else {
        return false;
    };
    // `declared_end` is slice-clamped (`<= packet_frame.len()`), so this
    // subsumes the old capture bound while also rejecting UDP/DNS extents
    // past the IP-declared datagram end.
    if dns_end > udp_end || udp_end > declared_end {
        return false;
    }
    packet_frame
        .get(l4 + 8 + 2)
        .is_some_and(|flags_hi| (flags_hi & 0x80) != 0)
}

#[inline]
fn dns_nat_free(nat: &NatDecision) -> bool {
    nat.rewrite_src.is_none()
        && nat.rewrite_dst.is_none()
        && nat.rewrite_src_port.is_none()
        && nat.rewrite_dst_port.is_none()
        && !nat.nat64
        && !nat.nptv6
}

#[inline]
pub(super) fn dns_reply_fastpath_admit(
    forwarding: &ForwardingState,
    flow: &SessionFlow,
    nat: &NatDecision,
    packet_frame: &[u8],
    meta: UserspaceDpMeta,
) -> bool {
    allow_unsolicited_dns_reply(forwarding, flow)
        && dns_nat_free(nat)
        && dns_reply_qr_set(packet_frame, meta)
}

/// #14668: Junos-default illegal DNS reply — a session-miss UDP first
/// packet to port 53 whose parseable DNS header (declared-end bounded,
/// #10664) has QR=1, while `allow-dns-reply` is unset. Such a packet
/// must drop before session install and count as an illegal packet.
/// With `allow-dns-reply` set the check is skipped (the packet proceeds
/// through ordinary policy/session handling, including the src-port-53
/// sessionless fast path when that separately applies). A truncated or
/// unparseable DNS header fails `dns_reply_qr_set` closed and is NOT
/// illegal here — it takes normal session handling.
#[inline]
pub(super) fn dns_illegal_reply_drop(
    forwarding: &ForwardingState,
    flow: &SessionFlow,
    packet_frame: &[u8],
    meta: UserspaceDpMeta,
) -> bool {
    !forwarding.allow_dns_reply
        && super::forwarding::is_dns_query_port_flow(flow)
        && dns_reply_qr_set(packet_frame, meta)
}

pub(super) fn is_pressure_shed_shared_unreplied(
    current: &SyncedSessionEntry,
    shed: &crate::session::PressureShedSession,
) -> bool {
    // #12862: decision + opening state alone cannot distinguish the victim
    // incarnation from a same-tuple replacement another worker installed
    // (structurally identical decisions exist for no-NAT/static-NAT flows).
    // The install-stamped identity subset fences the incarnation; the
    // comparison runs inside the shared-removal lock, so the entry judged
    // is the entry removed.
    // #16019: the shared entry carries no reply counters, so the state
    // arm is protocol-shaped: TCP fences on handshake state 1..=3
    // (Opening/HandshakePending/SynAckFirstPending, never Established);
    // non-TCP carries handshake state 0 by construction
    // (`tcp_handshake_state_wire`) and the session_id/decision/metadata
    // fence above is the incarnation guard.
    // #16019 fold: peer-synced rows are never shed from shared — a
    // SyncImport/SharedMaterialize/WorkerLocalImport row means this
    // node (or a sibling worker) holds the flow as replicated state
    // whose reply evidence lives outside the shedding worker's local
    // counters; only local-origin rows may be removed here.
    current.session_id == shed.session_id
        && current.decision == shed.decision
        && current.metadata.is_reverse == shed.is_reverse
        && current.metadata.ingress_zone == shed.ingress_zone
        && current.metadata.egress_zone == shed.egress_zone
        && current.metadata.ingress_zone_check == shed.ingress_zone_check
        && current.metadata.egress_zone_check == shed.egress_zone_check
        && current.metadata.ingress_ifindex == shed.ingress_ifindex
        && current.metadata.ingress_vlan_id == shed.ingress_vlan_id
        && current.metadata.owner_rg_id == shed.owner_rg_id
        && current.metadata.policy_id == shed.policy_id
        && !current.origin.is_peer_synced()
        && (current.key.protocol != crate::ip_proto::PROTO_TCP
            || matches!(current.tcp_handshake_state, 1..=3))
}

#[inline]
fn should_record_rx_descriptor_telemetry(is_injected: bool, was_replay: bool) -> bool {
    !is_injected && !was_replay
}

/// #15111/#16619: take the inbound persistent lease hold once the final NAT
/// decision is known. Skipped only for NAT64/NPTv6 (unchanged exemptions).
///
/// #16619: a composed `rewrite_src` must NOT skip the hold. The premise that
/// "SNAT joined the lease via active_flows" is false for an inbound
/// persistent session: the SNAT allocation in the poll loop is keyed by the
/// remote's source (`nat/source/keys.rs` — the flow's `src_ip`/`src_port` is
/// the remote), so it joins (or mints) the *remote's* lease, never the
/// internal host's lease admitted by `persistent_inbound_lookup`. The
/// internal host's lease key is exactly the stored `hold` argument; take the
/// hold whenever that lookup admitted the flow and the final decision still
/// carries its `rewrite_dst`, regardless of `rewrite_src`. Release stays
/// exact for this arm: `release_persistent_inbound_for_session` re-derives
/// the same internal endpoint from the session's `rewrite_dst`.
pub(super) fn acquire_persistent_inbound_hold(
    forwarding: &crate::afxdp::ForwardingState,
    hold: Option<crate::nat::PersistentSourceKey>,
    decision_nat: crate::nat::NatDecision,
    now_ns: u64,
) -> Option<crate::nat::PersistentLeaseHold> {
    let key = hold?;
    if decision_nat.rewrite_dst.is_none() || decision_nat.nat64 || decision_nat.nptv6 {
        return None;
    }
    for rule in &forwarding.source_nat_rules {
        if rule.pool_mode
            && let Some(hold) = rule
                .pool_allocator
                .acquire_persistent_inbound_with_hold(key, now_ns)
        {
            return Some(hold);
        }
    }
    None
}

/// Roll back a reference already acquired from a recorded owner.
pub(super) fn rollback_recorded_persistent_inbound_hold(
    forwarding: &crate::afxdp::ForwardingState,
    hold: Option<crate::nat::PersistentLeaseHold>,
    now_ns: u64,
) {
    let Some(hold) = hold else {
        return;
    };
    crate::nat::rollback_recorded_persistent_inbound(
        &forwarding.source_nat_rules,
        Some(hold),
        now_ns,
    );
}

/// #19299: single-consume ownership guard for a persistent-NAT inbound lease
/// hold acquired during one session-miss descriptor iteration.
///
/// Structural invariants (zero heap, zero locks, zero release overhead):
/// - Cannot be constructed from an unacquired lookup key
///   (`PersistentSourceKey`); only [`Self::acquire`] can mint it after
///   incrementing `inbound_flows`.
/// - Non-`Copy`, non-`Clone`: every exit either transfers ownership to a
///   committed session via [`Self::commit`] or rolls back the exact recorded
///   `(allocator_id, incarnation)` hold at most once via [`Self::rollback`].
/// - In debug/test builds, dropping an unconsumed hold panics immediately so
///   no future refusal exit can silently leak an acquired reference.
#[derive(Debug)]
pub(super) struct AcquiredPersistentInboundHold {
    hold: Option<crate::nat::PersistentLeaseHold>,
}

impl AcquiredPersistentInboundHold {
    #[inline]
    pub(super) fn acquire(
        forwarding: &crate::afxdp::ForwardingState,
        candidate_key: Option<crate::nat::PersistentSourceKey>,
        decision_nat: crate::nat::NatDecision,
        now_ns: u64,
    ) -> Self {
        Self {
            hold: acquire_persistent_inbound_hold(forwarding, candidate_key, decision_nat, now_ns),
        }
    }

    #[inline]
    pub(super) fn commit(&mut self) -> Option<crate::nat::PersistentLeaseHold> {
        self.hold.take()
    }

    #[inline]
    pub(super) fn rollback(&mut self, forwarding: &crate::afxdp::ForwardingState, now_ns: u64) {
        if let Some(hold) = self.hold.take() {
            rollback_recorded_persistent_inbound_hold(forwarding, Some(hold), now_ns);
        }
    }
}

impl Drop for AcquiredPersistentInboundHold {
    #[inline]
    fn drop(&mut self) {
        debug_assert!(
            self.hold.is_none(),
            "AcquiredPersistentInboundHold dropped without commit() or rollback()"
        );
    }
}
// #17190 fold (B3): the routed-pair store (`note_admission_to_zone` below)
// is restored loop-visible state, NOT the burn-down's inert
// `let _ = &to_zone_id`. On this path the finalized-resolution store
// overwrites it before any read, so the dead-store deny fires — but
// `admission_to_zone` is only ever read under `== 0` guards across
// descriptor iterations, and the store keeps the routed pair's value in
// place for any early-read path. Restructuring it away (deleting the
// store, or a read-back alias) would reintroduce the stale-zone bug; the
// reviewers' agreed resolution is to keep the store and exempt exactly
// this one assignment. The exemption is scoped to the tiny helper below:
// no fn-wide allow remains, so every other store in
// `poll_binding_process_descriptor_with_injection` stays under the deny.
#[allow(unused_assignments)]
#[inline]
fn note_admission_to_zone(slot: &mut u32, to_zone_id: u32) {
    *slot = to_zone_id;
}

/// #18560: the direction of a generation-mismatch stamp against the worker's
/// validation: `Some(true)` AHEAD, `Some(false)` BEHIND, `None` for any other
/// disposition. A config mismatch decides on the config generation; a FIB
/// mismatch (config equal) on the FIB generation.
#[inline]
pub(in crate::afxdp) fn mismatch_stamp_ahead(
    disposition: PacketDisposition,
    meta: UserspaceDpMeta,
    validation: ValidationState,
) -> Option<bool> {
    match disposition {
        PacketDisposition::ConfigGenerationMismatch => {
            Some(meta.config_generation > validation.config_generation)
        }
        PacketDisposition::FibGenerationMismatch => {
            Some(meta.fib_generation > validation.fib_generation)
        }
        _ => None,
    }
}

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "#18560: production polls through poll_binding_process_descriptor_in_view; this wrapper keeps the test harnesses on the current view"
    )
)]
pub(super) fn poll_binding_process_descriptor_with_injection(
    binding: &mut BindingWorker,
    binding_index: usize,
    left: &mut [BindingWorker],
    right: &mut [BindingWorker],
    area: &UmemAreaHandle,
    available: u32,
    injected_packet: Option<(Vec<u8>, UserspaceDpMeta)>,
    sessions: &mut SessionTable,
    screen: &mut ScreenState,
    validation: ValidationState,
    now_ns: u64,
    now_secs: u64,
    ha_startup_grace_until_secs: u64,
    // #6211 F2: no longer inert. The packet-path rollbacks and the synced-hit
    // purge below release allocator reservations that a peer-synced session
    // holds on EVERY worker, so each must drop only THIS worker's holder bit.
    //
    // #6522: it is also the holder RECORDED when this worker's packet path
    // ALLOCATES a pool source-NAT / NAT64 translation. The resulting session is
    // replicated to every sibling worker, each of which reserves against the
    // same allocator record, so an allocation that does not name its own owner
    // ends up with a holder mask covering every worker EXCEPT the one
    // forwarding.
    worker_id: u32,
    conntrack_v4_fd: c_int,
    conntrack_v6_fd: c_int,
    worker_ctx: &WorkerContext,
    telemetry: &mut TelemetryContext,
) {
    poll_binding_process_descriptor_in_view(
        binding,
        binding_index,
        left,
        right,
        area,
        available,
        injected_packet,
        sessions,
        screen,
        validation,
        now_ns,
        now_secs,
        ha_startup_grace_until_secs,
        worker_id,
        conntrack_v4_fd,
        conntrack_v6_fd,
        worker_ctx,
        telemetry,
        PassView::current(),
        None,
        None,
    );
}

/// #18560: the descriptor pass under an explicit forwarding view (`PassView`).
/// `worker_ctx.forwarding` and `validation` must be that view's pair.
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(super) fn poll_binding_process_descriptor_in_view(
    binding: &mut BindingWorker,
    binding_index: usize,
    left: &mut [BindingWorker],
    right: &mut [BindingWorker],
    area: &UmemAreaHandle,
    available: u32,
    injected_packet: Option<(Vec<u8>, UserspaceDpMeta)>,
    sessions: &mut SessionTable,
    screen: &mut ScreenState,
    validation: ValidationState,
    now_ns: u64,
    now_secs: u64,
    ha_startup_grace_until_secs: u64,
    // #6211 F2: no longer inert. The packet-path rollbacks and the synced-hit
    // purge below release allocator reservations that a peer-synced session
    // holds on EVERY worker, so each must drop only THIS worker's holder bit.
    //
    // #6522: it is also the holder RECORDED when this worker's packet path
    // ALLOCATES a pool source-NAT / NAT64 translation. The resulting session is
    // replicated to every sibling worker, each of which reserves against the
    // same allocator record, so an allocation that does not name its own owner
    // ends up with a holder mask covering every worker EXCEPT the one
    // forwarding.
    worker_id: u32,
    conntrack_v4_fd: c_int,
    conntrack_v6_fd: c_int,
    worker_ctx: &WorkerContext,
    telemetry: &mut TelemetryContext,
    pass: PassView<'_>,
    mut eager_fib: Option<crate::afxdp::EagerFibAdoption<'_>>,
    observability: Option<&crate::afxdp::ObservabilityHub>,
) {
    // #7212: publish the generation this pass forwards under BEFORE any packet
    // is processed, so a session installed during the pass is stamped with the
    // SAME `ValidationState` its admitting filter verdict was computed against,
    // and the established-hit revalidation compares against that same value. One
    // u64 store per binding per tick.
    // #18560: a held pass (packets stamped with a view this worker has left)
    // must NOT move the session table's revalidation stamps back to that
    // view. The table is single-versioned: stamping it with the old view made
    // every session (re-derived under the current one) stale for the pass, so
    // each held packet re-derived its route, filter and zone policy under the
    // OLD tables but the CURRENT HA state. On the node demoting an RG that
    // combination failed closed and the packets fell to the session-miss path
    // (loss test-failover: +12.2k session misses / strict-syn drops on the
    // former owner). Sessions keep the stamps of the last ordinary pass, so a
    // held packet is forwarded by its session's current decision.
    if !pass.held_pass {
        sessions.set_filter_revalidation_gen(validation.config_generation);
        // #11373: a session's cached route decision is valid only within the
        // current config/FIB pair. Publish the same validation read used by this
        // pass's metadata classifier before processing any descriptors.
        sessions.set_forwarding_revalidation_gen_with_neighbor(
            validation.config_generation,
            validation.fib_generation,
            validation.neighbor_generation,
        );
        // #8356: the zone-policy verdict's generation, published from the SAME
        // `ValidationState` in the SAME statement pair, so the two stamps can never
        // be compared against generations from different publishes. They stay
        // SEPARATE stamps — sharing one would let a filter ACCEPT re-stamp suppress
        // a pending policy re-derivation, and vice versa.
        sessions.set_policy_revalidation_phase(
            validation.config_generation,
            worker_ctx
                .forwarding
                .policy
                .scheduler_rules_expired_at(now_ns),
        );
        sessions.set_app_id_catalog_epoch(worker_ctx.forwarding.app_catalog.epoch());
    }
    // Skip `ArcSwap::load_full()` completely when 0 IPsec SAs are installed
    // (one L1 Acquire load on `has_sas`). When SAs are installed, load the
    // immutable SA payload once for this RX batch; if a Stage 11 ESP/NAT-T
    // packet arrives while empty, lazily load once so Stale vs Miss stays exact.
    let mut ipsec_sa_snapshot = if worker_ctx.forwarding.ipsec_sa.has_sas() {
        Some(worker_ctx.forwarding.ipsec_sa.load_snapshot())
    } else {
        None
    };
    let mut injected_desc = injected_packet.and_then(|(frame, meta)| {
        if frame.len() > crate::afxdp::UMEM_FRAME_SIZE as usize {
            crate::afxdp::wg_uncovered_forward::WG_UNCOVERED_QUEUE_SHED_TOTAL
                .fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let Some(addr) = binding.tx_pipeline.free_tx_frames.pop_front() else {
            crate::afxdp::wg_uncovered_forward::WG_UNCOVERED_QUEUE_SHED_TOTAL
                .fetch_add(1, Ordering::Relaxed);
            return None;
        };
        // SAFETY: `addr` came from this binding's free-TX frame pool, so the
        // offset belongs to this binding's UMEM and no other owner can access
        // it until the injected packet reaches the origin-aware recycle arm.
        let Some(dst) = (unsafe { area.area().slice_mut_unchecked(addr as usize, frame.len()) })
        else {
            binding.tx_pipeline.free_tx_frames.push_back(addr);
            crate::afxdp::wg_uncovered_forward::WG_UNCOVERED_QUEUE_SHED_TOTAL
                .fetch_add(1, Ordering::Relaxed);
            return None;
        };
        dst.copy_from_slice(&frame);
        Some((
            XdpDesc {
                addr,
                len: frame.len() as u32,
                options: 0,
            },
            meta,
        ))
    });
    let mut obs_batch = observability::PollBatchObs::begin(observability, binding, worker_id, now_ns);
    let rx_poll_t0 = obs_batch.start_stage();
    let mut received = binding.xsk.rx.receive(available);
    obs_batch.end_stage(crate::afxdp::stage_profile::ProfileStage::RxPoll, rx_poll_t0, u64::from(available));
    binding.scratch.scratch_recycle.clear();
    binding.scratch.scratch_post_recycles.clear();
    binding.scratch.scratch_forwards.clear();
    binding.scratch.scratch_rst_teardowns.clear();
    binding.scratch.scratch_rst_trigger_keeps.clear();
    let injected_addr = injected_desc.as_ref().map(|(desc, _)| desc.addr);
    binding.scratch.pmech_injected_replay_addrs.clear();
    let pmech_directory = crate::session::PMechSessionDirectory::global();
    // #18560: a held pass runs only the parked packets, under the view they
    // were stamped with. PMech replays wait for the next ordinary pass, which
    // judges them against the current view as before.
    if !pass.held_pass {
        binding.pending_pmech_replay.clear();
        pmech_replay::drain_pending_pmech_replays(
            &pmech_directory,
            &mut binding.pending_pmech_reverse,
            &mut binding.pending_pmech_replay,
            &mut binding.scratch.scratch_recycle,
            &mut binding.tx_pipeline.free_tx_frames,
        );
    }
    // Packets this pass re-parks (stamped with yet another left view) are
    // appended behind the ones it consumes; the consumed prefix is drained
    // after the loop, so the pre-sized buffer is never reallocated.
    let held_len = if pass.held_pass {
        binding.view_held.len()
    } else {
        0
    };
    let mut held_next = 0usize;
    let mut validation = validation;
    let mut parked_in_batch = false;
    // #18560: a held pass's flow-cache lookups compare only. Cleared below
    // before the pass returns, so no ordinary pass ever runs with it set.
    binding.flow.flow_cache.held_compare_only = pass.held_pass;
    // Phase 5: batch-local stack memos (O(1) HA activeness/lease lookup,
    // 1-entry ingress metadata memo, non-TLS policy hit and zone coalescers).
    let batch_ha = BatchHaTable::from_map(worker_ctx.ha_state);
    let mut ingress_memo = BatchIngressMemo::default();
    let mut policy_hit_coalescer = crate::policy::PolicyHitCoalescer::default();
    let mut zone_traffic_coalescer =
        crate::afxdp::zone_counters::BatchZoneTrafficCoalescer::default();
    // Batch-read peeked RX descriptors directly from `XskRingCons::ring` into
    // a stack array (avoiding per-packet C FFI) and issue N+3 software
    // prefetches for metadata + frame headers ahead of parsing.
    const RX_DESC_PREFETCH_LEAD: usize = 3;
    let mut rx_batch = [XdpDesc::default(); crate::afxdp::RX_BATCH_SIZE as usize];
    let mut rx_batch_len = received.copy_remaining_into(&mut rx_batch);
    let mut rx_batch_idx = 0usize;
    let prime_end = rx_batch_len.min(RX_DESC_PREFETCH_LEAD);
    for prefetched in &rx_batch[..prime_end] {
        prefetch_rx_descriptor(*prefetched, area);
    }
    loop {
        let mut deferred_syn_cookie_challenge: Option<crate::screen::SynCookieChallenge> = None;
        // #15243 (A60-01): a held packet that carries an owned inner frame
        // replays from those bytes; the native descriptor is recycled by
        // the ordinary `recycle_now` epilogue below (fail-closed if the
        // frame cannot be sliced into scratch).
        let mut replay_owned_frame: Option<Vec<u8>> = None;
        let (desc, injected_meta, is_injected, was_replay) = if held_next < held_len {
            // #18560: a parked native descriptor. Its RX telemetry was
            // recorded when it was first read.
            let (desc, meta) = binding.view_held[held_next];
            held_next += 1;
            (desc, Some(meta), false, true)
        } else if let Some(held) = (!pass.held_pass)
            .then(|| binding.pending_pmech_replay.pop_front())
            .flatten()
        {
            if held.is_injected {
                binding
                    .scratch
                    .pmech_injected_replay_addrs
                    .push(held.desc.addr);
            }
            replay_owned_frame = held.owned_frame;
            (held.desc, Some(held.meta), held.is_injected, true)
        } else if let Some((desc, meta)) = injected_desc.take() {
            (desc, Some(meta), true, false)
        } else if rx_batch_idx < rx_batch_len
            || (rx_batch_len > 0 && {
                received.consume(rx_batch_idx as u32);
                rx_batch_len = received.copy_remaining_into(&mut rx_batch);
                rx_batch_idx = 0;
                let prime_end = rx_batch_len.min(RX_DESC_PREFETCH_LEAD);
                for prefetched in &rx_batch[..prime_end] {
                    prefetch_rx_descriptor(*prefetched, area);
                }
                rx_batch_idx < rx_batch_len
            })
        {
            let desc = rx_batch[rx_batch_idx];
            if rx_batch_idx + RX_DESC_PREFETCH_LEAD < rx_batch_len {
                prefetch_rx_descriptor(rx_batch[rx_batch_idx + RX_DESC_PREFETCH_LEAD], area);
            }
            rx_batch_idx += 1;
            (desc, None, false, false)
        } else {
            break;
        };
        let mut parsed_meta = injected_meta;
        // #19059 (NEWER in-batch reseed guard): if this ordinary batch has
        // already parked at least one native descriptor for a held pass, stop
        // before processing a current-view (or eagerly-adoptable FIB-bump)
        // native descriptor. Running a newer-stamped packet in the same batch
        // would evict and re-seed the flow-cache entry before the held pass
        // drains the parked older packets (dropping up to 63 segments per flow
        // as NEWER held-misses and reordering new ahead of old). Put the
        // descriptor back onto the RX ring BEFORE recording any RX or metadata
        // telemetry; the next `poll_binding` iteration runs the held pass
        // while the old-generation flow-cache entries are still intact, and
        // the iteration after reads this descriptor and the rest of the ring
        // in FIFO order.
        if parked_in_batch && !pass.held_pass && !is_injected && !was_replay {
            if let Some(meta) = try_parse_metadata(area.area(), desc) {
                let disp = classify_metadata_with_l2(meta, validation, &worker_ctx.forwarding.l2);
                if disp == PacketDisposition::Valid
                    || (eager_fib.is_some()
                        && disp == PacketDisposition::FibGenerationMismatch
                        && meta.fib_generation > validation.fib_generation)
                {
                    // #19059: put back the most recently popped descriptor so
                    // `received.consume(rx_batch_idx)` releases only the
                    // consumed prefix and `Drop` cancels this descriptor and
                    // all following peeked descriptors back onto the RX ring.
                    rx_batch_idx -= 1;
                    break;
                }
                parsed_meta = Some(meta);
            }
        }
        if should_record_rx_descriptor_telemetry(is_injected, was_replay) {
            record_rx_descriptor_telemetry(desc, area, telemetry, worker_ctx);
        }
        let mut recycle_now = true;
        if let Some(meta) = parsed_meta.or_else(|| try_parse_metadata(area.area(), desc)) {
            // #18560: a held pass's packets were counted when first read.
            if !pass.held_pass {
                telemetry.counters.metadata_packets += 1;
            }
            let mut disposition =
                classify_metadata_with_l2(meta, validation, &worker_ctx.forwarding.l2);
            if disposition != PacketDisposition::Valid {
                // #19059 (AHEAD at FIB-only bumps): on an AHEAD FIB mismatch in an
                // ordinary native pass, check whether the coordinator published a
                // validation-only FIB advance over the exact same
                // `Arc<ForwardingState>` this worker already holds. Adopting it in
                // place preserves #6592 (same forwarding Arc, zero table tear) and
                // eliminates mid-tick/mid-batch AHEAD drops while staying strictly
                // fail-closed on any forwarding-Arc rotation, config change,
                // rollback, or spoofed ahead stamp. Guarded behind
                // `disposition != Valid` so the `Valid` hot path adds zero extra
                // compares/branches.
                if disposition == PacketDisposition::FibGenerationMismatch
                    && !pass.held_pass
                    && !is_injected
                    && !was_replay
                    && !parked_in_batch
                    && meta.fib_generation > validation.fib_generation
                    && let Some(eager) = eager_fib.as_mut()
                    && let Some(live) = crate::afxdp::try_adopt_validation_only_fib_advance(
                        eager.forwarding,
                        validation,
                        eager.shared_runtime,
                    )
                {
                    eager
                        .prev_views
                        .on_tick(validation, eager.forwarding, live, now_ns);
                    binding.seen_current_stamp = false;
                    for sibling in left.iter_mut().chain(right.iter_mut()) {
                        sibling.seen_current_stamp = false;
                    }
                    validation = live;
                    *eager.validation = live;
                    sessions.set_forwarding_revalidation_gen_with_neighbor(
                        live.config_generation,
                        live.fib_generation,
                        live.neighbor_generation,
                    );
                    disposition =
                        classify_metadata_with_l2(meta, validation, &worker_ctx.forwarding.l2);
                }
            }
            if disposition == PacketDisposition::Valid {
                telemetry.counters.validated_packets += 1;
                telemetry.counters.validated_bytes += desc.len as u64;
                // #18560: early release of retained views (`PrevViews::
                // release_if_drained`). Branch-free; a held pass validates
                // under a LEFT view, an injected packet never came off the
                // ring, so neither counts.
                binding.seen_current_stamp |= !is_injected & !pass.held_pass;
                // SAFETY: per the `area` contract in this function's
                // header comment.
                //
                // #15243 (A60-01): a replayed held packet that carries an
                // owned inner frame must be parsed from those bytes, not
                // from the outer UMEM frame its descriptor still
                // references. The owned bytes live in
                // `replay_scratch_frame` for the rest of the pass; the
                // native descriptor is recycled by the ordinary epilogue.
                let replay_scratch_frame: Vec<u8>;
                let raw_frame = if let Some(owned) = replay_owned_frame.take() {
                    replay_scratch_frame = owned;
                    replay_scratch_frame.as_slice()
                } else if let Some(slice) = area.area().slice(desc.addr as usize, desc.len as usize)
                {
                    slice
                } else {
                    telemetry.counters.cold().umem_slice_dropped += 1;
                    binding.scratch.scratch_recycle.push(desc.addr);
                    continue;
                };
                obs_batch.capture_rx(binding.ifindex, binding.queue_id, raw_frame);
                // #19575: native userspace L2 switching & IRB/BVI termination.
                // Zero-overhead fast bypass when no bridge domains are configured
                // (`l2.has_bridge_domains == false` is a single predicted-not-taken branch).
                let mut bvi_untagged_frame: Option<Vec<u8>> = None;
                let mut bvi_ingress_ifindex: Option<i32> = None;
                let mut meta = meta;
                if !is_injected && worker_ctx.forwarding.l2.has_bridge_domains {
                    match l2_bridge::try_handle_l2_ingress(
                        left,
                        binding.ifindex,
                        &mut binding.tx_pipeline,
                        &binding.live,
                        right,
                        raw_frame,
                        meta,
                        now_ns,
                        now_secs,
                        &batch_ha,
                        worker_ctx,
                    ) {
                        l2_bridge::L2PollOutcome::NotBridged => {}
                        l2_bridge::L2PollOutcome::Consumed => {
                            binding.scratch.scratch_recycle.push(desc.addr);
                            continue;
                        }
                        l2_bridge::L2PollOutcome::BviTerminate {
                            irb_ifindex,
                            untagged_frame,
                        } => {
                            bvi_ingress_ifindex = Some(irb_ifindex);
                            meta.ingress_ifindex = irb_ifindex as u32;
                            meta.ingress_vlan_id = 0;
                            meta.ingress_vlan_present = 0;
                            if let Some(untagged) = untagged_frame {
                                if meta.l3_offset >= 18 {
                                    meta.l3_offset -= 4;
                                }
                                if meta.l4_offset >= 18 {
                                    meta.l4_offset -= 4;
                                }
                                if meta.payload_offset >= 18 {
                                    meta.payload_offset -= 4;
                                }
                                meta.pkt_len = untagged.len().min(u16::MAX as usize) as u16;
                                bvi_untagged_frame = Some(untagged);
                            }
                        }
                    }
                }
                // #19575: non-IP/ARP (`addr_family == 0`) frames admitted by
                // `classify_metadata_with_l2` on BD ports MUST NOT enter L3 parsing if
                // `try_handle_l2_ingress` declined to consume them.
                if meta.addr_family as i32 != libc::AF_INET
                    && meta.addr_family as i32 != libc::AF_INET6
                    && meta.addr_family != crate::mpls::AF_MPLS_FAMILY
                {
                    binding
                        .live
                        .unsupported_packets
                        .fetch_add(1, Ordering::Relaxed);
                    binding.scratch.scratch_recycle.push(desc.addr);
                    continue;
                }
                let pre_decap_frame = bvi_untagged_frame.as_deref().unwrap_or(raw_frame);
                // #11669: drop embedded-v4 identities before native ingress
                // guards can recycle the descriptor without reaching the
                // mapped-v6 gate. Tunnel plaintext is checked again after
                // decapsulation below.
                if !is_injected && ipv6_frame_has_v4_mapped_or_compat(pre_decap_frame, meta.addr_family) {
                    let wg_underlay = crate::afxdp::wg::decap::is_wg_underlay_frame(
                        pre_decap_frame,
                        meta,
                        worker_ctx.forwarding,
                    );
                    if !wg_underlay {
                        telemetry.counters.cold().v4_mapped_ipv6_dropped += 1;
                        binding.scratch.scratch_recycle.push(desc.addr);
                        continue;
                    }
                }
                // #10313/#10656/#11297: reject unknown VLAN identities and
                // VID 0 on a tagged-only ingress bind at the common boundary.
                // This guard must also run when no 802.1Q tag is present:
                // untagged and priority-tagged frames both carry VID 0, and
                // neither may observe the parent's fallback zone on a
                // tagged-only trunk. The check precedes destination
                // classification, ARP/NDP learning, tunnel decapsulation,
                // flow-cache lookup, session lookup, screen evaluation, and
                // policy/NAT consumers.
                //
                // For unknown nonzero VIDs, the pre-routing scope helper still
                // preserves the physical config name for from-interface
                // diagnostics while forcing its zone empty. VID 0 is stopped
                // here before that scope can consume the parent's fallback.
                // #10597: injected WG records arrive post-decap with logical
                // ingress; the native link-layer guards below are bypassed.
                let native_ingress_memo = if !is_injected && bvi_ingress_ifindex.is_none() {
                    Some(ingress_memo.resolve(
                        worker_ctx.forwarding,
                        meta.ingress_ifindex as i32,
                        meta.ingress_vlan_id,
                    ))
                } else {
                    None
                };
                if let Some(memo) = native_ingress_memo
                    && memo.unknown_vlan
                {
                    telemetry.counters.cold().unknown_vlan_dropped += 1;
                    binding.scratch.scratch_recycle.push(desc.addr);
                    continue;
                }
                let mut logical_ingress_ifindex = if let Some(irb_ifx) = bvi_ingress_ifindex {
                    irb_ifx
                } else {
                    match native_ingress_memo {
                        Some(memo) => memo.logical_ifindex,
                        None => resolve_ingress_logical_ifindex(
                            worker_ctx.forwarding,
                            meta.ingress_ifindex as i32,
                            meta.ingress_vlan_id,
                        )
                        .unwrap_or(meta.ingress_ifindex as i32),
                    }
                };
                let fabric_link_ingress = native_ingress_memo.is_some_and(|m| m.fabric_link_ingress);
                if let Some(memo) = native_ingress_memo
                    && !memo.dst_mac_accepted(pre_decap_frame)
                {
                    telemetry.counters.cold().dst_mac_dropped += 1;
                    binding.scratch.scratch_recycle.push(desc.addr);
                    continue;
                }
                // Stage 5 is deliberately pre-L3: ARP/NDP neighbor learning is
                // link-layer control-plane state, before fabric zone-stamp
                // adjudication. Stage 9 gates routed payload/session identity
                // and suppresses the later IP-source learn; moving this stage
                // behind it would strand fabric-link neighbor discovery.
                // #946 Phase 1 stage 5: ARP / NDP link-layer
                // classification. ARP frames recycle without
                // transiting; NDP NA learns and falls through.
                if !is_injected
                    && matches!(
                        stage_link_layer_classify(
                            pre_decap_frame,
                            meta,
                            now_ns,
                            &mut binding.neigh_program_limiter,
                            worker_ctx,
                        ),
                        StageOutcome::RecycleAndContinue
                    )
                {
                    binding.scratch.scratch_recycle.push(desc.addr);
                    continue;
                }
                // #19577 stage 5b: native MPLS label switching (0x8847/0x8848).
                // Zero fast-path overhead when MPLS is disabled: inline bool on
                // ForwardingState + inline EtherType check before cold stage call.
                let mut mpls_disposed: Option<(UserspaceDpMeta, Vec<u8>, Option<(String, u32)>)> =
                    None;
                if worker_ctx.forwarding.has_mpls
                    && !is_injected
                    && crate::mpls::is_mpls_frame_inline(raw_frame)
                {
                    match crate::afxdp::mpls_stage::stage_mpls_ingress(
                        raw_frame,
                        meta,
                        logical_ingress_ifindex,
                        desc,
                        binding.queue_id,
                        now_secs,
                        &batch_ha,
                        worker_ctx.dynamic_neighbors,
                        worker_ctx.forwarding,
                        &mut binding.tx_pipeline,
                        &mut binding.scratch.scratch_forwards,
                    ) {
                        crate::afxdp::mpls_stage::MplsStageOutcome::NotMpls => {}
                        crate::afxdp::mpls_stage::MplsStageOutcome::HandledRecycle => {
                            binding.scratch.scratch_recycle.push(desc.addr);
                            continue;
                        }
                        crate::afxdp::mpls_stage::MplsStageOutcome::Forwarded => {
                            continue;
                        }
                        crate::afxdp::mpls_stage::MplsStageOutcome::DisposeToIp {
                            meta: mpls_meta,
                            frame: mpls_frame,
                            vrf_table,
                            table_id,
                        } => {
                            let vrf = vrf_table.map(|t| (t, table_id));
                            mpls_disposed = Some((mpls_meta, mpls_frame, vrf));
                        }
                    }
                } else if meta.addr_family == crate::mpls::AF_MPLS_FAMILY && !is_injected {
                    // MPLS frame arrived while MPLS is disabled (or non-MPLS EtherType stamped AF_MPLS):
                    // drop & recycle fail-closed instead of feeding into IPv4/IPv6 parsers.
                    binding.scratch.scratch_recycle.push(desc.addr);
                    continue;
                }
                // Preserve the original native-frame packet type across
                // tunnel parsing; gates below apply only while the packet
                // still has its native, non-owned frame.
                let l2_group_unicast_ip = !is_injected
                    && crate::afxdp::forwarding::ingress_l2_group_unicast_ip(
                        worker_ctx.forwarding,
                        pre_decap_frame,
                        meta,
                    );
                // #946 Phase 1 stage 6: native GRE decap. Caller
                // binds the active slice locally; helper does NOT
                // return the slice (would be self-referential).
                // `owned_packet_frame` MUST be `mut` — deferred
                // stage-12+ code at lines below calls `.take()`.
                // #10597: injected WG plaintext arrives decapped; the
                // synthetic frame becomes the owned packet directly.
                // A passing underlay gate already owns this outer packet's
                // filter side effects. Preserve its acceptance and PBR result
                // only if decap construction falls back to the raw outer frame.
                let mut tunnel_outer_filter_charged = false;
                let mut tunnel_outer_filter_accepted = false;
                let mut tunnel_outer_pbr_route_override = None;
                let mut gre_buffered = false;
                let mut mpls_vrf_disposition: Option<(String, u32)> = None;
                let (mut meta, mut owned_packet_frame, outer_input_filter_drop) = if let Some((
                    mpls_meta,
                    mpls_frame,
                    mpls_vrf,
                )) = mpls_disposed
                {
                    mpls_vrf_disposition = mpls_vrf;
                    (mpls_meta, Some(mpls_frame), false)
                } else if is_injected {
                    (meta, Some(pre_decap_frame.to_vec()), false)
                } else {
                    let stage = {
                        let mut input_filter_allows =
                            |outer_frame: &[u8], outer_meta: UserspaceDpMeta| {
                                match filter::enforce_tunnel_outer_input_filter(
                                    &mut binding.tx_pipeline,
                                    worker_ctx.forwarding,
                                    worker_ctx.event_stream,
                                    binding.ifindex,
                                    outer_frame,
                                    outer_meta,
                                    telemetry.counters,
                                    now_ns,
                                ) {
                                    filter::TunnelOuterInputFilterOutcome::NotEvaluated => true,
                                    filter::TunnelOuterInputFilterOutcome::Rejected => false,
                                    filter::TunnelOuterInputFilterOutcome::Accepted {
                                        route_outcome,
                                        policer_charged,
                                    } => {
                                        tunnel_outer_filter_accepted = true;
                                        tunnel_outer_filter_charged = policer_charged;
                                        if route_outcome.pbr_matched {
                                            tunnel_outer_pbr_route_override =
                                                Some(route_outcome.route_override);
                                        }
                                        true
                                    }
                                }
                            };
                        stage_native_gre_decap(
                            pre_decap_frame,
                            meta,
                            worker_ctx.forwarding,
                            &mut binding.gre_reassembler,
                            now_ns,
                            &mut input_filter_allows,
                        )
                    };
                    match stage {
                        crate::afxdp::poll_stages::GreDecapStage::Decapped(m, f) => {
                            (m, Some(f), false)
                        }
                        crate::afxdp::poll_stages::GreDecapStage::NotGre(m) => (m, None, false),
                        crate::afxdp::poll_stages::GreDecapStage::FilterDropped => {
                            (meta, None, true)
                        }
                        crate::afxdp::poll_stages::GreDecapStage::Buffered => {
                            gre_buffered = true;
                            (meta, None, false)
                        }
                    }
                };
                if gre_buffered {
                    binding.scratch.scratch_recycle.push(desc.addr);
                    continue;
                }
                if outer_input_filter_drop {
                    telemetry.counters.touched = true;
                    binding.scratch.scratch_recycle.push(desc.addr);
                    continue;
                }
                // #8274 step 3 — stage 6b: WireGuard transport-data decap.
                //
                // Runs only when GRE did not already claim the frame: a packet
                // is one tunnel's or the other's, never both, and re-entering
                // decap on an already-decapsulated inner would adjudicate a
                // synthesized frame as if it were an outer datagram.
                //
                // Everything downstream then sees the INNER packet — flow
                // parse, screen, session, policy, NAT, forward build — which is
                // the entire point of the issue: an authenticated peer's inner
                // plaintext is adjudicated under the tunnel's logical ingress
                // zone instead of being written to the wgN TUN for the kernel
                // to forward with no zone policy at all.
                if !is_injected && owned_packet_frame.is_none() {
                    let mut wg_buffered = false;
                    let (wg_meta, wg_frame, wg_filter_drop) = {
                        let mut input_filter_allows =
                            |outer_frame: &[u8], outer_meta: UserspaceDpMeta| {
                                match filter::enforce_tunnel_outer_input_filter(
                                    &mut binding.tx_pipeline,
                                    worker_ctx.forwarding,
                                    worker_ctx.event_stream,
                                    binding.ifindex,
                                    outer_frame,
                                    outer_meta,
                                    telemetry.counters,
                                    now_ns,
                                ) {
                                    filter::TunnelOuterInputFilterOutcome::NotEvaluated => true,
                                    filter::TunnelOuterInputFilterOutcome::Rejected => false,
                                    filter::TunnelOuterInputFilterOutcome::Accepted {
                                        route_outcome,
                                        policer_charged,
                                    } => {
                                        tunnel_outer_filter_accepted = true;
                                        tunnel_outer_filter_charged = policer_charged;
                                        if route_outcome.pbr_matched {
                                            tunnel_outer_pbr_route_override =
                                                Some(route_outcome.route_override);
                                        }
                                        true
                                    }
                                }
                            };
                        match stage_wg_decap(
                            pre_decap_frame,
                            meta,
                            worker_ctx.forwarding,
                            &binding.wg_scratch,
                            &mut binding.gre_reassembler,
                            now_ns,
                            &mut input_filter_allows,
                        ) {
                            crate::afxdp::poll_stages::WgDecapStage::Decapped(m, f) => {
                                (m, Some(f), false)
                            }
                            crate::afxdp::poll_stages::WgDecapStage::NotWg(m) => (m, None, false),
                            crate::afxdp::poll_stages::WgDecapStage::FilterDropped => {
                                (meta, None, true)
                            }
                            crate::afxdp::poll_stages::WgDecapStage::Buffered => {
                                wg_buffered = true;
                                (meta, None, false)
                            }
                        }
                    };
                    if wg_buffered {
                        binding.scratch.scratch_recycle.push(desc.addr);
                        continue;
                    }
                    if wg_filter_drop {
                        telemetry.counters.touched = true;
                        binding.scratch.scratch_recycle.push(desc.addr);
                        continue;
                    }
                    if wg_frame.is_some() {
                        meta = wg_meta;
                        owned_packet_frame = wg_frame;
                    }
                }
                // #19575: if tagged-VLAN IRB BVI termination stripped an outer tag and
                // neither GRE nor WG replaced the frame, promote the untagged bytes to
                // `owned_packet_frame` so downstream flow-cache / PendingForwardFrame /
                // pending_neigh NEVER pair decremented `meta.l3_offset = 14` with the
                // original tagged UMEM buffer.
                if owned_packet_frame.is_none()
                    && let Some(untagged) = bvi_untagged_frame.take()
                {
                    owned_packet_frame = Some(untagged);
                }
                if owned_packet_frame.is_some() {
                    // The underlay gate applies to the outer packet only; a
                    // successful decap continues with the inner packet's own
                    // filter and route decision. Refresh logical ingress because
                    // decap rebinds `meta.ingress_ifindex` / `ingress_vlan_id`.
                    tunnel_outer_filter_accepted = false;
                    tunnel_outer_filter_charged = false;
                    tunnel_outer_pbr_route_override = None;
                    logical_ingress_ifindex = resolve_ingress_logical_ifindex(
                        worker_ctx.forwarding,
                        meta.ingress_ifindex as i32,
                        meta.ingress_vlan_id,
                    )
                    .unwrap_or(meta.ingress_ifindex as i32);
                }
                let packet_frame = owned_packet_frame.as_deref().unwrap_or(raw_frame);
                if owned_packet_frame.is_some() {
                    obs_batch.capture_tunnel_in(logical_ingress_ifindex, binding.queue_id, packet_frame, meta.l3_offset);
                }
                // #10686: mapped/compatible native frames were checked before
                // the tagged-ingress early return; this remaining path checks
                // decapsulated frames and injected WG plaintext.
                if (is_injected || owned_packet_frame.is_some())
                    && ipv6_frame_has_v4_mapped_or_compat(packet_frame, meta.addr_family)
                {
                    telemetry.counters.cold().v4_mapped_ipv6_dropped += 1;
                    binding.scratch.scratch_recycle.push(desc.addr);
                    continue;
                }
                // #946 Phase 1 stage 9: classify fabric ingress after tunnel
                // decapsulation, but before stage 7+8 can learn a source
                // neighbor. Short-circuit completely for native non-fabric
                // ingress when `native_ingress_memo` already proved neither
                // fabric link nor fabric overlay.
                let FabricIngressOutcome {
                    ingress_zone_override,
                    ingress_nat_scope_ifindex,
                    packet_fabric_ingress,
                    invalid_zone_stamp,
                    ambiguous_zone,
                    ambiguous_scope_ifindex,
                } = if owned_packet_frame.is_none()
                    && native_ingress_memo
                        .is_some_and(|m| !m.fabric_link_ingress && !m.is_fabric_overlay)
                {
                    meta.fabric_ingress_ifindex = 0;
                    FabricIngressOutcome {
                        ingress_zone_override: None,
                        ingress_nat_scope_ifindex: None,
                        packet_fabric_ingress: false,
                        invalid_zone_stamp: false,
                        ambiguous_zone: None,
                        ambiguous_scope_ifindex: None,
                    }
                } else {
                    let known_is_fabric_overlay = if owned_packet_frame.is_none() {
                        native_ingress_memo.map(|m| m.is_fabric_overlay)
                    } else {
                        None
                    };
                    stage_classify_fabric_ingress_with_overlay(
                        packet_frame,
                        &mut meta,
                        now_secs,
                        worker_ctx,
                        known_is_fabric_overlay,
                    )
                };
                // #12865: the admission-resolved destination zone, captured
                // at each gated zone-pair computation before any fabric
                // redirect replaces the resolution. Zone counters credit
                // this, never the redirect transport's zone.
                let mut admission_to_zone: u32 = 0;
                // #11061: an invalid zone stamp is not the legacy "unstamped"
                // case. Drop it before neighbor/session/cache lookup so stale
                // or forged identity cannot collapse to routing domain 0 / MAIN.
                if invalid_zone_stamp {
                    telemetry.counters.record_invalid_fabric_stamp_drop();
                    binding.scratch.scratch_recycle.push(desc.addr);
                    continue;
                }
                // #11061: a physical/overlay fabric arrival without a validated
                // stamp has no trustworthy tenant identity on an RI deployment.
                // The explicit flow knob is the rolling-upgrade compatibility
                // opt-in; single-table nodes retain their pre-RI behavior.
                let absent_fabric_ingress_suspect = worker_ctx.forwarding.has_routing_domains
                    && !worker_ctx.forwarding.allow_unstamped_fabric_ingress
                    && (fabric_link_ingress || packet_fabric_ingress)
                    && ingress_zone_override.is_none()
                    && ambiguous_zone.is_none();
                // #10670: preserve the validated #6458 stamp for session-hit
                // authority. New-flow policy uses a separate RG-gated copy;
                // a session hit must still judge the peer's claimed arrival
                // zone when that new-flow gate declines the stamp. #15925:
                // ambiguous stamps carry the same raw arrival claim: judge
                // it here without promoting it for new-flow policy.
                let fabric_arrival_zone = if packet_fabric_ingress {
                    ingress_zone_override.or(ambiguous_zone)
                } else {
                    None
                };
                let mut fabric_ingress_for_session = packet_fabric_ingress;
                // #946 Phase 1 stage 7+8: parse session flow and perform the
                // pre-policy source-side neighbor learn. That learn is
                // create-only for an existing binding; the overwrite-capable
                // source-MAC update runs only after the packet's admission
                // path succeeds below.
                // `learn_from_live_frame` MUST be
                // `owned_packet_frame.is_none()` — preserves the
                // GRE guard at the original line 113 (neighbor learning uses
                // the live UMEM Ethernet frame, so the source MAC is the
                // outer host's and not the GRE tunnel egress).
                let parse_t0 = obs_batch.start_stage();
                let mut parsed_l3_info = crate::afxdp::frame::ParsedPacketL3Info::default();
                let mut flow = stage_parse_flow_and_learn(
                    area.area(),
                    desc,
                    packet_frame,
                    meta,
                    !is_injected && owned_packet_frame.is_none() && !absent_fabric_ingress_suspect,
                    now_ns,
                    &mut binding.last_learned_neighbor,
                    worker_ctx,
                    Some(&mut parsed_l3_info),
                );
                obs_batch.end_stage(crate::afxdp::stage_profile::ProfileStage::Parse, parse_t0, 1);
                let mut pkt_trace = obs_batch.start_trace(
                    logical_ingress_ifindex, binding.queue_id, meta, flow.as_ref(), owned_packet_frame.is_some(),
                );
                // #7699 stage 7b: THE PPTP DATA-CHANNEL RESOLVE.
                //
                // It cannot live inside the stage above, which takes
                // `&WorkerContext`: the association table is per-worker state on
                // `SessionTable`, broadcast to every worker at install so the
                // packet path reads it without a lock. This is the one point in
                // the loop where the frame and `&mut sessions` are both in
                // scope, which is why the join is here rather than beside its
                // sibling.
                //
                // Gated on `flow.is_none()` so it is purely ADDITIVE: a packet
                // that already has an identity is untouched, and a version-1
                // GRE packet is flowless today, so the only reachable change is
                // flowless -> identified. #15655: gated on the PPTP ALG being
                // enabled (`security alg pptp disable` clears it), NOT on
                // `gre-performance-acceleration` — that knob governs RFC 2890
                // keyed GRE only, and coupling PPTP to it left the default
                // PPTP ALG inert.
                if flow.is_none() && worker_ctx.forwarding.pptp_enabled() {
                    // #16055: resolve in the SAME domain stage 9b will
                    // re-key this flow to (the claimed fabric zone's
                    // domain, ambiguous included), not the bare
                    // fabric-link ingress domain. See
                    // `pptp_resolve_routing_domain`.
                    let routing_domain = pptp_resolve_routing_domain(
                        worker_ctx.forwarding,
                        meta.ingress_ifindex as i32,
                        meta.ingress_vlan_id,
                        packet_fabric_ingress,
                        ingress_zone_override,
                        ambiguous_zone,
                        absent_fabric_ingress_suspect,
                    );
                    flow = crate::afxdp::gre_discriminator::pptp_data_session_flow_in_domain(
                        packet_frame,
                        meta,
                        sessions,
                        routing_domain,
                        now_ns,
                    );
                }
                // #4743/#10665: fail-closed drop for an over-limit IPv6
                // extension-header chain. `stage_parse_flow_and_learn` returns
                // `None` (flowless) when the helper walkers give up at their
                // bound; the flowless path would otherwise forward the packet
                // uninspectable (`l4_present = false`) — an ext-header
                // IDS-evasion. Gate on `flow.is_none()` and drop+count an
                // 8th traversable-header declaration, even when header 8 itself
                // is truncated. A truncation before header 8, non-first
                // fragment, or ICMPv6 chain within the bound keeps its existing
                // flowless handling.
                if flow.is_none()
                    && ipv6_ext_header_over_limit_drop(
                        packet_frame,
                        meta.addr_family,
                        &mut *telemetry.counters,
                    )
                {
                    binding.scratch.scratch_recycle.push(desc.addr);
                    continue;
                }
                // #16841: Junos zero-hop-limit local rejection. A
                // hop-limit-0 IPv6 packet addressed to a local host
                // address is dropped by default; `no-ipv6-reject-zero-
                // hop-limit` admits it. The locality test is the
                // table-scoped FIB verdict for the packet's destination
                // (the same lookup the miss path uses to decide
                // LocalDelivery), so a transit destination, a NAT
                // external no rule claims, and a VRF-foreign address
                // never trip this gate. Transit expiry keeps its
                // unconditional ICMPv6 Time Exceeded (RFC 4443 §3.3).
                // Placed before decap/session/cache so no session,
                // flow-cache entry, or reinject can resurrect the
                // packet; tunnel-decapped inners are judged on their
                // own (inner) frame and hop limit.
                // #18533: the locality verdict is a full FIB walk, so it is
                // passed as a closure that runs only for a hop-limit-0 IPv6
                // packet with the knob unset (`zero_hop_limit_local_drop`
                // checks those first). The #16841 form computed it eagerly
                // here for every valid packet, IPv4 included.
                if zero_hop_limit_local_drop(worker_ctx.forwarding, packet_frame, meta, || {
                    flow.as_ref()
                        .map(|f| f.dst_ip)
                        .or_else(|| {
                            crate::afxdp::frame::parse_packet_destination_from_frame(
                                packet_frame,
                                meta,
                            )
                        })
                        .is_some_and(|dst| {
                            matches!(
                                crate::afxdp::forwarding::lookup_forwarding_resolution(
                                    worker_ctx.forwarding,
                                    dst,
                                )
                                .resolution
                                .disposition,
                                ForwardingDisposition::LocalDelivery
                            )
                        })
                }) {
                    telemetry.counters.touched = true;
                    binding.scratch.scratch_recycle.push(desc.addr);
                    continue;
                }
                // #7160 (#2387) stage 9b: stamp the flow's ROUTING DOMAIN.
                // The validated peer zone is the only remote ingress identity;
                // the unencoded case temporarily remains domain 0 until the
                // narrow established-reverse exception below proves a unique
                // owner from the reverse index.
                // #15916: an ambiguous stamp is a fabric arrival whose
                // claimed zone is not yet adjudicated, but its routing
                // domain is a pure function of that zone
                // (`zone_routing_domain`, with the ambiguous-band
                // fallback for contested zones) — keying the flow in
                // domain 0 here would install the session in MAIN and
                // leak the tenant. Use the ambiguous zone for DOMAIN
                // ONLY; it never reaches a policy/NAT consumer
                // unpromoted (every such site gates through the
                // owner-RG promotion below).
                if let Some(flow) = flow.as_mut() {
                    let fabric_zone = if packet_fabric_ingress {
                        ingress_zone_override.or(ambiguous_zone)
                    } else {
                        None
                    };
                    // #19577: isolate MPLS VRF-popped inner packets into their target
                    // L3VPN routing_domain so flow-cache, session table, fragment
                    // overlap, and martian checks never leak across tenants or domain 0.
                    flow.forward_key.routing_domain = if let Some((_, mpls_domain)) =
                        mpls_vrf_disposition.as_ref()
                        && *mpls_domain != 0
                    {
                        *mpls_domain
                    } else if fabric_zone.is_none()
                        && owned_packet_frame.is_none()
                        && let Some(memo) = native_ingress_memo
                    {
                        memo.base_routing_domain
                    } else {
                        crate::afxdp::forwarding::ingress_routing_domain_with_logical(
                            worker_ctx.forwarding,
                            logical_ingress_ifindex,
                            fabric_zone,
                        )
                    };
                }
                let mut unique_unstamped_fabric_nat_match = None;
                if absent_fabric_ingress_suspect {
                    let Some(flow) = flow.as_mut() else {
                        telemetry.counters.record_unstamped_fabric_ingress_drop();
                        binding.scratch.scratch_recycle.push(desc.addr);
                        continue;
                    };
                    flow.forward_key.routing_domain = 0;
                    let Some(matched) = sessions
                        .find_unique_established_forward_nat_match_at(&flow.forward_key, now_ns)
                    else {
                        telemetry.counters.record_unstamped_fabric_ingress_drop();
                        binding.scratch.scratch_recycle.push(desc.addr);
                        continue;
                    };
                    if !crate::afxdp::shared_ops::shared_forward_nat_candidate_is_unique(
                        worker_ctx.shared_nat_sessions,
                        &worker_ctx.shared_owner_rg_indexes,
                        &flow.forward_key,
                        &matched.key,
                        matched.decision.nat,
                    ) {
                        binding.scratch.scratch_recycle.push(desc.addr);
                        telemetry.counters.record_unstamped_fabric_ingress_drop();
                        continue;
                    }
                    flow.forward_key.routing_domain = matched.key.routing_domain;
                    unique_unstamped_fabric_nat_match = Some(matched);
                    fabric_ingress_for_session = true;
                }
                // #11332: a packet the interface input filter (including its
                // routing-instance verdict) will reject must not update screen
                // sketches or elicit a SYN-cookie response. The verdict-only
                // walk has no counter/log side effects; the normal filter
                // enforcement below remains the sole counted/logged evaluation.
                // #12875: the walk is PER-ZONE, like the screen stages it
                // guards — it only has work where they do. For a zone with no
                // screen state there is nothing to mutate and no cookie to
                // elicit, and the packet reaches its ordinary counted filter
                // enforcement below either way, so a profile resolved for a
                // different zone must not buy this zone a filter re-walk.
                // #16051: an ambiguous arrival has TWO candidate zones (raw
                // ingress + withheld claimed); the walk runs if either does.
                let screen_roles = screen_zone_roles_with_logical(
                    worker_ctx,
                    logical_ingress_ifindex,
                    ingress_zone_override,
                    ambiguous_zone,
                    screen,
                );
                let input_filter_denied_before_screens = (screen_roles
                    .raw_zone
                    .is_some_and(|(_, name)| screen.zone_has_screen_state(name))
                    || screen_roles.claimed_zone.is_some())
                    && input_filter_would_deny_before_screen(
                        worker_ctx.forwarding,
                        packet_frame,
                        flow.as_ref(),
                        meta,
                    );
                // #946 Phase 1 stage 10: screen / IDS slow-path.
                // Filter-denied packets continue to their ordinary filter
                // enforcement site below without mutating screens or producing
                // a challenge. Caller still owns the recycle push.
                if !input_filter_denied_before_screens {
                    match stage_screen_check_with_roles(
                        flow.as_ref(),
                        packet_frame,
                        meta,
                        screen_roles,
                        now_ns,
                        now_secs,
                        screen,
                        telemetry.counters,
                        worker_ctx,
                    ) {
                        StageOutcome::RecycleAndContinue => {
                            obs_batch.trace_screen_drop(&mut pkt_trace);
                            binding.scratch.scratch_recycle.push(desc.addr);
                            continue;
                        }
                        StageOutcome::Continue(ScreenCheckOutcome::Pass) => {
                            observability::PollBatchObs::trace_screen_pass(&mut pkt_trace);
                        }
                        StageOutcome::Continue(ScreenCheckOutcome::SynCookieChallenge(
                            challenge,
                        )) => {
                            // The challenge has only an ingress tuple here;
                            // effective translation, route, and HA state are
                            // selected on the miss path. Keep only the live-
                            // session retransmit guard at this early stage;
                            // final admission below is authoritative.
                            if syn_cookie_challenge_is_session_miss(sessions, flow.as_ref(), now_ns)
                            {
                                deferred_syn_cookie_challenge = Some(challenge);
                            } else {
                                binding.scratch.scratch_recycle.push(desc.addr);
                                continue;
                            }
                        }
                    }
                }
                // #9950 (F-035): fragment-overlap CHECK — post-screen (preserves
                // byte-for-byte drop precedence + malformation attribution), pre-IPsec-
                // passthrough, pre-flow-cache (the 5-tuple cache key has no ident),
                // post-decap (packet_frame/meta are the inner packet). Pure check: drops
                // overlapping/empty/would-overflow fragments but RECORDS nothing, so refused
                // traffic can never plant ranges (no cross-domain plant-then-duplicate
                // poisoning). Recording happens post-commit at the TX site, which re-checks
                // under the shard lock (closing the cross-worker race). Fragments AND
                // Unreadable (truncated headers — not proven non-fragments) skip the cache.
                // Residuals: the SYN-cookie-challenge path above `continue`s before this
                // hook, and ESP/AH outer fragments are checked while their encrypted
                // inner is unknowable — both documented, neither silently closed.
                let mut overlap_admission_9950: Option<
                    Box<crate::fragment_overlap::OverlapAdmissionTokens>,
                > = None;
                let (overlap_pre_9950, overlap_skip_cache_9950) =
                    if parsed_l3_info.valid && !parsed_l3_info.is_any_frag {
                        (None, false)
                    } else {
                        match packet_frame
                            .get(verified_l3_or_stamp(
                                packet_frame,
                                meta.l3_offset,
                                meta.addr_family,
                            )..)
                            .map(|l3| {
                                crate::fragment_overlap::overlap_parse(l3, meta.addr_family as i32)
                            })
                            .unwrap_or(crate::fragment_overlap::OverlapParse::Unreadable)
                        {
                            crate::fragment_overlap::OverlapParse::NonFragment => (None, false),
                            crate::fragment_overlap::OverlapParse::Unreadable => (None, true),
                            crate::fragment_overlap::OverlapParse::Fragment(
                                mut okey,
                                fragment_next_header,
                                start,
                                end,
                                is_last,
                            ) => {
                                okey.routing_domain = flow
                                    .as_ref()
                                    .map(|f| f.forward_key.routing_domain)
                                    .or_else(|| {
                                        mpls_vrf_disposition
                                            .as_ref()
                                            .map(|(_, d)| *d)
                                            .filter(|&d| d != 0)
                                    })
                                    .unwrap_or_else(|| {
                                        crate::afxdp::forwarding::ingress_routing_domain(
                                            worker_ctx.forwarding,
                                            meta.ingress_ifindex as i32,
                                            meta.ingress_vlan_id,
                                            if packet_fabric_ingress {
                                                ingress_zone_override
                                            } else {
                                                None
                                            },
                                        )
                                    });
                                okey.ingress_zone = frag_ingress_zone(
                                    worker_ctx.forwarding,
                                    meta,
                                    if packet_fabric_ingress {
                                        ingress_zone_override.or(ambiguous_zone)
                                    } else {
                                        None
                                    },
                                );
                                let overlap = worker_ctx
                                    .forwarding
                                    .nat64
                                    .frag_overlap
                                    .check_overlap_fragment_detailed(
                                        okey,
                                        start,
                                        end,
                                        is_last,
                                        now_ns,
                                        &crate::fragment_overlap::FRAG_OVERLAP_DROPPED,
                                    );
                                let overlap_dropped = overlap.dropped;
                                telemetry
                                    .counters
                                    .record_frag_overlap_result(overlap, false);
                                if overlap_dropped {
                                    binding.scratch.scratch_recycle.push(desc.addr);
                                    continue;
                                }
                                (
                                    Some((okey, fragment_next_header, start, end, is_last)),
                                    true,
                                )
                            }
                        }
                    };
                // #946 Phase 1 stage 11: IPsec passthrough. ESP
                // (proto 50), AH and the IPsec data plane reinject via
                // the slow-path TUN; recycle the UMEM frame. #4323: a NEW
                // inbound IKE initiation the ingress zone's host-inbound
                // set does not permit is denied here (silent drop) before
                // it can reach the local IKE daemon. #6471: a
                // Responder-SPI-nonzero IKE packet matching NO seeded live
                // exchange faces the same gate — a forged Responder SPI no
                // longer rides the established exemption on a closed zone.
                // Only an IPsec candidate pays for the authoritative
                // declared-end trim; ordinary traffic keeps its zero-extra-
                // work Stage-11 fall-through.
                let stage11_packet_frame = match flow.as_ref() {
                    Some(flow)
                        if crate::afxdp::forwarding::is_ipsec_traffic(
                            meta.protocol,
                            flow.forward_key.dst_port,
                        ) =>
                    {
                        stage11_declared_frame(packet_frame, meta)
                    }
                    _ => packet_frame,
                };
                // #14314/#16480: resolve the input-filter PBR route
                // override BEFORE the Stage-11 claim. The claim's
                // local-ownership table must follow the steer: a
                // `Table(vrf)` packet is adjudicated in that VRF (a dst
                // owned only in `inet.0` is NOT claimed and takes the
                // tenant's transit policy; a dst owned in the steered
                // VRF IS claimed), and a `Drop` term drops here instead
                // of reaching the host. Pre-fix the override was
                // evaluated only after the claim and only its `Drop`
                // arm was honoured, so PBR/fabric-steered IPsec was
                // claimed (or missed) in the physical ingress VRF.
                //
                // #16480: a `Drop` verdict is TERMINAL here — the packet
                // never reaches the claimed arm or the ordinary miss
                // path where the counted evaluation used to run — so the
                // pre-claim evaluation must itself be the counted one,
                // with the reject sink, or a PBR `reject`/`discard` term
                // (and a `NativeRouteTable::Unresolvable` drop) would
                // move no term counter, emit no filter log, synthesize
                // no reject reply, and (on a quarantined domain) miss
                // the #11061 ambiguous-fabric count. A non-drop verdict
                // is NOT terminal: the packet proceeds to the claimed
                // arm or the miss path, where the counted evaluation
                // runs exactly once, so this pre-claim probe stays
                // uncounted for `Table`/`None` — counting it would
                // double-count (#13760) every steered IPsec packet and
                // double-fire its reject reply/log. The Drop arm below
                // therefore re-runs the evaluation counted, exactly
                // once, mirroring the miss path's Drop handling.
                let stage11_route_table: Option<String> = match flow.as_ref() {
                    Some(flow)
                        if crate::afxdp::forwarding::is_ipsec_traffic(
                            meta.protocol,
                            flow.forward_key.dst_port,
                        ) =>
                    {
                        match crate::afxdp::forwarding::ingress_route_table_override_uncounted(
                            worker_ctx.forwarding,
                            stage11_packet_frame,
                            meta,
                            flow,
                            ingress_zone_override.or(ambiguous_zone),
                            now_ns,
                            None,
                        ) {
                            crate::afxdp::forwarding::RouteOverride::Drop => {
                                // #16480: terminal Drop — run the counted
                                // evaluation (with reject sink) exactly
                                // once, then apply the #11061
                                // ambiguous-quarantine count exactly as
                                // the miss path's Drop arm does.
                                let _ = crate::afxdp::forwarding::ingress_route_table_override(
                                    worker_ctx.forwarding,
                                    stage11_packet_frame,
                                    meta,
                                    flow,
                                    ingress_zone_override.or(ambiguous_zone),
                                    worker_ctx.event_stream,
                                    now_ns,
                                    Some(crate::afxdp::forwarding::PbrRejectSink {
                                        tx_pipeline: &mut binding.tx_pipeline,
                                        ingress_ifindex: binding.ifindex,
                                        counters: telemetry.counters,
                                    }),
                                );
                                if crate::afxdp::forwarding::effective_routing_domain_for_flow(
                                    worker_ctx.forwarding,
                                    flow.forward_key.routing_domain,
                                    meta.ingress_ifindex as i32,
                                    meta.ingress_vlan_id,
                                    ingress_zone_override.or(ambiguous_zone),
                                ) >= crate::session::AMBIGUOUS_FABRIC_DOMAIN_BASE
                                {
                                    telemetry.counters.record_ambiguous_fabric_zone_drop();
                                }
                                binding.scratch.scratch_recycle.push(desc.addr);
                                continue;
                            }
                            crate::afxdp::forwarding::RouteOverride::Table { table, .. } => {
                                Some(table)
                            }
                            crate::afxdp::forwarding::RouteOverride::None => None,
                        }
                    }
                    _ => None,
                };
                match stage_ipsec_passthrough_check_with_scope(
                    flow.as_ref(),
                    stage11_packet_frame,
                    meta,
                    ingress_zone_override,
                    ambiguous_zone,
                    ambiguous_scope_ifindex,
                    stage11_route_table.as_deref(),
                    &binding.live,
                    worker_ctx,
                    now_ns,
                    now_secs,
                ) {
                    IpsecPassthroughOutcome::NotClaimed => {}
                    IpsecPassthroughOutcome::Passthrough => {
                        if let Some(flow) = flow.as_ref() {
                            let (action, log) = stage11_input_filter_terminal(
                                worker_ctx.forwarding,
                                crate::afxdp::frame::term_match_extra_from_frame(
                                    stage11_packet_frame,
                                    meta,
                                ),
                                Some(flow),
                                meta,
                                ingress_zone_override.or(ambiguous_zone),
                                now_ns,
                            )
                            .expect("Stage 11 input filter flow");
                            if filter_terminal(
                                &mut binding.tx_pipeline,
                                worker_ctx.forwarding,
                                worker_ctx.event_stream,
                                binding.ifindex,
                                stage11_packet_frame,
                                meta,
                                flow,
                                telemetry.counters,
                                action,
                                log,
                                now_ns,
                            ) {
                                dbg_count!(telemetry.dbg.local += 1);
                                dbg_count!(telemetry.dbg.policy_deny += 1);
                                telemetry.counters.touched = true;
                                binding.scratch.scratch_recycle.push(desc.addr);
                                continue;
                            }
                            // The counted PBR evaluation for a claimed
                            // packet runs here (the pre-claim resolution
                            // above was uncounted), so a `reject` still
                            // synthesizes its reply and a matched term
                            // counts/logs exactly once; a `Drop` verdict
                            // recycles instead of handing the packet to
                            // the host. The `Table` arm needs no further
                            // action — it already scoped the claim.
                            let route_override =
                                crate::afxdp::forwarding::ingress_route_table_override(
                                    worker_ctx.forwarding,
                                    stage11_packet_frame,
                                    meta,
                                    flow,
                                    ingress_zone_override.or(ambiguous_zone),
                                    worker_ctx.event_stream,
                                    now_ns,
                                    Some(crate::afxdp::forwarding::PbrRejectSink {
                                        tx_pipeline: &mut binding.tx_pipeline,
                                        ingress_ifindex: binding.ifindex,
                                        counters: telemetry.counters,
                                    }),
                                );
                            if matches!(
                                route_override,
                                crate::afxdp::forwarding::RouteOverride::Drop
                            ) {
                                binding.scratch.scratch_recycle.push(desc.addr);
                                continue;
                            }
                        }
                        // Reserve and settle fragment ownership before handing
                        // the frame to XFRM. A terminal fragment must never be
                        // reinjected before the late overlap check can reject it.
                        let mut admission_to_commit = None;
                        if let Some((okey, _, start, end, is_last)) = overlap_pre_9950 {
                            let mut overlap = worker_ctx
                                .forwarding
                                .nat64
                                .frag_overlap
                                .check_and_record_fragment_detailed(
                                    okey,
                                    start,
                                    end,
                                    is_last,
                                    now_ns,
                                    &crate::fragment_overlap::FRAG_OVERLAP_DROPPED,
                                );
                            let admission = overlap.admission.take();
                            let overlap_dropped = overlap.dropped;
                            telemetry
                                .counters
                                .record_frag_overlap_result(overlap, false);
                            if overlap_dropped {
                                binding.scratch.scratch_recycle.push(desc.addr);
                                continue;
                            }
                            admission_to_commit = admission;
                        }
                        if stage11_raw_protocol_requires_drop(meta.protocol) {
                            // Raw ESP/AH has no UDP-4500 SA proof.  Even
                            // when the generic passthrough gate admits it,
                            // Stage 11 must deny rather than minting q0.
                            worker_ctx.forwarding.ipsec_sa.counters.record_miss(
                                crate::afxdp::forwarding::IpsecSaMissReason::Truncated,
                            );
                            record_ipsec_sa_miss_sample(
                                &mut binding.ipsec_sa_miss_sample_phase,
                                worker_ctx,
                                meta,
                            );
                            if let Some(admission) = admission_to_commit.take() {
                                worker_ctx
                                    .forwarding
                                    .nat64
                                    .frag_overlap
                                    .fail_admission(admission);
                            }
                            binding.scratch.scratch_recycle.push(desc.addr);
                            continue;
                        }
                        let outlet = {
                            let Some(flow) = flow.as_ref() else {
                                worker_ctx
                                    .forwarding
                                    .ipsec_sa
                                    .counters
                                    .record_miss(crate::afxdp::forwarding::IpsecSaMissReason::NoSa);
                                record_ipsec_sa_miss_sample(
                                    &mut binding.ipsec_sa_miss_sample_phase,
                                    worker_ctx,
                                    meta,
                                );
                                if let Some(admission) = admission_to_commit.take() {
                                    worker_ctx
                                        .forwarding
                                        .nat64
                                        .frag_overlap
                                        .fail_admission(admission);
                                }
                                binding.scratch.scratch_recycle.push(desc.addr);
                                continue;
                            };
                            let flow_dst_port = flow.forward_key.dst_port;
                            if crate::afxdp::forwarding::is_admitted_positive_ike(
                                stage11_packet_frame,
                                meta.l4_offset as usize,
                                meta.protocol,
                                flow_dst_port,
                            ) {
                                // #4323/#6471 already admitted this IKE
                                // exchange. It is the sole non-SA exception,
                                // and it is deliberately unmarked so Stage
                                // 11 can never mint the armed q0 token.
                                SlowPathOutlet::Delegated
                            } else if crate::afxdp::forwarding::is_malformed_ike(
                                stage11_packet_frame,
                                meta.l4_offset as usize,
                                meta.protocol,
                                flow_dst_port,
                            ) {
                                worker_ctx.forwarding.ipsec_sa.counters.record_miss(
                                    crate::afxdp::forwarding::IpsecSaMissReason::MalformedIke,
                                );
                                record_ipsec_sa_miss_sample(
                                    &mut binding.ipsec_sa_miss_sample_phase,
                                    worker_ctx,
                                    meta,
                                );
                                if let Some(admission) = admission_to_commit.take() {
                                    worker_ctx
                                        .forwarding
                                        .nat64
                                        .frag_overlap
                                        .fail_admission(admission);
                                }
                                binding.scratch.scratch_recycle.push(desc.addr);
                                continue;
                            } else {
                                let Some(spi) = crate::afxdp::forwarding::esp_in_udp_spi(
                                    stage11_packet_frame,
                                    meta.l4_offset as usize,
                                    flow_dst_port,
                                    stage11_packet_frame.len(),
                                ) else {
                                    let reason = crate::afxdp::forwarding::esp_in_udp_miss_reason(
                                        stage11_packet_frame,
                                        meta.l4_offset as usize,
                                        flow_dst_port,
                                        stage11_packet_frame.len(),
                                    );
                                    worker_ctx.forwarding.ipsec_sa.counters.record_miss(reason);
                                    record_ipsec_sa_miss_sample(
                                        &mut binding.ipsec_sa_miss_sample_phase,
                                        worker_ctx,
                                        meta,
                                    );
                                    if let Some(admission) = admission_to_commit.take() {
                                        worker_ctx
                                            .forwarding
                                            .nat64
                                            .frag_overlap
                                            .fail_admission(admission);
                                    }
                                    binding.scratch.scratch_recycle.push(desc.addr);
                                    continue;
                                };
                                let Some(key) = crate::afxdp::forwarding::ipsec_sa_key(
                                    flow.dst_ip,
                                    spi,
                                    flow.src_ip,
                                ) else {
                                    worker_ctx.forwarding.ipsec_sa.counters.record_miss(
                                        crate::afxdp::forwarding::IpsecSaMissReason::NoSa,
                                    );
                                    record_ipsec_sa_miss_sample(
                                        &mut binding.ipsec_sa_miss_sample_phase,
                                        worker_ctx,
                                        meta,
                                    );
                                    if let Some(admission) = admission_to_commit.take() {
                                        worker_ctx
                                            .forwarding
                                            .nat64
                                            .frag_overlap
                                            .fail_admission(admission);
                                    }
                                    binding.scratch.scratch_recycle.push(desc.addr);
                                    continue;
                                };
                                let snapshot = ipsec_sa_snapshot.get_or_insert_with(|| {
                                    worker_ctx.forwarding.ipsec_sa.load_snapshot()
                                });
                                match worker_ctx
                                    .forwarding
                                    .ipsec_sa
                                    .lookup_loaded(snapshot, key)
                                {
                                    crate::afxdp::forwarding::IpsecSaLookup::Hit => {
                                        SlowPathOutlet::Delegated
                                    }
                                    crate::afxdp::forwarding::IpsecSaLookup::Miss => {
                                        worker_ctx.forwarding.ipsec_sa.counters.record_miss(
                                            crate::afxdp::forwarding::IpsecSaMissReason::NoSa,
                                        );
                                        record_ipsec_sa_miss_sample(
                                            &mut binding.ipsec_sa_miss_sample_phase,
                                            worker_ctx,
                                            meta,
                                        );
                                        if let Some(admission) = admission_to_commit.take() {
                                            worker_ctx
                                                .forwarding
                                                .nat64
                                                .frag_overlap
                                                .fail_admission(admission);
                                        }
                                        binding.scratch.scratch_recycle.push(desc.addr);
                                        continue;
                                    }
                                    crate::afxdp::forwarding::IpsecSaLookup::Stale => {
                                        worker_ctx.forwarding.ipsec_sa.counters.record_miss(
                                            crate::afxdp::forwarding::IpsecSaMissReason::Stale,
                                        );
                                        record_ipsec_sa_miss_sample(
                                            &mut binding.ipsec_sa_miss_sample_phase,
                                            worker_ctx,
                                            meta,
                                        );
                                        if let Some(admission) = admission_to_commit.take() {
                                            worker_ctx
                                                .forwarding
                                                .nat64
                                                .frag_overlap
                                                .fail_admission(admission);
                                        }
                                        binding.scratch.scratch_recycle.push(desc.addr);
                                        continue;
                                    }
                                }
                            }
                        };
                        // #10525/#14125: Stage 11 claims DNAT-to-self IKE
                        // and SA-checked ESP-in-UDP before the ordinary
                        // LocalDelivery arms. Re-run the same lo0 and
                        // `to-zone junos-host` gates here, before the
                        // delegated reinject, for every packet that will
                        // actually be reinjected. Raw ESP/AH never reaches
                        // this point (hard-dropped above) and malformed IKE
                        // / SA misses have already continued, so the only
                        // reinjected classes are positive IKE and
                        // SA-checked ESP-in-UDP. The kernel lo0 chain still
                        // enforces its own terms; this userspace gate is
                        // required for the delegated xpf-usp1 path, whose
                        // iifname is intentionally outside kernel junos-host
                        // ingress scopes.
                        let is_positive_ike = flow.as_ref().is_some_and(|flow| {
                            crate::afxdp::forwarding::is_admitted_positive_ike(
                                stage11_packet_frame,
                                meta.l4_offset as usize,
                                meta.protocol,
                                flow.forward_key.dst_port,
                            )
                        });
                        let pending_ike_seed = if is_positive_ike {
                            let flow = flow.as_ref().expect("positive IKE has a parsed flow");
                            // #14124: scope the seed to the ingress
                            // zone + routing domain that admitted this
                            // initiation, resolved exactly as Stage 11
                            // resolves its match key.
                            let (_seed_logical, seed_zone_id, _seed_override) =
                                ike_host_inbound_gate_context_with_ambiguous(
                                    flow,
                                    meta,
                                    ingress_zone_override,
                                    ambiguous_zone,
                                    now_secs,
                                    worker_ctx,
                                );
                            crate::afxdp::forwarding::ike_initiation_spi(
                                stage11_packet_frame,
                                meta.l4_offset as usize,
                                flow.forward_key.dst_port,
                            )
                            .map(|initiator_spi| {
                                crate::afxdp::forwarding::IkeExchangeKey::new(
                                    initiator_spi,
                                    flow.src_ip,
                                    flow.dst_ip,
                                    seed_zone_id,
                                    flow.forward_key.routing_domain,
                                )
                            })
                        } else {
                            None
                        };
                        // Every reinjected packet pays the fine gates, not
                        // only positive IKE (#14125). flow is always Some
                        // here: the outlet arm above continued on None.
                        if let Some(flow) = flow.as_ref() {
                            let (ingress_logical, from_zone_id, ingress_zone_override) =
                                ike_host_inbound_gate_context_with_ambiguous(
                                    flow,
                                    meta,
                                    ingress_zone_override,
                                    ambiguous_zone,
                                    now_secs,
                                    worker_ctx,
                                );
                            // #10525/#9529: Stage 11's passthrough decision
                            // carries NatDecision::default, so the wire
                            // destination is also the post-translation
                            // policy destination here. Keep lo0 on the wire
                            // tuple, exactly like the normal LocalDelivery
                            // path; the fine policy sees the same tuple.
                            let policy_dst =
                                host_bound_policy_dst(flow, flow.forward_key.dst_port, None, None);
                            debug_assert_eq!(
                                policy_dst,
                                (flow.dst_ip, flow.forward_key.dst_port),
                                "#9529: Stage-11 gate must judge wire == post-translation tuple"
                            );
                            let (lo0_action, lo0_log) = apply_lo0_filter_action(
                                worker_ctx.forwarding,
                                crate::afxdp::frame::term_match_extra_from_frame(
                                    stage11_packet_frame,
                                    meta,
                                ),
                                Some(flow),
                                meta,
                                ingress_logical,
                                ingress_zone_override,
                                now_ns,
                            );
                            if filter_terminal(
                                &mut binding.tx_pipeline,
                                worker_ctx.forwarding,
                                worker_ctx.event_stream,
                                binding.ifindex,
                                stage11_packet_frame,
                                meta,
                                flow,
                                telemetry.counters,
                                lo0_action,
                                lo0_log,
                                now_ns,
                            ) {
                                dbg_count!(telemetry.dbg.local += 1);
                                dbg_count!(telemetry.dbg.policy_deny += 1);
                                telemetry.counters.touched = true;
                                if let Some(admission) = admission_to_commit.take() {
                                    worker_ctx
                                        .forwarding
                                        .nat64
                                        .frag_overlap
                                        .fail_admission(admission);
                                }
                                binding.scratch.scratch_recycle.push(desc.addr);
                                continue;
                            }
                            if matches!(
                                junos_host_local_policy(
                                    worker_ctx.forwarding,
                                    worker_ctx.event_stream,
                                    &mut binding.tx_pipeline,
                                    binding.ifindex,
                                    stage11_packet_frame,
                                    telemetry.counters,
                                    flow,
                                    meta,
                                    policy_dst,
                                    // Stage-11 passthrough carries no translation.
                                    crate::nat::NatDecision::default(),
                                    from_zone_id,
                                    meta.pkt_len as u64,
                                    now_ns,
                                    false,
                                    true,
                                ),
                                JunosHostLocalPolicy::Dropped
                            ) {
                                dbg_count!(telemetry.dbg.local += 1);
                                dbg_count!(telemetry.dbg.policy_deny += 1);
                                telemetry.counters.touched = true;
                                if let Some(admission) = admission_to_commit.take() {
                                    worker_ctx
                                        .forwarding
                                        .nat64
                                        .frag_overlap
                                        .fail_admission(admission);
                                }
                                binding.scratch.scratch_recycle.push(desc.addr);
                                continue;
                            }
                        }
                        let accepted = reinject_ipsec_passthrough(
                            packet_frame,
                            meta,
                            &binding.live,
                            worker_ctx,
                            outlet,
                        );
                        if accepted {
                            // #10525/#6471: a NEW IKE seed becomes visible
                            // only after both userspace fine gates and the
                            // reinject admission succeed. A denied IKE can
                            // therefore never mint an established follow-up.
                            if let Some(seed) = pending_ike_seed {
                                worker_ctx.ike_exchanges.seed(seed, now_ns);
                            }
                            // #19322: anchor an admitted Stage-11 positive IKE
                            // / NAT-T UDP first fragment so its non-first tails
                            // inherit LocalDelivery via SlowPathOutlet::Delegated
                            // (xpf-usp1) instead of hitting HostInboundDeny on
                            // the flowless path. Non-IKE ESP-in-UDP (`is_positive_ike
                            // == false`) must never install a sessionless entry.
                            if is_positive_ike
                                && meta.protocol == PROTO_UDP
                                && overlap_pre_9950.is_some()
                                && let Some(flow) = flow.as_ref()
                                && let Some(l3_packet) = packet_frame.get(
                                    verified_l3_or_stamp(
                                        packet_frame,
                                        meta.l3_offset,
                                        meta.addr_family,
                                    )..,
                                )
                            {
                                let authority = frag_ingress_authority_with_nat_scope(
                                    worker_ctx.forwarding,
                                    meta,
                                    ingress_zone_override.or(ambiguous_zone),
                                    ingress_nat_scope_ifindex.or(ambiguous_scope_ifindex),
                                );
                                let owner_rg = ipsec_passthrough_owner_rg(
                                    worker_ctx.forwarding,
                                    flow.dst_ip,
                                    authority.ingress_ifindex as i32,
                                );
                                let decision =
                                    crate::afxdp::poll_stages::ipsec_passthrough_decision();
                                if same_family_or_plain_install_ipsec_passthrough_fragment_assoc(
                                    worker_ctx.forwarding,
                                    l3_packet,
                                    meta.addr_family as i32,
                                    authority,
                                    &decision,
                                    &flow.forward_key,
                                    owner_rg,
                                    now_ns,
                                ) {
                                    telemetry.counters.record_nat64_frag_assoc_evicted();
                                }
                            }
                        }
                        if let Some(admission) = admission_to_commit {
                            let tracker = &worker_ctx.forwarding.nat64.frag_overlap;
                            if accepted {
                                tracker.commit_admission(admission);
                            } else {
                                tracker.fail_admission(admission);
                            }
                        }
                        binding.scratch.scratch_recycle.push(desc.addr);
                        continue;
                    }
                    IpsecPassthroughOutcome::Denied { from_zone_id } => {
                        // #4323/#6471: IKE denied by the ingress zone's
                        // host-inbound set (a NEW initiation, or a
                        // Responder-SPI-nonzero packet with no live-exchange
                        // seed). Emit the tuple-rich deny event and account
                        // the drop (GlobalCtrHostInboundDeny), then recycle
                        // the frame — a silent drop, never a reject.
                        if let Some(flow) = flow.as_ref() {
                            emit_host_inbound_deny(
                                worker_ctx.forwarding,
                                worker_ctx.event_stream,
                                flow,
                                meta,
                                from_zone_id,
                                flow.forward_key.dst_port,
                                now_ns,
                            );
                        }
                        telemetry.counters.cold().host_inbound_denied_packets += 1;
                        binding.scratch.scratch_recycle.push(desc.addr);
                        continue;
                    }
                }
                // PMech fence is after routing-domain finalization and before
                // either cache or session lookup. Reverse Pending packets keep
                // their XDP descriptor on this arrival binding; no UMEM frame
                // crosses worker ownership.
                if let Some(flow) = flow.as_ref() {
                    match pmech_directory.probe_packet_key(&flow.forward_key) {
                        crate::session::PMechDirectoryProbe::Pending {
                            token,
                            owner_generation,
                            direction: crate::session::PMechDirection::Reverse,
                        }
                        | crate::session::PMechDirectoryProbe::PendingPlainAlias {
                            token,
                            owner_generation,
                            direction: crate::session::PMechDirection::Reverse,
                        } => {
                            // #15243 (A60-01): a native GRE/WG-decapsulated
                            // packet carries the INNER meta while `desc`
                            // still references the OUTER UMEM frame.
                            // Holding it would replay the outer frame
                            // through the inner-meta slicing path (the
                            // decap stage would return NotGre/NotWg and
                            // the packet would never be delivered), so
                            // refuse the hold: recycle the descriptor and
                            // count the refusal, exactly like the over-cap
                            // branch below, instead of stranding the
                            // packet in the hold queue.
                            if !pmech_replay::pmech_hold_admissible(
                                is_injected,
                                owned_packet_frame.is_some(),
                            ) {
                                telemetry.counters.cold().pmech_decap_hold_refused += 1;
                                binding.scratch.scratch_recycle.push(desc.addr);
                                continue;
                            }
                            if binding.pending_pmech_reverse.len()
                                < crate::session::PMECH_MAX_HELD_WAITERS_TOTAL
                            {
                                let mut defer_id = binding.next_pmech_defer_id;
                                loop {
                                    defer_id = defer_id.wrapping_add(1);
                                    if defer_id != 0
                                        && !binding
                                            .pending_pmech_reverse
                                            .iter()
                                            .any(|held| held.waiter.defer_id == defer_id)
                                    {
                                        break;
                                    }
                                }
                                binding.next_pmech_defer_id = defer_id;
                                if pmech_directory.register_waiter(
                                    token,
                                    owner_generation,
                                    worker_id,
                                    defer_id,
                                ) {
                                    binding.pending_pmech_reverse.push_back(
                                        PendingPMechReversePacket {
                                            desc,
                                            meta,
                                            waiter: crate::session::PMechWaiterRef {
                                                arrival_worker_id: worker_id,
                                                defer_id,
                                            },
                                            token,
                                            owner_generation,
                                            is_injected,
                                            owned_frame: None,
                                        },
                                    );
                                    continue;
                                }
                            }
                            binding.scratch.scratch_recycle.push(desc.addr);
                            continue;
                        }
                        crate::session::PMechDirectoryProbe::Pending { .. }
                        | crate::session::PMechDirectoryProbe::PendingPlainAlias { .. }
                        | crate::session::PMechDirectoryProbe::UncertainDenied { .. } => {
                            binding.scratch.scratch_recycle.push(desc.addr);
                            continue;
                        }
                        crate::session::PMechDirectoryProbe::Live { .. }
                        | crate::session::PMechDirectoryProbe::Absent => {}
                    }
                }
                // ── Maglev L4 Load Balancer (#19580) ──────────────────
                // Single relaxed atomic gate: zero overhead when 0 VIPs
                // are configured. Runs only for non-fragmented, non-held,
                // non-injected packets that passed pre-screen filter and
                // SYN-cookie checks.
                if worker_ctx
                    .forwarding
                    .lb
                    .as_ref()
                    .is_some_and(|lb| lb.has_vips())
                    && !input_filter_denied_before_screens
                    && deferred_syn_cookie_challenge.is_none()
                    && !parsed_l3_info.is_any_frag
                    && !overlap_skip_cache_9950
                    && !is_injected
                    && !pass.held_pass
                    && let Some(flow) = flow.as_ref()
                    && lb_stage::stage_lb_intercept(
                        &mut binding.flow.lb_flow_cache,
                        &mut binding.scratch,
                        &mut binding.neigh_probe_budget,
                        &mut binding.resolver_enqueue_throttle,
                        &mut binding.tx_pipeline,
                        binding_index,
                        worker_id as usize,
                        desc,
                        raw_frame,
                        &mut owned_packet_frame,
                        &mut overlap_admission_9950,
                        meta,
                        flow,
                        ingress_zone_override,
                        fabric_arrival_zone,
                        tunnel_outer_filter_accepted,
                        now_ns,
                        now_secs,
                        &batch_ha,
                        telemetry.counters,
                        worker_ctx,
                    )
                {
                    continue;
                }
                // ── Flow cache fast path (#1327 Step 1) ────────────────
                // Extracted to poll_descriptor/flow_cache_hit.rs. The
                // helper owns ALL recycle/forward pushes on Consumed;
                // caller MUST `continue` without touching desc.addr.
                // The original L477 `packet_frame` binding's NLL
                // lifetime ends at the previous line (last use was
                // inside stage_ipsec_passthrough_check); it is rebound
                // below the helper call for the slow-path code.
                // #9950: proven fragments AND unreadable packets never consult the cache.
                // #11053: control traffic bypasses the flow cache so control
                // segments can be captured only after the same session/policy
                // admission path that governs their forwarding.
                // #13947: injected TX-pool frames take the authoritative
                // resolution/gates below, never a cached forwarding decision.
                if !overlap_skip_cache_9950
                    && !is_injected
                    && FlowCacheEntry::packet_eligible(meta)
                    && let Some(flow) = flow.as_ref()
                    && !crate::afxdp::poll_stages::is_pptp_control_flow(flow)
                {
                    let non_host_unicast_ip = l2_group_unicast_ip && owned_packet_frame.is_none();
                    let mut inline_tx = InlineTxBindings {
                        ingress: InlineTxTarget {
                            tx_pipeline: &mut binding.tx_pipeline,
                            tx_counters: &mut binding.tx_counters,
                        },
                        left,
                        right,
                    };
                    let sess_t0 = obs_batch.start_stage();
                    let fc_out = stage_flow_cache_hit(
                        &mut binding.flow,
                        &mut inline_tx,
                        &mut binding.scratch,
                        &mut binding.mirror_sample_counter,
                        &binding.live,
                        binding.slot,
                        binding_index,
                        &binding.umem,
                        desc,
                        area,
                        raw_frame,
                        &mut owned_packet_frame,
                        meta,
                        flow,
                        fabric_ingress_for_session,
                        fabric_arrival_zone,
                        fabric_link_ingress,
                        non_host_unicast_ip,
                        validation,
                        sessions,
                        conntrack_v4_fd,
                        conntrack_v6_fd,
                        now_ns,
                        now_secs,
                        worker_ctx,
                        &mut binding.last_learned_neighbor,
                        telemetry,
                        FlowCacheHitHints {
                            logical_ingress_ifindex: Some(logical_ingress_ifindex),
                            stamped_routing_domain: Some(flow.forward_key.routing_domain),
                            batch_ha: Some(&batch_ha),
                            policy_hit_coalescer: Some(&mut policy_hit_coalescer),
                            zone_traffic_coalescer: Some(&mut zone_traffic_coalescer),
                            parsed_l3_info,
                        },
                    );
                    obs_batch.end_stage(crate::afxdp::stage_profile::ProfileStage::SessionLookup, sess_t0, 1);
                    match fc_out {
                        FlowCacheOutcome::Consumed => {
                            obs_batch.trace_flow_cache_hit(&mut pkt_trace, &binding.flow.flow_cache, binding.ifindex, sessions, logical_ingress_ifindex, Some(flow));
                            // #18560: the witness that the grace saved a
                            // packet (served from its own view's entry).
                            if pass.held_pass {
                                binding
                                    .live
                                    .generation_held_hits
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                            continue;
                        }
                        FlowCacheOutcome::FallThrough => {}
                    }
                }
                // Preserve only identities admitted by stage 9; local arrivals
                // use their configured logical interface when creating a punt.
                // Hoisted below `stage_flow_cache_hit` so established cache hits
                // skip it completely.
                let fabric_nat_scope_ifindex_for_redirect =
                    ingress_nat_scope_ifindex.or_else(|| {
                        if packet_fabric_ingress {
                            None
                        } else {
                            Some(logical_ingress_ifindex)
                        }
                    });
                // #18560: packets reaching this held-pass guard were not
                // consumed by the cache, so drop them instead of entering the
                // slow path. A miss or hit-stage fall-through is not a
                // metadata generation mismatch: the packet is valid against
                // this retained view, so do not inflate config/FIB mismatch
                // or AHEAD/BEHIND counters with a synthetic disposition.
                if pass.held_pass {
                    binding
                        .live
                        .generation_held_misses
                        .fetch_add(1, Ordering::Relaxed);
                    telemetry.counters.cold().exception_packets += 1;
                    record_exception(
                        worker_ctx.recent_exceptions,
                        &worker_ctx.ident,
                        "generation_held_miss",
                        desc.len as u32,
                        Some(meta),
                        None,
                        worker_ctx.forwarding,
                    );
                    binding.scratch.scratch_recycle.push(desc.addr);
                    continue;
                }
                // Re-bind packet_frame for slow-path code below
                // (original L477 binding's NLL lifetime ended before
                // the helper call above).
                let packet_frame = owned_packet_frame.as_deref().unwrap_or(raw_frame);
                // #15753/#19298: TCP sequence tracking / blind RST/FIN rejection.
                // On session hit (flow present), validate closing seq and
                // note seq for non-closing. Invalid blind RST/FIN is dropped
                // before resolve mutates close state. When `no-sequence-check`
                // and `rst-sequence-check` are both configured, RST-bearing
                // segments still enforce exact RST sequence validation.
                // #15947 (H29-02 arm 3): sequence state is noted ONLY for
                // Owner packets. The pre-fix site ran before the flag-
                // anomaly gate, foreign-zone authority and the input
                // filter, so a foreign or filter-dropped segment sharing
                // the tuple could advance tcp_rcv_nxt monotonically and
                // deny the real owner's close. The Owner verdict is only
                // known inside the hit resolution below, so the note is
                // DEFERRED: capture the parsed values here, replay them
                // at the authority-confirmed site. Closing verdicts stay
                // here (read-only — they mutate nothing).
                let mut pending_tcp_seq_note: Option<(u32, u32, u16, Option<u8>)> = None;
                // #16037: PPTP teach verdict against PRE-NOTE sequence
                // state. Computed here, next to the read-only closing
                // verdict, because the deferred note at the Owner site
                // below advances tcp_rcv_nxt with THIS segment — a
                // verdict taken after the note would validate an
                // out-of-window payload against its own mutated state.
                let mut pending_pptp_data_seq_verdict: Option<crate::session::SeqVerdict> = None;
                if meta.protocol == crate::ip_proto::PROTO_TCP {
                    if let (Some(fl), Some((seq, ack, win, scale))) = (
                        flow.as_ref(),
                        crate::afxdp::frame::extract_tcp_seq_ack_window_scale(packet_frame),
                    ) {
                        if should_validate_tcp_closing_seq(
                            meta.tcp_flags,
                            worker_ctx.forwarding.tcp_no_sequence_check,
                            worker_ctx.forwarding.tcp_rst_sequence_check,
                        ) {
                            if sessions.tcp_closing_seq_verdict(
                                &fl.forward_key,
                                seq,
                                meta.tcp_flags,
                            ) == crate::session::SeqVerdict::Invalid
                            {
                                binding.scratch.scratch_recycle.push(desc.addr);
                                continue;
                            }
                        }
                        pending_tcp_seq_note = Some((seq, ack, win, scale));
                        if !crate::tcp_flags::is_closing(meta.tcp_flags)
                            && crate::afxdp::poll_stages::is_pptp_control_flow(fl)
                        {
                            pending_pptp_data_seq_verdict = Some(sessions.tcp_data_seq_verdict(
                                &fl.forward_key,
                                seq,
                                tcp_payload_len(packet_frame, meta),
                            ));
                        }
                    }
                }
                // ── End flow cache fast path ─────────────────────────
                let mut debug = flow
                    .as_ref()
                    .map(|flow| ResolutionDebug::from_flow(meta.ingress_ifindex as i32, flow));
                let mut session_ingress_zone: Option<u32> = None;
                let mut session_hit_may_revoke = false;
                // #19226: Owner session-hit mutations (`replay_owner_hit`,
                // BPF conntrack timeout restamp, and #15947 `note_tcp_seq_scaled`)
                // are deferred until the packet clears every terminal drop gate
                // (input filter, PBR, policy/SNAT revocation, owner-ICMP,
                // host-inbound, lo0, junos-host, TTL expiry, and egress output
                // filter / CoS policer). Stack-only, zero heap allocation.
                let mut deferred_owner_replay: Option<DeferredOwnerHitReplay> = None;
                let mut deferred_owner_tcp_seq_note: Option<(u32, u32, u16, Option<u8>)> = None;
                // #5606: the matched session's NAT64 reverse info (original v6
                // src/dst), carried out of the session-hit resolve scope so the
                // live forward request built below can thread it onto
                // `PendingForwardRequest.nat64_reverse`. The reverse (v4->v6)
                // reply of a NAT64 flow hits the pre-installed reverse companion
                // session whose metadata carries this; without threading it, the
                // TX dispatcher's `build_nat64_forwarded_frame` AF_INET branch
                // hard-requires `request.nat64_reverse` and returns None (the
                // reply is dropped / an ICMP error cannot be translated). `None`
                // for every non-NAT64 flow, so the common path stays untouched.
                let mut session_nat64_reverse: Option<Nat64ReverseInfo> = None;
                let mut flow_cache_owner_rg_id = 0i32;
                let mut demotion_window_non_forwarding_drop = false;
                // #3073: the admitting policy rule's 1-based hit-counter handle
                // for this flow (0 = none). Set from the resolved session
                // metadata (hit) or the install metadata (miss) below, then
                // stamped onto the flow-cache entry so its hit path re-counts
                // every cached packet against the same policy.
                let mut flow_cache_policy_counter_idx: u32 = 0;
                // #3322: the reorder-stable BOUND hit-counter handle for this
                // flow, carried alongside the positional idx and stamped onto
                // the flow-cache entry so its hit path counts against the same
                // rule the session was admitted under even after a live policy
                // reorder renumbers the rule table.
                let mut flow_cache_policy_counter: Option<
                    std::sync::Arc<crate::policy::PolicyRuleCounter>,
                > = None;
                let mut apply_nat_on_fabric = false;
                // #10566: miss-path evaluators count before the common seed;
                // the established-hit arm below overwrites this with the
                // explicit result of `evaluate_input_filter_on_session_hit`.
                let mut seed_packet_already_counted = true;
                let mut validated_syn_cookie_ack = false;
                // #1861 §5.4: true when a session install was attempted
                // for this packet's decision and refused (max_sessions).
                // Gates the flow-cache population below — caching a
                // sessionless decision would suppress the per-packet
                // reply repair (and, on the new-flow path, persist a
                // rolled-back SNAT tuple) until cache invalidation.
                let mut flow_cache_install_failed = false;
                // #19583: late-binding L7 DPI CoS overrides `(cos_queue_id, dscp_rewrite)`.
                let mut dpi_cos_override: (Option<u8>, Option<u8>) = (None, None);
                // #2218: the matched pre-routing DNAT/static-DNAT rule's
                // per-rule hit counter, hoisted to the outer (post-resolution)
                // scope so BOTH the inner miss-block install sites (LocalMiss,
                // ForwardCandidate) and the later MissingNeighbor seed path
                // can increment it once on a committed translated flow. Set
                // inside the session-miss block below; stays None on a
                // session hit (the established fast path applies no new
                // translation, so it is never counted again).
                let mut pre_routing_dnat_counter: Option<
                    std::sync::Arc<crate::nat::NatRuleCounter>,
                > = None;
                // #15111/#19299: read-only candidate persistent lease key from
                // pre-routing DNAT lookup. NO `inbound_flows` reference has
                // been acquired yet; a hold is only minted when consumed by
                // `acquire_persistent_inbound_hold` or
                // `AcquiredPersistentInboundHold::acquire`. Never roll back
                // this unacquired key on drop.
                let mut persistent_inbound_lease_key: Option<crate::nat::PersistentSourceKey> =
                    None;
                // #3918/#5147: snapshot EVERY shard's neighbor-MAC-change
                // epoch BEFORE the neighbor MAC that backs this packet's
                // forwarding decision is resolved. `resolve_flow_session_
                // decision` (session-hit resolve) and the session-miss
                // `finalize_new_flow_ha_resolution` below both consult
                // `dynamic_neighbors`; the flow-cache entry built further down
                // stamps the resolved shard's PRE-RESOLVE snapshot value
                // (extracted just before `from_forward_decision`). The resolved
                // shard is not known until after the resolve, so the whole
                // vector is snapshotted first. Reading pre-resolve — not a
                // fresh post-resolve shard read at stamp time — closes a TOCTOU
                // that re-opened the #3048 stale-MAC blackhole: a kernel
                // ARP/NDP update (a VRRP gateway failover changing the gateway
                // MAC) landing between the resolve and the stamp would, on a
                // post-resolve read, stamp the NEW shard epoch onto the cached
                // OLD dst_mac — a fresh-looking stale entry that survives every
                // fast-path hit until it ages out (blackhole). Snapshotting
                // first guarantees the stamped shard epoch <= the shard epoch
                // observed at resolve time, so a subsequent MAC-change bump
                // makes the entry stale on its next hit -> evicted -> re-
                // resolved to the new MAC. Mirrors the #2170/#3912
                // record-before-use discipline. Relaxed loads suffice: this
                // snapshot and the stamp run on this one worker thread (program
                // order sequences the snapshot before the resolve), and the
                // neighbor shard Mutex — not these counters — synchronizes the
                // MAC bytes; the epochs are monotonic invalidation signals that
                // only need eventual cross-thread visibility. NUM_SHARDS relaxed
                // loads, on this cold cache-miss/resolve path only.
                // #10887: ACK-less, non-SYN, non-closing TCP flags (NULL,
                // PSH-only, and similar anomalies) must not refresh an
                // existing session or complete its handshake. The check is
                // deliberately before session resolution; a live hit drops
                // here instead of becoming a miss and reaching an opt-out
                // new-flow install path. Normal ACK/data, SYN-bearing, and
                // FIN/RST hit traffic retain their existing handling.
                if let Some(flow) = flow.as_ref()
                    && should_drop_tcp_session_hit_for_flags(
                        sessions,
                        worker_ctx.shared_sessions,
                        worker_ctx.shared_forward_wire_sessions,
                        &flow.forward_key,
                        now_ns,
                        meta.tcp_flags,
                    )
                {
                    // This is an aggregate session-control drop, not a
                    // profile screen with a per-reason or per-zone ordinal.
                    telemetry.counters.record_screen_drop(
                        "tcp-session-hit-flags",
                        0,
                        &worker_ctx.forwarding.flood_counter_slot_map,
                    );
                    binding.scratch.scratch_recycle.push(desc.addr);
                    continue;
                }
                // #16479 (b): strict-syn-check pre-handshake data drop.
                // With the knob set, a data-bearing segment on a
                // SYN-first session whose handshake is incomplete is
                // dropped HERE — before session resolution — so it
                // cannot refresh, promote, or complete the session, be
                // counted, or be forwarded. Only SYN-ACK and the
                // payload-free completing ACK pass (the leaf predicate
                // admits them by construction). Non-strict configs pay
                // one bool check; the state probe runs only for
                // data-bearing TCP under strict.
                if worker_ctx.forwarding.tcp_strict_syn_check
                    && meta.protocol == crate::ip_proto::PROTO_TCP
                    && let Some(flow) = flow.as_ref()
                    && let Some((established, handshake_pending, syn_ack_first, closing)) =
                        strict_pre_handshake_drop_state(
                            sessions,
                            worker_ctx.shared_sessions,
                            worker_ctx.shared_forward_wire_sessions,
                            &worker_ctx.shared_owner_rg_indexes,
                            &flow.forward_key,
                            now_ns,
                        )
                    && strict_syn_check_drops_pre_handshake_data(
                        true,
                        meta.tcp_flags,
                        tcp_payload_len(packet_frame, meta),
                        established,
                        handshake_pending,
                        syn_ack_first,
                        closing,
                    )
                {
                    telemetry.counters.record_screen_drop(
                        "strict-syn-check",
                        0,
                        &worker_ctx.forwarding.flood_counter_slot_map,
                    );
                    binding.scratch.scratch_recycle.push(desc.addr);
                    continue;
                }
                // #19034: the tick's snapshot, taken before the view load
                // (`BindingWorker::tick_neighbor_epochs`); a per-descriptor
                // snapshot only where no tick has set one.
                let neighbor_epoch_snapshot = binding
                    .tick_neighbor_epochs
                    .unwrap_or_else(|| worker_ctx.dynamic_neighbors.snapshot_shard_epochs());
                // Per-packet proof consumed by the filtered reinject
                // chokepoint below. It is set only by the host-inbound gate
                // pass arms (or the owner-only solicited-reply exemption);
                // an unproven LocalDelivery therefore cannot select Trusted.
                let mut host_inbound_gate_proof = false;
                // #19214: set only when a session-miss LocalDelivery packet to
                // an untranslated MAIN-table interface-SNAT address is
                // delegated to the dedicated reply-only TUN (`xpf-usp2`).
                // Never combined with `host_inbound_gate_proof = true`.
                let mut host_reply_delegated = false;
                // #10886: identify a closing tuple reused by a bare SYN
                // without mutating local or shared state. An owner takes the
                // ordinary new-flow policy path; foreign arrivals remain
                // ordinary session hits and can never retire the pair.
                let owner_syn_reuse_key = flow.as_ref().and_then(|flow| {
                    crate::afxdp::shared_ops::probe_closing_syn_candidate(
                        sessions,
                        worker_ctx.shared_sessions,
                        worker_ctx.shared_forward_wire_sessions,
                        worker_ctx.shared_owner_rg_indexes,
                        &flow.forward_key,
                        now_ns,
                        meta.tcp_flags,
                    )
                    .filter(|candidate| {
                        matches!(
                            session_hit_authority(
                                worker_ctx.forwarding,
                                &candidate.metadata,
                                candidate.origin,
                                meta,
                                fabric_ingress_for_session,
                                fabric_arrival_zone,
                            ),
                            HitAuthority::Owner
                        )
                    })
                    .map(|candidate| candidate.key)
                });
                let owner_syn_reuse = owner_syn_reuse_key.is_some();
                // A flowless fragment-association hit carries a session-live,
                // authority-scoped translation decision; preserve that provenance
                // through the missing-neighbor fail-closed fence below.
                let mut fragment_association_hit = false;
                // #16217: adopted/serving context for the session-hit
                // re-resolve below. A row marked fabric-established at
                // adoption (or a tuple the adoption gate still qualifies)
                // re-resolves with the adopted HA-enforcement exemption, so a
                // subsequent packet cannot die on the ha_inactive terminal
                // the adoption resolve bypassed. Non-adopted flows compute
                // `false` here and stay fail-closed bit-identically.
                //
                // #16217 (fold B6): the LOCAL-MARK arm qualifies only on
                // fabric-link ingress for a marked row (the same
                // physical-arrival identity the adoption site required)
                // AND only while the mark revalidates against the
                // AUTHORITATIVE fresh RG set (`forwarding_active_rgs`,
                // loaded from the coordinator ArcSwap for THIS packet)
                // via `revalidate_fabric_established_fresh` over the
                // marked row's stored decision. Pre-fold the mark alone
                // granted the exemption with NO revalidation at this
                // site ("Ownership itself is NOT re-imposed here"), so
                // after failback a still-marked row kept the adopted
                // exemption forever on this path. The fresh set IS the
                // adoption gate's own ownership evidence (not the
                // lagging per-tick `ha_state` snapshot), so a just-adopted
                // flow on the true owner still qualifies — the gate
                // proved the same fresh set on its adopting packet —
                // while a departed egress lapses the mark here and the
                // re-resolve runs unadopted (HA-demote + fabric
                // conversion). The live-gate arms below are inherently
                // current (the gate re-proves Established + ownership
                // per packet) and are unchanged.
                let session_hit_fabric_adopted = flow.as_ref().is_some_and(|flow| {
                    (fabric_link_ingress
                        && !crate::tcp_flags::has_syn(meta.tcp_flags)
                        && sessions
                            .fabric_established_decision_for_wire_at(&flow.forward_key, now_ns)
                            .is_some_and(|decision| {
                                crate::afxdp::forwarding::revalidate_fabric_established_fresh(
                                    worker_ctx.forwarding,
                                    worker_ctx.forwarding_active_rgs,
                                    true,
                                    decision.resolution,
                                )
                            }))
                        || (fabric_link_ingress
                            && !crate::tcp_flags::has_syn(meta.tcp_flags)
                            && sessions.shared_established_for_wire_at(
                                worker_ctx.shared_sessions,
                                worker_ctx.shared_forward_wire_sessions,
                                &flow.forward_key,
                            )
                            // #16217 (fold N1): Established evidence
                            // alone must NOT grant the adopted
                            // exemption (which Wire28 threads into
                            // `allow_replace_local`): the shared-wire
                            // arm folds through the SAME ownership gate
                            // as arm 3, so a non-owner holding an
                            // Established shared row cannot adopt (and
                            // cannot replace a local incumbent).
                            && crate::afxdp::shared_ops::fabric_adoption_gate_for_wire(
                                worker_ctx.forwarding,
                                worker_ctx.ha_state,
                                worker_ctx.forwarding_active_rgs,
                                now_secs,
                                sessions,
                                worker_ctx.shared_sessions,
                                worker_ctx.shared_forward_wire_sessions,
                                &worker_ctx.shared_owner_rg_indexes,
                                &flow.forward_key,
                                now_ns,
                                worker_ctx.dynamic_neighbors,
                            ))
                        || (fabric_link_ingress
                            && !crate::tcp_flags::has_syn(meta.tcp_flags)
                            && crate::afxdp::shared_ops::fabric_adoption_gate_for_wire(
                                worker_ctx.forwarding,
                                worker_ctx.ha_state,
                                worker_ctx.forwarding_active_rgs,
                                now_secs,
                                sessions,
                                worker_ctx.shared_sessions,
                                worker_ctx.shared_forward_wire_sessions,
                                &worker_ctx.shared_owner_rg_indexes,
                                &flow.forward_key,
                                now_ns,
                                worker_ctx.dynamic_neighbors,
                            ))
                });
                // #16217 (Opus final4): the gate-proved recovery
                // context for this packet, built from the same gate
                // the arms above consult. `Some` only when the gate
                // qualifies the tuple (Established + this node owns
                // the candidate's install-table egress RG in the
                // fresh set); the adopted resolve's recovery then
                // re-resolves in that install table and restores
                // only candidates under the proved RG. The local-mark
                // arm carries no gate candidate, so it passes `None`
                // and its resolve keeps the terminal on any recovery
                // shape (the mark's own fresh-set revalidation above
                // is its ownership proof, unchanged).
                let session_hit_adopted_recovery = if session_hit_fabric_adopted {
                    flow.as_ref().and_then(|flow| {
                        crate::afxdp::shared_ops::fabric_adoption_recovery_for_wire(
                            worker_ctx.forwarding,
                            worker_ctx.ha_state,
                            worker_ctx.forwarding_active_rgs,
                            now_secs,
                            sessions,
                            worker_ctx.shared_sessions,
                            worker_ctx.shared_forward_wire_sessions,
                            &worker_ctx.shared_owner_rg_indexes,
                            &flow.forward_key,
                            now_ns,
                            worker_ctx.dynamic_neighbors,
                        )
                    })
                } else {
                    None
                };
                let mut decision = if let Some(flow) = flow.as_ref() {
                    if !owner_syn_reuse
                        && let Some(mut resolved) =
                            resolve_flow_session_decision_with_conntrack_and_payload_and_ack(
                                sessions,
                                binding.bpf_maps.session_map.handle(),
                                crate::afxdp::session_glue::SharedSessionRefs {
                                    sessions: worker_ctx.shared_sessions,
                                    nat_sessions: worker_ctx.shared_nat_sessions,
                                    forward_wire_sessions: worker_ctx.shared_forward_wire_sessions,
                                    owner_rg_indexes: &worker_ctx.shared_owner_rg_indexes,
                                    peer_worker_commands: worker_ctx.peer_worker_commands,
                                    worker_commands_by_id: worker_ctx.worker_commands_by_id,
                                    conntrack: crate::afxdp::session_glue::ConntrackFds {
                                        v4: conntrack_v4_fd,
                                        v6: conntrack_v6_fd,
                                    },
                                    tick: crate::afxdp::session_glue::Tick::from_ns(now_ns),
                                },
                                worker_ctx.forwarding,
                                worker_ctx.ha_state,
                                worker_ctx.dynamic_neighbors,
                                flow,
                                meta.protocol,
                                meta.tcp_flags,
                                tcp_payload_len(packet_frame, meta),
                                meta.ingress_ifindex as i32,
                                meta.ingress_vlan_id,
                                fabric_ingress_for_session,
                                fabric_link_ingress,
                                ha_startup_grace_until_secs,
                                worker_id,
                                unique_unstamped_fabric_nat_match.take(),
                                // #16042: parsed ack for the promote gate.
                                pending_tcp_seq_note.map(|(_, ack, _, _)| ack),
                                session_hit_fabric_adopted,
                                session_hit_adopted_recovery,
                            )
                    {
                        // #10597 G5: a queued WireGuard record may only enter
                        // the worker's local-delivery path. Use the pipeline's
                        // final FIB result here (not the ingress interface's
                        // primary address helpers), so loopback/management
                        // addresses on another interface remain reachable.
                        if transit_destination_class_drop(
                            worker_ctx.forwarding,
                            resolved.decision.resolution.disposition,
                            flow.dst_ip,
                            resolved.decision.nat.rewrite_dst,
                            flow.forward_key.routing_domain,
                            ForwardPacketMeta::from(meta),
                            fabric_arrival_zone,
                        ) {
                            telemetry.counters.record_martian_drop();
                            binding.scratch.scratch_recycle.push(desc.addr);
                            continue;
                        }
                        // #13638: session hits that fall through the flow
                        // cache must meet the same transit guards as cached
                        // hits BEFORE promotion, close-state mutation, TTL
                        // replies, or per-session revalidation side effects.
                        // The common tail is too late: in particular a spoofed
                        // group-MAC RST can close the hit before reaching it.
                        if matches!(
                            resolved.decision.resolution.disposition,
                            ForwardingDisposition::ForwardCandidate
                                | ForwardingDisposition::FabricRedirect
                        ) && ForwardPacketMeta::from(meta)
                            .l3_addrs_unfiltered()
                            .is_some_and(|(source, destination)| {
                                worker_ctx
                                    .forwarding
                                    .bindless_ipsec_selector_fence
                                    .matches_with_nat(source, destination, resolved.decision.nat)
                            })
                        {
                            binding.scratch.scratch_recycle.push(desc.addr);
                            dbg_count!(telemetry.dbg.policy_deny += 1);
                            telemetry.counters.record_transit_ipsec_fence_drop();
                            continue;
                        }
                        if transit_source_class_drop(
                            worker_ctx.forwarding,
                            resolved.decision.resolution.disposition,
                            flow.src_ip,
                            flow.forward_key.routing_domain,
                            ForwardPacketMeta::from(meta),
                            fabric_arrival_zone,
                        ) {
                            binding.scratch.scratch_recycle.push(desc.addr);
                            telemetry.counters.record_transit_source_martian_drop();
                            continue;
                        }
                        if matches!(
                            resolved.decision.resolution.disposition,
                            ForwardingDisposition::ForwardCandidate
                                | ForwardingDisposition::MissingNeighbor
                                | ForwardingDisposition::FabricRedirect
                        ) && l2_group_unicast_ip
                            && owned_packet_frame.is_none()
                        {
                            binding.scratch.scratch_recycle.push(desc.addr);
                            telemetry.counters.record_transit_l2_group_drop();
                            continue;
                        }
                        if is_injected
                            && resolved.decision.resolution.disposition
                                != ForwardingDisposition::LocalDelivery
                        {
                            crate::afxdp::wg_uncovered_forward::WG_UNCOVERED_NONLOCAL_TOTAL
                                .fetch_add(1, Ordering::Relaxed);
                            binding.scratch.scratch_recycle.push(desc.addr);
                            continue;
                        }
                        telemetry.counters.session_hits += 1;
                        dbg_count!(telemetry.dbg.session_hit += 1);
                        // #9519/#10670: may THIS packet act for the session it
                        // hit? A session belongs to the zone that admitted it.
                        // Direct arrivals resolve their live zone; a stamped
                        // fabric arrival uses its validated peer-zone stamp.
                        // A different zone is FOREIGN: it is judged by its own
                        // policy below and may not revoke, re-stamp, tear down
                        // or cache the entry — except from the session's own
                        // admitting interface, which only a commit can have
                        // moved (#9384). An unstamped overlay has no foreign
                        // arrival zone and remains an owner; #11064 still
                        // checks its packet's ICMP type/code below.
                        let (foreign_arrival_zone, may_revoke) = match session_hit_authority(
                            worker_ctx.forwarding,
                            &resolved.metadata,
                            resolved.origin,
                            meta,
                            fabric_ingress_for_session,
                            fabric_arrival_zone,
                        ) {
                            HitAuthority::Owner => (None, true),
                            HitAuthority::Foreign {
                                arrival_zone,
                                on_admitting_interface,
                            } => (Some(arrival_zone), on_admitting_interface),
                        };
                        if foreign_arrival_zone.is_none() {
                            // #19226: apply only pre-gate Owner effects (stale
                            // translated peer-synced purge and clean shared-hit
                            // materialization). Synced-session promotion stays
                            // deferred on `resolved.deferred_synced_promotion`
                            // and commits strictly after every terminal drop
                            // gate in `commit_deferred_owner_hit`.
                            crate::afxdp::session_glue::apply_deferred_synced_pre_gate_effects(
                                sessions,
                                binding.bpf_maps.session_map.handle(),
                                crate::afxdp::session_glue::SharedSessionRefs {
                                    sessions: worker_ctx.shared_sessions,
                                    nat_sessions: worker_ctx.shared_nat_sessions,
                                    forward_wire_sessions: worker_ctx.shared_forward_wire_sessions,
                                    owner_rg_indexes: &worker_ctx.shared_owner_rg_indexes,
                                    peer_worker_commands: worker_ctx.peer_worker_commands,
                                    worker_commands_by_id: worker_ctx.worker_commands_by_id,
                                    conntrack: crate::afxdp::session_glue::ConntrackFds {
                                        v4: conntrack_v4_fd,
                                        v6: conntrack_v6_fd,
                                    },
                                    tick: crate::afxdp::session_glue::Tick::from_ns(now_ns),
                                },
                                worker_ctx.forwarding,
                                meta.tcp_flags,
                                worker_id,
                                crate::afxdp::session_glue::SessionHitVerdict::Owner,
                                &mut resolved,
                                &mut binding.scratch.scratch_filter_revoked_keys,
                            );
                        } else {
                            // A foreign verdict discards promotion effects.
                            resolved.deferred_shared_materialization = None;
                            resolved.deferred_synced_promotion = None;
                            resolved.deferred_synced_purge = None;
                        }
                        // #19153 folds 1-2 (Codex P1, P2): this packet's
                        // shared-hit materialize found the captured
                        // incarnation gone or replaced, or a current row that
                        // differs from the capture in a compared field (judged
                        // before the install, which then took none of this
                        // packet's flags). Its decision is the capture's,
                        // which shared no longer names, so it is not
                        // forwarded: the frame is recycled as the input-filter
                        // drop below recycles a denied Owner packet. The
                        // materialize already dropped the capture-derived
                        // promotion and revalidation; the next packet resolves
                        // current state.
                        if resolved.materialize_divergence
                            == crate::afxdp::session_glue::MaterializeDivergence::Drop
                        {
                            crate::afxdp::session_glue::note_materialize_divergence_drop();
                            binding.scratch.scratch_recycle.push(desc.addr);
                            continue;
                        }
                        // #12265/#11373: route revalidation may use this
                        // packet's ingress/fabric context. Persist it only
                        // after #9519 confirms Owner; a foreign packet may
                        // use its local resolution for this packet's verdict,
                        // but never stamps or rehomes the owner's session, nor
                        // invalidates its policy verdict (#12074). Persist
                        // before the deferred close below, as the inline write
                        // did, so a #9412 close Update carries the new route.
                        // #17063: the persist itself lives in
                        // `apply_deferred_forwarding_revalidation`, the
                        // single source of truth the test wrapper also
                        // calls — no second copy to drift.
                        if foreign_arrival_zone.is_none() {
                            crate::afxdp::session_glue::apply_deferred_forwarding_revalidation(
                                sessions,
                                &mut resolved,
                            );
                        }
                        // #13938 / #19175 / #19226: Owner hit replay (TCP close
                        // stamp, handshake completion, companion propagation, HA
                        // session-state Update, shared close publication, BPF
                        // conntrack timeout restamp) is NOT executed here while
                        // per-packet drop gates (input filter, PBR, revocation,
                        // owner-ICMP, host-inbound, lo0, junos-host, TTL expiry,
                        // and egress output filter / CoS policer) can still
                        // discard this frame. It is armed at the end of this arm
                        // and committed in `commit_deferred_owner_hit` only on
                        // an admitted delivery path.
                        // The zone the filter and host-inbound consumers below
                        // judge by: the entry's for an owner, exactly as before
                        // #9519; the arrival zone for a foreign packet.
                        let authority_zone =
                            foreign_arrival_zone.unwrap_or(resolved.metadata.ingress_zone);
                        // #10467: a changed FORWARD PBR identity must not
                        // mutate only one cached direction. Tear down the pair
                        // and let the next packet take the normal MISS path,
                        // which recomputes egress-zone policy and both routes.
                        // #11324: a REVERSE companion is different: its native
                        // identity belongs to the FORWARD ingress. A matching
                        // PBR term on this reply's own ingress steers this
                        // direction in place; it must not tear down the pair.
                        // #10038 Part C / #10630: a TUN-origin forward HIT
                        // declines PBR revalidation outright. Self-originated
                        // runs no PBR admission, so there is no admitting
                        // identity to re-derive — and the tunneled endpoint
                        // pin would revoke it against a native fresh lookup
                        // that was never its admitting table. The #10605
                        // blanket tunneled exemption used to decline this by
                        // accident; the exemption is now explicit.
                        // #10808: the TUN-origin REVERSE declines too. When
                        // its stamp was (0,0), the live native derivation
                        // (the tunnel's instance identity) mismatched it and
                        // every VRF reply-packet revalidation revoked the
                        // pair it should have delivered. The stamp now names
                        // the tunnel instance's table for stale re-resolves
                        // (#12503); that is still no admitting identity, so
                        // the same philosophy holds: nothing to re-derive.
                        let stale_pbr_route = if foreign_arrival_zone.is_none()
                            && !tun_origin_forward(
                                &resolved.decision,
                                &resolved.metadata,
                                resolved.origin,
                            )
                            && !tun_origin_reverse(&resolved.metadata, resolved.origin)
                        {
                            revalidate_static_pbr_route_on_session_hit(
                                worker_ctx.forwarding,
                                worker_ctx.dynamic_neighbors,
                                sessions,
                                &resolved.key,
                                flow,
                                packet_frame,
                                meta,
                                ingress_zone_override,
                                resolved.decision,
                                resolved.metadata.is_reverse,
                            )
                        } else {
                            None
                        };
                        // #19171 fold 1 (codex-e P2-1): the re-selected route
                        // is a RAW FIB answer, and a peer-owned connected
                        // prefix now answers it with the peer-owned interface.
                        // Judge it as any re-resolved session route is judged
                        // (HA, then the fabric-arrival composition) before it
                        // is persisted or used.
                        let stale_pbr_route = stale_pbr_route.map(|mut route| {
                            let pre_judge = route.resolution;
                            route.resolution = crate::afxdp::session_glue::judge_packet_route(
                                worker_ctx.forwarding,
                                worker_ctx.ha_state,
                                now_secs,
                                route.resolution,
                                meta.ingress_ifindex as i32,
                                ha_startup_grace_until_secs,
                                fabric_link_ingress,
                                resolved.metadata.ingress_zone,
                            );
                            if route.resolution.disposition
                                == ForwardingDisposition::FabricRedirect
                                && pre_judge.disposition != ForwardingDisposition::FabricRedirect
                            {
                                let peer_dst = resolved
                                    .metadata
                                    .nat64_reverse
                                    .as_ref()
                                    .map(|r| IpAddr::V6(r.orig_src_v6))
                                    .or(resolved.decision.nat.rewrite_dst)
                                    .unwrap_or(flow.dst_ip);
                                route.resolution = stamp_fabric_redirect_peer_mtu(
                                    route.resolution,
                                    worker_ctx.forwarding,
                                    pre_judge,
                                    Some(peer_dst),
                                    Some(worker_ctx.dynamic_neighbors),
                                    false,
                                );
                            }
                            route
                        });
                        // #3073: re-count established packets on the admitting
                        // policy's counter. The cold path counts packet 1 in
                        // `apply_frag_deny_override_and_count`; this covers
                        // later session hits (and reverse-companion replies).
                        // Thus `show security policies hit-count` reflects
                        // the rule's real traffic load, not just the first
                        // frame of each flow.
                        // The production resolver
                        // (`resolve_flow_session_decision_with_conntrack_and_payload_and_ack`)
                        // never runs policy
                        // evaluation, so a packet reaching here was never counted
                        // by the cold path: exactly-once holds. The per-worker
                        // coalescer keeps this off the shared counter cacheline.
                        // #3322: prefer the session's reorder-stable bound
                        // handle over the positional idx so a live policy
                        // reorder cannot re-attribute this established flow's
                        // packets to a different rule.
                        //
                        // #3706/#15664: on the LocalDelivery (host-bound)
                        // path the established-hit junos-host re-check below
                        // re-derives the verdict WITHOUT counting a permit
                        // (#15664): it counts only a matched Deny/Reject.
                        // A permitted (or unmatched) LocalDelivery hit is
                        // therefore counted HERE, through this session's
                        // admission-bound handle, exactly once — the same
                        // site that counts transit hits. Before #15664 the
                        // re-check counted through the LIVE first-match, so
                        // an `insert` reorder re-attributed established
                        // host-bound traffic to the inserted rule and a
                        // foreign-arrival packet (which skips this block
                        // via the `foreign_arrival_zone.is_none()` guard)
                        // still incremented a junos-host counter through
                        // the re-check. The #3706 permit attribution —
                        // policy_id / log flags / the bound counter handle
                        // used for close-time re-resolution + HA sync —
                        // stays stamped on the session. A LocalDelivery hit
                        // the re-check DENIES is counted on the denying
                        // rule by the re-check and dropped below before
                        // delivery; counting it here too (on the admitting
                        // permit) would charge a dropped packet to a rule
                        // that did not drop it — the pre-#15664 shape
                        // charged it to the live deny instead, which the
                        // re-check now preserves. Solicited-exempt hits
                        // skip the re-check entirely and are counted here
                        // like any other permitted hit.
                        //
                        // #5445: the bound hit-counter Arc is NO LONGER carried
                        // on the per-packet established-hit `SessionLookup`
                        // (cloning it there bumped the shared `Arc` refcount —
                        // a `LOCK XADD` — on every established-session lookup,
                        // the #919 hot-path atomic). Re-source it once here:
                        // prefer the value the resolve threaded (the session-
                        // MISS / forward-wire paths still carry it, an owner
                        // handoff), else BORROW-and-clone it from THIS worker's
                        // own session-table entry (the established-hit path,
                        // whose lookup return is now counter-stripped). Both
                        // sources are contention-free (owned local metadata /
                        // per-worker table). `None` (idx-0 / peer-synced
                        // transient not in the local table) falls back to the
                        // positional `policy_counter_idx`, exactly as
                        // `resolve_session_hit_counter(None, idx)` did before.
                        // The single clone here replaces the two prior per-
                        // packet Arc clones (the lookup return + the flow-cache
                        // stamp), and hands ownership straight to the flow-cache
                        // entry below.
                        let bound_policy_counter = match resolved.metadata.policy_counter.clone() {
                            some @ Some(_) => some,
                            None => sessions
                                .bound_policy_counter_for(&flow.forward_key)
                                .cloned(),
                        };
                        // #9519: a foreign packet is not the admitting rule's
                        // traffic, whatever its own zone decides below.
                        // #15664: LocalDelivery is no longer excluded — its
                        // permitted hits count through the bound handle here
                        // (the hit re-check below counts only Deny/Reject).
                        // #15947 (H30-03 arm 1): a LocalDelivery hit is
                        // NOT counted here. The junos-host re-check below
                        // may still deny+revoke it, and that re-check counts
                        // the denying rule itself; counting the admitting
                        // permit here too charged one dropped packet to
                        // both rules — the exact double-count the #15664
                        // comment block above says must not happen. The
                        // re-check counts only Deny/Reject, so a permitted
                        // LocalDelivery hit would go uncounted if we simply
                        // skipped it: it is counted AFTER the re-check
                        // passes, at the LocalDelivery tail below. Transit
                        // hits keep counting here (no re-check follows).
                        // Triple-review fold: no session-hit permit credit
                        // is issued here for ANY disposition. Owner-ICMP,
                        // foreign, policy-revalidation, and LocalDelivery
                        // verdicts below can still deny/revoke this packet;
                        // all of those arms continue before the single
                        // deferred credit site after the junos-host tail.
                        let _ = &bound_policy_counter;
                        // #9519: never seed the flow cache from a FOREIGN packet.
                        // The cache keys on logical ingress (#5139), so a descriptor
                        // seeded here would serve that zone's later packets with no
                        // authority check at all.
                        // #18552 (review F1): nor from a packet whose synced
                        // promotion was deferred. Cache hits never promote and
                        // forwarding entries never expire, so a seeded deferral
                        // would leave the owned flow peer-synced for its life.
                        // #19153 fold 2: a packet whose materialize found a
                        // current row that differs from its capture never
                        // gets here (it is recycled above).
                        flow_cache_install_failed = resolved.install_failed
                            || resolved.promotion_deferred
                            || foreign_arrival_zone.is_some();
                        if resolved.created {
                            telemetry.counters.session_creates += 1;
                            dbg_count!(telemetry.dbg.session_create += 1);
                            // Mirror new session to BPF conntrack map for
                            // `show security flow session` zone/interface display.
                            // #2008 M5: resolve the application id from the
                            // 5-tuple so the conntrack entry carries app_id.
                            // #3321: resolve directionally — the service port
                            // is the dst on a forward-keyed session, the src on
                            // a reverse-keyed one, so a forward flow with a
                            // service-valued SOURCE port is not mislabeled.
                            // #3416: resolve the forward service port from the
                            // post-translation (DNAT-rewritten) destination so a
                            // port-forwarded session's conntrack row carries the
                            // admitting application, not the pre-NAT public port.
                            let app_id = worker_ctx.forwarding.app_catalog.lookup_admitted(
                                flow.forward_key.protocol,
                                flow.forward_key.src_port,
                                flow.forward_key.dst_port,
                                resolved.metadata.is_reverse,
                                resolved.decision.nat.rewrite_dst_port,
                            );
                            // #5213: mirror the STABLE session id from the just-
                            // installed table entry so `show security flow
                            // session` reports the SAME id RT_FLOW emits.
                            let session_id = resolved.session_id;
                            // #8125: resolved from the same entry, so the row's
                            // `Timeout:` column reports the window in force.
                            // #19175 fold 1 / #19226: publish with the open
                            // pre-replay timeout here; if the Owner packet
                            // survives every drop gate and `replay_owner_hit`
                            // closes the synthesized row, `commit_deferred_owner_hit`
                            // restamps the conntrack row's timeout to the close
                            // window. A filter-dropped closing packet therefore
                            // leaves both the session and its conntrack row open.
                            let timeout_secs = resolved.timeout_secs;
                            let state = sessions.conntrack_state_for(&flow.forward_key);
                            publish_bpf_conntrack_entry_with_source_nat(
                                conntrack_v4_fd,
                                conntrack_v6_fd,
                                &flow.forward_key,
                                resolved.decision,
                                &resolved.metadata,
                                worker_ctx.forwarding.alg_disable_flags,
                                app_id,
                                session_id,
                                timeout_secs,
                                resolved.origin,
                                resolved.source_nat_static,
                                state,
                            );
                        }
                        if worker_ctx.forwarding.has_dpi {
                            let dpi_disp = dpi_hook::inspect_session_packet_dpi(
                                sessions,
                                worker_ctx.forwarding,
                                worker_ctx.dynamic_neighbors,
                                worker_ctx.ha_state,
                                conntrack_v4_fd,
                                conntrack_v6_fd,
                                &resolved.key,
                                flow,
                                resolved.decision,
                                &resolved.metadata,
                                resolved.session_id,
                                packet_frame,
                                meta,
                                now_ns,
                                now_secs,
                                false,
                            );
                            match dpi_disp {
                                dpi_hook::DpiHookDisposition::Continue {
                                    cos_queue_id,
                                    dscp_rewrite,
                                } => {
                                    dpi_cos_override = (cos_queue_id, dscp_rewrite);
                                    if cos_queue_id.is_some() || dscp_rewrite.is_some() {
                                        flow_cache_install_failed = true;
                                    }
                                }
                                dpi_hook::DpiHookDisposition::Pending => {
                                    flow_cache_install_failed = true;
                                }
                                dpi_hook::DpiHookDisposition::Steer {
                                    cos_queue_id,
                                    dscp_rewrite,
                                    pbr_override,
                                } => {
                                    dpi_cos_override = (cos_queue_id, dscp_rewrite);
                                    if let Some((new_res, tbl_domain, tbl_check)) = pbr_override {
                                        let canonical = dpi_hook::canonical_forward_dpi_context(
                                            &resolved.key,
                                            resolved.decision,
                                            &resolved.metadata,
                                        );
                                        sessions.update_decision_for_dpi_pbr(
                                            &canonical.forward_key,
                                            new_res,
                                            tbl_domain,
                                            tbl_check,
                                        );
                                        if !resolved.metadata.is_reverse {
                                            resolved.decision.resolution = new_res;
                                            resolved.decision.install_table_domain = tbl_domain;
                                            resolved.decision.install_table_check = tbl_check;
                                        }
                                        collect_revoked_flow_cache_keys(
                                            &resolved.key,
                                            &canonical.forward_key,
                                            resolved.decision.nat,
                                            &mut binding.scratch.scratch_filter_revoked_keys,
                                        );
                                    }
                                    flow_cache_install_failed = true;
                                }
                                dpi_hook::DpiHookDisposition::Deny { policy_id, app_id }
                                | dpi_hook::DpiHookDisposition::Reject { policy_id, app_id } => {
                                    let is_reject = matches!(
                                        dpi_disp,
                                        dpi_hook::DpiHookDisposition::Reject { .. }
                                    );
                                    let action = if is_reject {
                                        PolicyAction::Reject
                                    } else {
                                        PolicyAction::Deny
                                    };
                                    let canonical = dpi_hook::canonical_forward_dpi_context(
                                        &resolved.key,
                                        resolved.decision,
                                        &resolved.metadata,
                                    );
                                    let owner_rg_id = owner_rg_for_resolution(
                                        worker_ctx.forwarding,
                                        resolved.decision.resolution,
                                    );
                                    deny_reply_and_emit(
                                        &mut binding.tx_pipeline,
                                        worker_ctx.forwarding,
                                        worker_ctx.event_stream,
                                        binding.ifindex,
                                        packet_frame,
                                        meta,
                                        flow,
                                        telemetry.counters,
                                        &resolved.decision.nat,
                                        canonical.from_zone_id,
                                        canonical.to_zone_id,
                                        owner_rg_id,
                                        policy_id,
                                        action,
                                        app_id,
                                        now_ns,
                                    );
                                    telemetry.counters.cold().policy_denied_packets += 1;
                                    sessions.dpi.remove_session(resolved.session_id);
                                    if may_revoke {
                                        delete_terminal_filtered_session(
                                            sessions,
                                            binding.bpf_maps.session_map.handle(),
                                            crate::afxdp::session_glue::SharedSessionRefs {
                                                sessions: worker_ctx.shared_sessions,
                                                nat_sessions: worker_ctx.shared_nat_sessions,
                                                forward_wire_sessions: worker_ctx
                                                    .shared_forward_wire_sessions,
                                                owner_rg_indexes: &worker_ctx
                                                    .shared_owner_rg_indexes,
                                                peer_worker_commands: worker_ctx
                                                    .peer_worker_commands,
                                                worker_commands_by_id: worker_ctx
                                                    .worker_commands_by_id,
                                                conntrack:
                                                    crate::afxdp::session_glue::ConntrackFds {
                                                        v4: conntrack_v4_fd,
                                                        v6: conntrack_v6_fd,
                                                    },
                                                tick: crate::afxdp::session_glue::Tick::from_ns(
                                                    now_ns,
                                                ),
                                            },
                                            worker_ctx.forwarding,
                                            &resolved.key,
                                            resolved.decision,
                                            &resolved.metadata,
                                            resolved.origin,
                                            worker_id,
                                        );
                                        collect_revoked_flow_cache_keys(
                                            &resolved.key,
                                            &canonical.forward_key,
                                            resolved.decision.nat,
                                            &mut binding.scratch.scratch_filter_revoked_keys,
                                        );
                                    }
                                    dbg_count!(telemetry.dbg.policy_deny += 1);
                                    binding.scratch.scratch_recycle.push(desc.addr);
                                    continue;
                                }
                            }
                        }
                        if let Some(debug) = debug.as_mut() {
                            debug.from_zone = Some(resolved.metadata.ingress_zone);
                            debug.to_zone = Some(resolved.metadata.egress_zone);
                        }
                        session_ingress_zone = Some(resolved.metadata.ingress_zone);
                        session_hit_may_revoke = may_revoke;
                        // #12865: session-hit packets credit the session's
                        // admitted egress zone (a FabricRedirect resolution
                        // here would otherwise credit the transport).
                        if admission_to_zone == 0 {
                            admission_to_zone = resolved.metadata.egress_zone;
                        }
                        // #5606: carry the matched session's NAT64 reverse info
                        // (original v6 src/dst) so the live forward request built
                        // below translates a v4->v6 reply back to IPv6. Set for
                        // the reverse companion of a NAT64 flow; `None` otherwise.
                        session_nat64_reverse = resolved.metadata.nat64_reverse;
                        flow_cache_owner_rg_id = resolved.metadata.owner_rg_id;
                        // #3073: carry the admitting rule's hit-counter handle
                        // to the flow-cache entry populated below.
                        flow_cache_policy_counter_idx = resolved.metadata.policy_counter_idx;
                        // #3322/#5445: reuse the one bound counter sourced above
                        // rather than cloning from the hit lookup again.
                        flow_cache_policy_counter = bound_policy_counter;
                        apply_nat_on_fabric = true;
                        // Evaluate ordinary input policy first so a real
                        // discard/reject keeps its counted/logged semantics.
                        // A route transition overrides only an ordinary
                        // Accept, including the per-packet route-filter arm.
                        let flt_t0 = obs_batch.start_stage();
                        let (ordinary_input_filter_hit, ordinary_input_already_counted) =
                            evaluate_input_filter_on_session_hit(
                                worker_ctx.forwarding,
                                sessions,
                                &resolved.key,
                                packet_frame,
                                Some(flow),
                                meta,
                                Some(authority_zone),
                                resolved.decision.resolution.disposition,
                                now_ns,
                            );
                        obs_batch.end_stage(crate::afxdp::stage_profile::ProfileStage::Filter, flt_t0, 1);
                        let (input_filter_hit, input_already_counted) =
                            match ordinary_input_filter_hit {
                                Some(hit)
                                    if hit.eval.action == crate::filter::FilterAction::Accept =>
                                {
                                    if let Some(route) =
                                        stale_pbr_route.as_ref().filter(|route| !route.steer_only)
                                    {
                                        // The ordinary evaluator may have stamped
                                        // this entry fresh on its Accept path.
                                        if let Some(revoked_key) = route.revoked_key.as_ref() {
                                            sessions.clear_filter_revalidation(revoked_key);
                                        }
                                        (
                                            Some(SessionHitInputFilterEval {
                                                eval: NonPbrInputFilterEval {
                                                    action: crate::filter::FilterAction::Discard,
                                                    cached_log: None,
                                                    policer_drop: false,
                                                },
                                                revoked_key: route.revoked_key.clone(),
                                                log_source: FilterLogSource::Pbr,
                                            }),
                                            // #10566: route override is synthesized
                                            // without a counted evaluator.
                                            false,
                                        )
                                    } else {
                                        (Some(hit), ordinary_input_already_counted)
                                    }
                                }
                                Some(hit) => (Some(hit), ordinary_input_already_counted),
                                None => (
                                    stale_pbr_route
                                        .as_ref()
                                        .filter(|route| !route.steer_only)
                                        .map(|route| {
                                            if let Some(revoked_key) = route.revoked_key.as_ref() {
                                                sessions.clear_filter_revalidation(revoked_key);
                                            }
                                            SessionHitInputFilterEval {
                                                eval: NonPbrInputFilterEval {
                                                    action: crate::filter::FilterAction::Discard,
                                                    cached_log: None,
                                                    policer_drop: false,
                                                },
                                                revoked_key: route.revoked_key.clone(),
                                                log_source: FilterLogSource::Pbr,
                                            }
                                        }),
                                    // #10566: neither a static ACCEPT nor a
                                    // synthesized PBR discard was counted.
                                    false,
                                ),
                            };
                        let _ = &input_already_counted;
                        // #13641: cache seeding is not an accounting
                        // chokepoint. It is skipped for non-cacheable
                        // session hits, failed installs, local delivery, and
                        // fragments. Charge the static INPUT `then count`
                        // handles here for every hit the ordinary evaluator
                        // did not already count; the seed then sees the
                        // updated flag and cannot double-charge cacheable
                        // forwarding hits.
                        if !ordinary_input_already_counted {
                            evaluate_non_pbr_input_filter_counters_cached(
                                worker_ctx.forwarding,
                                Some(flow),
                                meta,
                            )
                            .for_each(|counter| {
                                crate::filter::record_filter_counter(counter, meta.pkt_len as u64);
                            });
                        }
                        // The cache seed must not be responsible for charging
                        // any session-hit packet: counted evaluators and this
                        // static-handle walk have both already paid it. Use
                        // the ordinary evaluator's result above because a
                        // synthesized PBR verdict can reset the final
                        // `input_already_counted` flag despite an ordinary
                        // per-packet filter having counted.
                        seed_packet_already_counted = true;
                        if let Some(input_filter_hit) = input_filter_hit {
                            // #14120: an inline-metered policer drop on a
                            // host-bound hit is a silent Discard (never a
                            // reject reply), folded before any consumer.
                            let input_filter_eval = {
                                let mut eval = input_filter_hit.eval;
                                eval.action = policer_drop_action(eval.action, eval.policer_drop);
                                eval
                            };
                            let input_filter_revoked_key = input_filter_hit.revoked_key;
                            // #8114 item 1: a verdict that came from a matched
                            // `routing-instance` term is logged as PBR, the same
                            // source `ingress_route_table_override` stamps on
                            // that term for a session-MISS packet.
                            let input_filter_log_source = input_filter_hit.log_source;
                            // #2521/#3615: a filter `then reject` synthesizes a
                            // TCP RST / ICMP unreachable back toward the source
                            // (same machinery as policy reject); `discard` stays
                            // a silent drop. Enqueue the reply FIRST so the
                            // `then log` filter-log below reports the TRUTHFUL
                            // action — a reject whose reply fail-closes
                            // (budget/rate/parse/output-filter) logs DENY, not
                            // REJECT.
                            let reject_reply_enqueued =
                                if let crate::filter::FilterAction::Reject(reject_msg) =
                                    input_filter_eval.action
                                {
                                    enqueue_filter_reject_reply(
                                        &mut binding.tx_pipeline,
                                        worker_ctx.forwarding,
                                        worker_ctx.event_stream,
                                        binding.ifindex,
                                        packet_frame,
                                        meta,
                                        flow,
                                        telemetry.counters,
                                        reject_msg,
                                    )
                                } else {
                                    false
                                };
                            if let Some(cached_log) = input_filter_eval.cached_log {
                                emit_input_filter_log_match(
                                    worker_ctx.forwarding,
                                    worker_ctx.event_stream,
                                    flow,
                                    meta,
                                    cached_log,
                                    input_filter_log_source,
                                    reject_reply_enqueued,
                                    now_ns,
                                );
                            }
                            if input_filter_eval.action != crate::filter::FilterAction::Accept {
                                // #9519: a FOREIGN packet's filter verdict drops
                                // that packet; it cannot revoke a session another
                                // zone admitted.
                                if let Some(revoked_key) = input_filter_revoked_key
                                    && may_revoke
                                {
                                    // #7212: the verdict came from a STATIC
                                    // input-filter revalidation, so the filter
                                    // now denies this FLOW, not merely this
                                    // packet. Revoke the session: pair-aware
                                    // teardown (#5622 deletes forward AND
                                    // reverse, releases the source-NAT / NAT64
                                    // reservation exactly once via the forward
                                    // entry, and emits the FORWARD close delta
                                    // even when the reverse half is the one that
                                    // hit the deny), then evict both directions'
                                    // flow-cache slots on every binding of this
                                    // worker in THIS tick.
                                    //
                                    // Without the eviction the descriptor
                                    // outlives the session it was seeded from —
                                    // the #6457 failure mode — and the revoked
                                    // 5-tuple keeps forwarding off a cached
                                    // `RewriteDescriptor` with no session row.
                                    //
                                    // TWO windows remain, and both are stated
                                    // rather than claimed closed. #8114 item 3
                                    // MEASURED them, and corrected the first.
                                    //
                                    // (1) SAME BINDING, not a sibling one. The
                                    // keys are drained in `worker/lifecycle.rs`
                                    // at the END of this binding's
                                    // `poll_binding`, so the descriptors that
                                    // can still be served off the stale slot are
                                    // the ones already queued behind this one in
                                    // THIS binding's ring — at most
                                    // `REVOCATION_FLOW_CACHE_WINDOW_DESCRIPTORS`
                                    // (255 = 4 batches x 64, minus this
                                    // descriptor). An earlier revision of this
                                    // comment said "arriving on a sibling
                                    // binding of this worker"; that cannot
                                    // happen — the drain evicts across `left` +
                                    // `current` + `right` in one call, before
                                    // the worker's loop polls any sibling, so a
                                    // sibling's slot is gone before one of its
                                    // descriptors is looked at. Pinned by
                                    // `the_revocation_window_is_open_until_the_
                                    // drain_and_shut_after_it_8114`.
                                    //
                                    // (2) Sibling WORKERS evict on their next
                                    // tick via the `replicate_session_delete` ->
                                    // DeleteSynced -> #6457 path the teardown
                                    // queues. That is the larger window, and it
                                    // is entangled with #8114 item 4: a delete a
                                    // FULL queue refuses is never delivered at
                                    // all. #8576 repaired the NAT half of that
                                    // drop; the cache half is not repairable
                                    // from this thread.
                                    //
                                    // Both are the promptness every other
                                    // revocation primitive here has, including
                                    // the operator's own `clear security flow
                                    // session`. Closing (1) means breaking the
                                    // RX batch on every revocation — a
                                    // packet-path cost every configuration pays
                                    // — to bound 255 descriptors of one revoked
                                    // flow. #8114 item 3 took the measurement
                                    // and declined the mechanism.
                                    // #7212: `revoked_key` is the CANONICAL key
                                    // the revalidation resolved — NOT
                                    // `resolved.key`, which is the WIRE tuple
                                    // and, on the NAT reverse-translated alias
                                    // path, names no entry in the primary index.
                                    delete_terminal_filtered_session(
                                        sessions,
                                        binding.bpf_maps.session_map.handle(),
                                        crate::afxdp::session_glue::SharedSessionRefs {
                                            sessions: worker_ctx.shared_sessions,
                                            nat_sessions: worker_ctx.shared_nat_sessions,
                                            forward_wire_sessions: worker_ctx
                                                .shared_forward_wire_sessions,
                                            owner_rg_indexes: &worker_ctx.shared_owner_rg_indexes,
                                            peer_worker_commands: worker_ctx.peer_worker_commands,
                                            worker_commands_by_id: worker_ctx.worker_commands_by_id,
                                            conntrack: crate::afxdp::session_glue::ConntrackFds {
                                                v4: conntrack_v4_fd,
                                                v6: conntrack_v6_fd,
                                            },
                                            tick: crate::afxdp::session_glue::Tick::from_ns(now_ns),
                                        },
                                        worker_ctx.forwarding,
                                        &revoked_key,
                                        resolved.decision,
                                        &resolved.metadata,
                                        resolved.origin,
                                        worker_id,
                                    );
                                    collect_revoked_flow_cache_keys(
                                        &resolved.key,
                                        &revoked_key,
                                        resolved.decision.nat,
                                        &mut binding.scratch.scratch_filter_revoked_keys,
                                    );
                                    dbg_count!(telemetry.dbg.filter_revoked_sessions += 1);
                                }
                                binding.scratch.scratch_recycle.push(desc.addr);
                                continue;
                            }
                        }
                        // #15947 (H29-02 arm 3) / #19226: TCP sequence/window
                        // state is deferred alongside `replay_owner_hit` until
                        // after every terminal drop gate (input filter, policy/
                        // SNAT revocation, owner-ICMP, host-inbound, lo0,
                        // junos-host, TTL expiry, and egress output filter /
                        // CoS policer), and runs immediately after the Owner
                        // replay in `commit_deferred_owner_hit` so #18520
                        // SYN-ACK promotion relays still see the promoted pair.
                        // #11324: persist reverse route state only after the
                        // ordinary input-filter gate accepts. A config change
                        // from reverse PBR to discard must still see its stale
                        // generation stamp and revoke the pair.
                        if let Some(route) =
                            stale_pbr_route.as_ref().filter(|route| route.steer_only)
                        {
                            let logical_ingress_ifindex = resolve_ingress_logical_ifindex(
                                worker_ctx.forwarding,
                                meta.ingress_ifindex as i32,
                                meta.ingress_vlan_id,
                            )
                            .unwrap_or(meta.ingress_ifindex as i32);
                            sessions.update_reverse_route_on_filter_hit(
                                &route.canonical_key,
                                logical_ingress_ifindex,
                                route.resolution,
                                route.install_table_domain,
                                route.install_table_check,
                            );
                            resolved.decision.resolution = route.resolution;
                            resolved.decision.install_table_domain = route.install_table_domain;
                            resolved.decision.install_table_check = route.install_table_check;
                        }
                        // #8356: re-derive ZONE POLICY on the established
                        // hit, at most once per session per config generation.
                        //
                        // #7212 above does this for the input FILTER. Not doing
                        // it for zone policy was the asymmetry #7323 accepted as
                        // a residual: a flow THIS node's newer policy would deny,
                        // whose filters permit it, surviving as a session until
                        // it ends. Peer-synced imports are where that bites
                        // hardest — they carry the PEER's verdict — and they are
                        // fenced for free, because `upsert_synced` stamps
                        // generation 0, which is never live.
                        //
                        // Deliberately AFTER the filter block: Junos order is
                        // filter then policy, and a flow the filter already
                        // denied is gone before policy is asked.
                        //
                        // Runs on EVERY session, forward direction only. See
                        // `policy_revalidation.rs` for the three ways this does
                        // NOT mirror #7212, the reverse-companion trap in
                        // particular.
                        // #9519: only an OWNER re-derives (#8356). A FOREIGN
                        // packet is judged by the policy of the zone it arrived in,
                        // and revokes only from the session's own admitting
                        // interface (#9384). Either way the revocation takes the
                        // one teardown below.
                        // #9949/#10637/#11064: SessionKey deliberately remains
                        // typeless for ICMP, so an OWNER hit can carry a cached
                        // verdict across message types. Recheck with this
                        // packet's type/code whenever an active permit or deny
                        // is type-constrained. Reverse answers still coast as
                        // return traffic; stamped and unstamped overlay owner
                        // hits use the session's recorded zone pair.
                        // #10637/#10507: a FORWARD denial drops here, exactly as
                        // #9949 did — but a REVERSE denial must NOT skip the
                        // re-derivation below. A stale reverse hit carries a
                        // pair-fail-closed duty (recorded forward + type-armed,
                        // #10507): dropping before revalidation would leave a
                        // condemned pair alive, converting a teardown into a
                        // per-packet drop. The reverse denial is therefore
                        // recorded and enforced AFTER the revocation block, so
                        // a due revocation still takes the one teardown.
                        // Source-NAT revalidation is independent of the
                        // policy-generation/ICMP/foreign-hit gates: even a
                        // fresh policy verdict cannot keep a translation the
                        // live NAT configuration no longer permits.
                        demotion_window_non_forwarding_drop =
                            resolved.demotion_window_stored_pair_only;
                        let mut session_hit_revocation =
                            source_nat_revocation_on_session_hit_with_demotion_window(
                                worker_ctx.forwarding,
                                sessions,
                                &resolved.key,
                                &resolved.metadata,
                                meta.ingress_ifindex,
                                meta.ingress_vlan_id,
                                resolved.decision,
                                flow,
                                resolved.origin,
                                resolved.source_nat_static,
                                resolved.source_nat_validation_key.as_ref(),
                                now_ns,
                                // #15791: the hitting packet's real ICMP
                                // selector, so ICMP-application DNAT
                                // sessions survive revalidation.
                                policy_packet_icmp(packet_frame, meta),
                                fabric_link_ingress,
                                // #18691: decline a non-owner's
                                // gateway-route fallback line.
                                Some((worker_ctx.ha_state, now_secs)),
                                // #18710: judge a not-yet-materialized
                                // forward companion from the shared map.
                                Some(worker_ctx.shared_sessions),
                                // #18637: keep stored-pair SNAT judgment
                                // unstamped during a demotion-window FIB skew.
                                resolved.demotion_window_stored_pair_only,
                                // #19313: record this worker's holder bit when
                                // revalidation re-reserves a local forward row.
                                worker_id,
                            );
                        // #18637: when `demotion_window_stored_pair_only` is
                        // active, `resolved.decision.resolution` is the fresh
                        // non-forwarding drop (`egress_ifindex == 0`) while
                        // the stored forward row still holds its real
                        // locally-forwarding egress. Judge `owner_hit_icmp_verdict`
                        // and `foreign_hit_verdict` against that stored forward
                        // decision so neither evaluates `to_zone == 0`.
                        let judged_hit_decision = if resolved.demotion_window_stored_pair_only {
                            sessions
                                .revalidation_canonical_key(&resolved.key)
                                .and_then(|canonical| sessions.entry_with_origin(&canonical))
                                .map(|(stored_decision, _, _)| stored_decision)
                                .unwrap_or(resolved.decision)
                        } else {
                            resolved.decision
                        };
                        let owner_icmp_verdict =
                            if session_hit_revocation.is_none() && foreign_arrival_zone.is_none() {
                                owner_hit_icmp_verdict(
                                    worker_ctx.forwarding,
                                    &resolved.metadata,
                                    judged_hit_decision,
                                    flow,
                                    meta,
                                    packet_frame,
                                    now_ns,
                                    // #17027/#12867: thread the resolver's
                                    // authenticated pre-SNAT original into
                                    // the owner verdict, as revalidation
                                    // already received it.
                                    resolved.source_nat_validation_key.as_ref(),
                                )
                            } else {
                                None
                            };
                        // `is_reverse` disambiguates the arm: the verdict is
                        // only `Some` for a forward hit or a reverse
                        // non-answer hit, never both at once.
                        let reverse_icmp_denied =
                            matches!(owner_icmp_verdict, Some(OwnerHitIcmpVerdict::Drop(_)))
                                && resolved.metadata.is_reverse;
                        if session_hit_revocation.is_none() {
                            session_hit_revocation = match foreign_arrival_zone {
                                None => {
                                    revalidate_zone_policy_on_session_hit_with_demotion_window(
                                        worker_ctx.forwarding,
                                        conntrack_v4_fd,
                                        conntrack_v6_fd,
                                        sessions,
                                        &resolved.key,
                                        &resolved.metadata,
                                        resolved.decision,
                                        Some(flow),
                                        meta,
                                        // #9384: THIS packet's fabric ingress. The from-zone
                                        // is resolved live from the arrival interface, and a
                                        // fabric-punted packet arrives on the fabric link —
                                        // not in the flow's zone — so it keeps the entry's
                                        // recorded zone instead.
                                        packet_fabric_ingress,
                                        fabric_link_ingress,
                                        worker_ctx.ha_state,
                                        worker_ctx.dynamic_neighbors,
                                        now_ns,
                                        now_secs,
                                        meta.ingress_ifindex as i32,
                                        ha_startup_grace_until_secs,
                                        resolved.origin,
                                        // #12867: the identity-checked original
                                        // tuple for a translated forward-wire
                                        // alias, so the sessionless verdict
                                        // judges the pre-SNAT source.
                                        resolved.source_nat_validation_key.as_ref(),
                                        // #18637: judge stored forward pair on
                                        // demotion-window FIB skew without
                                        // stamping on Permit.
                                        resolved.demotion_window_stored_pair_only,
                                    )
                                }
                                Some(arrival_zone) => match foreign_hit_verdict(
                                    worker_ctx.forwarding,
                                    sessions,
                                    &resolved.key,
                                    &resolved.metadata,
                                    judged_hit_decision,
                                    flow,
                                    meta,
                                    packet_frame,
                                    arrival_zone,
                                    may_revoke,
                                    now_ns,
                                    // #17027/#12867: thread the resolver's
                                    // authenticated pre-SNAT original into
                                    // the foreign verdict too.
                                    resolved.source_nat_validation_key.as_ref(),
                                ) {
                                    ForeignHitVerdict::Forward => None,
                                    // #16044: knob-driven drop of a
                                    // policy-permitted foreign hit. No
                                    // POLICY_DENY event: no policy denied
                                    // it. Count and recycle only.
                                    ForeignHitVerdict::DropForeign => {
                                        dbg_count!(telemetry.dbg.foreign_authority_drops += 1);
                                        binding.scratch.scratch_recycle.push(desc.addr);
                                        continue;
                                    }
                                    ForeignHitVerdict::Drop(deny) => {
                                        emit_session_hit_policy_deny_event(
                                            worker_ctx.forwarding,
                                            worker_ctx.event_stream,
                                            &mut binding.tx_pipeline,
                                            binding.ifindex,
                                            packet_frame,
                                            telemetry.counters,
                                            judged_hit_decision,
                                            flow,
                                            meta,
                                            deny.judged_from_zone,
                                            deny.judged_to_zone,
                                            deny,
                                            now_ns,
                                        );
                                        dbg_count!(telemetry.dbg.foreign_authority_drops += 1);
                                        binding.scratch.scratch_recycle.push(desc.addr);
                                        continue;
                                    }
                                    ForeignHitVerdict::Revoke(revocation) => Some(revocation),
                                },
                            };
                        }
                        if let Some(revocation) = session_hit_revocation {
                            // A stale source translation or denied zone-policy FLOW
                            // uses the same pair-aware teardown as filter revocation.
                            // (#5622): forward AND reverse deleted, source-NAT /
                            // NAT64 reservation released exactly once via the
                            // forward entry, forward close delta emitted. Then
                            // evict both directions' flow-cache slots on every
                            // binding of this worker in THIS tick, or the
                            // descriptor outlives the session it was seeded from
                            // (#6457) and the revoked 5-tuple keeps forwarding
                            // off a cached RewriteDescriptor with no session row.
                            //
                            // A canonical-less, sessionless revocation
                            // intentionally skips teardown and flow-cache
                            // eviction: there is no local owner/cache slot to
                            // evict.
                            // `canonical_key` is the key the revalidation
                            // resolved — NOT `resolved.key`, which is the WIRE
                            // tuple and, on the NAT reverse-translated alias
                            // path, names no entry in the primary index. The
                            // decision/metadata/origin are the JUDGED entry's,
                            // carried on the revocation — NOT `resolved`'s. On a
                            // forward hit they are the same entry; on a reverse
                            // hit (#9604) they are the FORWARD companion's, and
                            // the pairing is load-bearing: the teardown and the
                            // eviction set both derive the companion from the
                            // carried nat, and key and nat must belong to the
                            // SAME direction entry or the companion is missed
                            // (a degenerate third key under pure SNAT/DNAT, a
                            // self-identical elision under combined SNAT+DNAT).
                            if let Some(canonical_key) = revocation.canonical_key.as_ref() {
                                delete_terminal_filtered_session_with_options(
                                    sessions,
                                    binding.bpf_maps.session_map.handle(),
                                    crate::afxdp::session_glue::SharedSessionRefs {
                                        sessions: worker_ctx.shared_sessions,
                                        nat_sessions: worker_ctx.shared_nat_sessions,
                                        forward_wire_sessions: worker_ctx
                                            .shared_forward_wire_sessions,
                                        owner_rg_indexes: &worker_ctx.shared_owner_rg_indexes,
                                        peer_worker_commands: worker_ctx.peer_worker_commands,
                                        worker_commands_by_id: worker_ctx.worker_commands_by_id,
                                        conntrack: crate::afxdp::session_glue::ConntrackFds {
                                            v4: conntrack_v4_fd,
                                            v6: conntrack_v6_fd,
                                        },
                                        tick: crate::afxdp::session_glue::Tick::from_ns(now_ns),
                                    },
                                    worker_ctx.forwarding,
                                    canonical_key,
                                    revocation.decision,
                                    &revocation.metadata,
                                    revocation.origin,
                                    worker_id,
                                    revocation.allocation_conflict,
                                );
                                collect_revoked_flow_cache_keys(
                                    &resolved.key,
                                    canonical_key,
                                    revocation.decision.nat,
                                    &mut binding.scratch.scratch_filter_revoked_keys,
                                );
                            }
                            if revocation.reason
                                == policy_revalidation::PolicyRevocationReason::ZonePolicy
                            {
                                dbg_count!(telemetry.dbg.policy_revoked_sessions += 1);
                                binding
                                    .live
                                    .policy_revoked_sessions
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                            // #16215: a StaleSourceNat revocation was
                            // previously counted nowhere operator-visible
                            // (only the debug fold carried ZonePolicy), so
                            // a failover blackhole caused by first-hit SNAT
                            // revalidation was invisible in production.
                            // Count it once per revoked session, like its
                            // ZonePolicy sibling.
                            if revocation.reason
                                == policy_revalidation::PolicyRevocationReason::StaleSourceNat
                            {
                                dbg_count!(telemetry.dbg.snat_revoked_sessions += 1);
                                binding
                                    .live
                                    .snat_revoked_sessions
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                            binding.scratch.scratch_recycle.push(desc.addr);
                            continue;
                        }
                        // #10507: run policy revalidation before enforcing the
                        // owner ICMP verdict. A packet-specific type denial
                        // drops this packet, but a stale RecordedEgress session
                        // also owes a pair teardown; dropping first would leave
                        // the recorded authorization alive until session expiry.
                        // Reverse denials were already deferred for this reason.
                        if session_hit_revocation.is_none()
                            && !reverse_icmp_denied
                            && let Some(OwnerHitIcmpVerdict::Drop(deny)) = owner_icmp_verdict
                        {
                            emit_session_hit_policy_deny_event(
                                worker_ctx.forwarding,
                                worker_ctx.event_stream,
                                &mut binding.tx_pipeline,
                                binding.ifindex,
                                packet_frame,
                                telemetry.counters,
                                judged_hit_decision,
                                flow,
                                meta,
                                deny.judged_from_zone,
                                deny.judged_to_zone,
                                deny,
                                now_ns,
                            );
                            dbg_count!(telemetry.dbg.policy_deny += 1);
                            binding.scratch.scratch_recycle.push(desc.addr);
                            continue;
                        }
                        // #10637: the deferred reverse type-denial. Reaching here
                        // proves no revocation was due (a due one continued
                        // above), so the condemned-pair duty and the per-packet
                        // denial never double-count: exactly one terminal
                        // reason per packet.
                        if reverse_icmp_denied {
                            if let Some(OwnerHitIcmpVerdict::Drop(deny)) = owner_icmp_verdict {
                                emit_session_hit_policy_deny_event(
                                    worker_ctx.forwarding,
                                    worker_ctx.event_stream,
                                    &mut binding.tx_pipeline,
                                    binding.ifindex,
                                    packet_frame,
                                    telemetry.counters,
                                    resolved.decision,
                                    flow,
                                    meta,
                                    deny.judged_from_zone,
                                    deny.judged_to_zone,
                                    deny,
                                    now_ns,
                                );
                            }
                            dbg_count!(telemetry.dbg.policy_deny += 1);
                            binding.scratch.scratch_recycle.push(desc.addr);
                            continue;
                        }
                        // #10038: solicited-reply exemption. A reverse
                        // LocalDelivery HIT whose forward companion proves
                        // TUN-origin (the firewall sent the request this reply
                        // answers) skips the two NEW-session gates below
                        // (host-inbound admission, junos-host policy) — Junos
                        // runs neither on self-originated traffic nor its
                        // solicited replies. lo0, TTL, and input-filter gates
                        // still run. Short-circuit order matters: the companion
                        // lookups (local + shared) run only for reverse
                        // host-bound HITs, never the transit fast path.
                        // Owner-only (#9519): the session lookup is zoneless,
                        // so any interface spoofing a live TUN-origin reply
                        // 5-tuple HITS the reverse — and LocalDelivery foreign
                        // hits are deliberately passed onward BECAUSE the two
                        // gates below enforce arrival-zone authority
                        // (`foreign_hit_verdict`). Skipping both for a foreign
                        // packet would admit unauthenticated spoofs no WG
                        // decap ever validated. Legitimate replies arrive via
                        // tunnel decap or a fabric stamp that matches the
                        // reverse session's recorded ingress zone; an
                        // unstamped overlay retains the #9519 exemption.
                        let solicited_exempt = foreign_arrival_zone.is_none()
                            && resolved.metadata.is_reverse
                            && resolved.decision.resolution.disposition
                                == ForwardingDisposition::LocalDelivery
                            && tun_origin_reverse_exempt(
                                sessions,
                                worker_ctx.shared_sessions,
                                &resolved.key,
                                resolved.decision.nat,
                            );
                        // #3070 + #3485: on the session-HIT local-delivery path,
                        // the host-inbound-traffic zone gate runs BEFORE the lo0
                        // host-bound filter. Re-checked on every hit (so a
                        // tightened host-inbound set tears down an already
                        // established host-bound session WITHOUT an explicit
                        // purge); the ingress zone is the session metadata's
                        // recorded ingress_zone. A host-inbound DENY is a silent
                        // drop with NO lo0 side-effects (no reject reply, no lo0
                        // counter/log) — before #3485 the lo0 filter ran first, so
                        // a denied service still triggered its reject/RST/teardown/
                        // counter/log (codex-review-118 M1). Only an ADMITTED
                        // packet pays the lo0 evaluation.
                        if resolved.decision.resolution.disposition
                            == ForwardingDisposition::LocalDelivery
                        {
                            if solicited_exempt {
                                dbg_count!(telemetry.dbg.solicited_tun_origin_exempt += 1);
                            }
                            // #3609: the per-interface host-inbound override is
                            // keyed by the LOGICAL unit ifindex; resolve the
                            // physical bind port + VLAN to it so a host-bound
                            // packet on a VLAN sub-interface gets its own
                            // override (mirrors the input-filter HIT re-eval).
                            let ingress_logical = resolve_ingress_logical_ifindex(
                                worker_ctx.forwarding,
                                meta.ingress_ifindex as i32,
                                meta.ingress_vlan_id,
                            )
                            .unwrap_or(meta.ingress_ifindex as i32);
                            // #10038: a solicited reply substitutes the lo0-only
                            // evaluation for the gated one; both feed the SAME
                            // match below (None is unreachable when exempt —
                            // lo0 always answers — so the deny arm cannot fire
                            // for it, and the accept arm runs unchanged).
                            let host_bound_dst = session_host_bound_policy_dst(
                                flow,
                                resolved.key.dst_port,
                                resolved.decision,
                            );
                            let gated = if solicited_exempt {
                                // The owner-only TUN-origin reverse exemption
                                // is an explicit host-inbound proof: the forward
                                // companion was already proven as firewall-
                                // originated, while lo0/TTL/input-filter gates
                                // remain in force (#10038).
                                host_inbound_gate_proof = true;
                                Some(lo0_action_for_solicited_reply(
                                    worker_ctx.forwarding,
                                    ingress_logical,
                                    crate::afxdp::frame::term_match_extra_from_frame(
                                        packet_frame,
                                        meta,
                                    ),
                                    flow,
                                    meta,
                                    Some(authority_zone),
                                    now_ns,
                                ))
                            } else {
                                host_inbound_gated_lo0_action(
                                    worker_ctx.forwarding,
                                    ingress_logical,
                                    authority_zone,
                                    host_bound_dst.0,
                                    // #9529: the service port after destination
                                    // translation; lo0 below stays on the wire frame.
                                    host_bound_dst.1,
                                    host_bound_dst.0.is_ipv6(),
                                    // error/PMTUD control message stays admitted on a
                                    // ping-less zone (mirrors the kernel chain). 0
                                    // for non-ICMP (ignored by host_inbound_admits).
                                    // #5140: read the INNER type via `packet_frame`
                                    // (= decapped frame post native-GRE, else
                                    // `raw_frame`); `meta.l4_offset` is inner-relative
                                    // after `stage_native_gre_decap`, so indexing the
                                    // outer `raw_frame` would read the wrong byte and
                                    // could admit an ordinary echo as an exempt error.
                                    packet_frame
                                        .get(meta.l4_offset as usize)
                                        .copied()
                                        .unwrap_or(0),
                                    crate::afxdp::frame::term_match_extra_from_frame(
                                        packet_frame,
                                        meta,
                                    ),
                                    flow,
                                    meta,
                                    Some(authority_zone),
                                    now_ns,
                                )
                            };
                            match gated {
                                None => {
                                    // Host-inbound denied: silent drop, tear down
                                    // the established host-bound session.
                                    // #9519: only a packet that may act for the session tears it down.
                                    if may_revoke {
                                        delete_terminal_filtered_session(
                                            sessions,
                                            binding.bpf_maps.session_map.handle(),
                                            crate::afxdp::session_glue::SharedSessionRefs {
                                                sessions: worker_ctx.shared_sessions,
                                                nat_sessions: worker_ctx.shared_nat_sessions,
                                                forward_wire_sessions: worker_ctx
                                                    .shared_forward_wire_sessions,
                                                owner_rg_indexes: &worker_ctx
                                                    .shared_owner_rg_indexes,
                                                peer_worker_commands: worker_ctx
                                                    .peer_worker_commands,
                                                worker_commands_by_id: worker_ctx
                                                    .worker_commands_by_id,
                                                conntrack:
                                                    crate::afxdp::session_glue::ConntrackFds {
                                                        v4: conntrack_v4_fd,
                                                        v6: conntrack_v6_fd,
                                                    },
                                                tick: crate::afxdp::session_glue::Tick::from_ns(
                                                    now_ns,
                                                ),
                                            },
                                            worker_ctx.forwarding,
                                            &resolved.key,
                                            resolved.decision,
                                            &resolved.metadata,
                                            resolved.origin,
                                            worker_id,
                                        );
                                    }
                                    dbg_count!(telemetry.dbg.local += 1);
                                    // #3610/M07: account the host-inbound deny on
                                    // its OWN debug counter, NOT `policy_deny` —
                                    // conflating host-inbound drops with security-
                                    // policy denies sent dataplane investigations
                                    // down the wrong path.
                                    dbg_count!(telemetry.dbg.host_inbound_deny += 1);
                                    // #3326: account the host-inbound deny so
                                    // `GlobalCtrHostInboundDeny` (REST/Prometheus/
                                    // `show security flow statistics`) reflects the
                                    // drop. `touched` must be set so the batch is
                                    // flushed into BindingLiveState.
                                    telemetry.counters.touched = true;
                                    telemetry.counters.cold().host_inbound_denied_packets += 1;
                                    // #3610: emit the tuple-rich host-inbound deny
                                    // event so an operator can see WHICH host-bound
                                    // flow was dropped (src/dst/proto/port + zone +
                                    // ingress ifindex), not just an aggregate
                                    // counter. Reuses the #3615 policy-deny event
                                    // machinery with a distinct host-inbound reason.
                                    emit_host_inbound_deny(
                                        worker_ctx.forwarding,
                                        worker_ctx.event_stream,
                                        flow,
                                        meta,
                                        authority_zone,
                                        host_bound_dst.1,
                                        now_ns,
                                    );
                                    binding.scratch.scratch_recycle.push(desc.addr);
                                    continue;
                                }
                                // #2521/#3615: a lo0 `then reject` synthesizes a
                                // TCP RST / ICMP unreachable; `filter_terminal`
                                // enqueues the reply FIRST then emits the lo0
                                // filter-log with the TRUTHFUL action (a
                                // suppressed reject logs DENY, not REJECT), and
                                // returns true iff the packet must be dropped
                                // (discard/reject). An accepted flow with a lo0
                                // `then log` term still emits and falls through.
                                Some((lo0_action, lo0_log)) => {
                                    if !solicited_exempt {
                                        // `Some` from the gated helper proves
                                        // host-inbound admission for ordinary
                                        // HIT LocalDelivery packets.
                                        host_inbound_gate_proof = true;
                                    }
                                    if filter_terminal(
                                        &mut binding.tx_pipeline,
                                        worker_ctx.forwarding,
                                        worker_ctx.event_stream,
                                        binding.ifindex,
                                        packet_frame,
                                        meta,
                                        flow,
                                        telemetry.counters,
                                        lo0_action,
                                        lo0_log,
                                        now_ns,
                                    ) {
                                        // #9519: only a packet that may act for the session tears it down.
                                        if may_revoke {
                                            delete_terminal_filtered_session(
                                                sessions,
                                                binding.bpf_maps.session_map.handle(),
                                                crate::afxdp::session_glue::SharedSessionRefs {
                                                    sessions: worker_ctx.shared_sessions,
                                                    nat_sessions: worker_ctx.shared_nat_sessions,
                                                    forward_wire_sessions: worker_ctx
                                                        .shared_forward_wire_sessions,
                                                    owner_rg_indexes: &worker_ctx
                                                        .shared_owner_rg_indexes,
                                                    peer_worker_commands: worker_ctx
                                                        .peer_worker_commands,
                                                    worker_commands_by_id: worker_ctx
                                                        .worker_commands_by_id,
                                                    conntrack:
                                                        crate::afxdp::session_glue::ConntrackFds {
                                                            v4: conntrack_v4_fd,
                                                            v6: conntrack_v6_fd,
                                                        },
                                                    tick: crate::afxdp::session_glue::Tick::from_ns(
                                                        now_ns,
                                                    ),
                                                },
                                                worker_ctx.forwarding,
                                                &resolved.key,
                                                resolved.decision,
                                                &resolved.metadata,
                                                resolved.origin,
                                                worker_id,
                                            );
                                        }
                                        dbg_count!(telemetry.dbg.local += 1);
                                        dbg_count!(telemetry.dbg.policy_deny += 1);
                                        binding.scratch.scratch_recycle.push(desc.addr);
                                        continue;
                                    }
                                }
                            }
                        }
                        // #3019: `to-zone junos-host` security policy on the
                        // session-HIT local-delivery path, mirroring the #3070
                        // host-inbound re-check above: re-evaluated on every hit
                        // so a tightened junos-host deny tears down an already
                        // established host-bound session WITHOUT an explicit
                        // purge. Runs AFTER host-inbound admission (Junos order).
                        // A matching deny/reject drops + emits the policy-deny
                        // RT_FLOW; permit / no-match continue. No-op unless a
                        // junos-host policy is configured. #3706: the session is
                        // already installed (with the miss-time permit metadata),
                        // so only the DROP verdict matters here — a permit /
                        // no-match leaves the established session untouched.
                        // #15664: this is an established re-check — the
                        // evaluation re-derives the verdict WITHOUT counting
                        // a permit (counted once above through the bound
                        // handle); only a matched Deny/Reject is counted,
                        // by the gate itself on the live denying rule.
                        // #10038: solicited replies skip this gate too (see the
                        // exemption above — self-originated runs no junos-host
                        // policy either). Non-exempt HITs re-check unchanged.
                        if !solicited_exempt
                            && resolved.decision.resolution.disposition
                                == ForwardingDisposition::LocalDelivery
                            && matches!(
                                junos_host_local_policy(
                                    worker_ctx.forwarding,
                                    worker_ctx.event_stream,
                                    &mut binding.tx_pipeline,
                                    binding.ifindex,
                                    packet_frame,
                                    telemetry.counters,
                                    flow,
                                    meta,
                                    // #9529: post-translation destination.
                                    session_host_bound_policy_dst(
                                        flow,
                                        resolved.key.dst_port,
                                        resolved.decision,
                                    ),
                                    resolved.decision.nat,
                                    authority_zone,
                                    meta.pkt_len as u64,
                                    now_ns,
                                    true,
                                    may_revoke,
                                ),
                                JunosHostLocalPolicy::Dropped
                            )
                        {
                            // #9519: only a packet that may act for the session tears it down.
                            if may_revoke {
                                delete_terminal_filtered_session(
                                    sessions,
                                    binding.bpf_maps.session_map.handle(),
                                    crate::afxdp::session_glue::SharedSessionRefs {
                                        sessions: worker_ctx.shared_sessions,
                                        nat_sessions: worker_ctx.shared_nat_sessions,
                                        forward_wire_sessions: worker_ctx
                                            .shared_forward_wire_sessions,
                                        owner_rg_indexes: &worker_ctx.shared_owner_rg_indexes,
                                        peer_worker_commands: worker_ctx.peer_worker_commands,
                                        worker_commands_by_id: worker_ctx.worker_commands_by_id,
                                        conntrack: crate::afxdp::session_glue::ConntrackFds {
                                            v4: conntrack_v4_fd,
                                            v6: conntrack_v6_fd,
                                        },
                                        tick: crate::afxdp::session_glue::Tick::from_ns(now_ns),
                                    },
                                    worker_ctx.forwarding,
                                    &resolved.key,
                                    resolved.decision,
                                    &resolved.metadata,
                                    resolved.origin,
                                    worker_id,
                                );
                            }
                            dbg_count!(telemetry.dbg.local += 1);
                            dbg_count!(telemetry.dbg.policy_deny += 1);
                            binding.scratch.scratch_recycle.push(desc.addr);
                            continue;
                        }
                        // #15947: the single deferred session-hit permit
                        // credit. It is reached only after input-filter,
                        // owner-ICMP, foreign, revocation, host-inbound,
                        // and junos-host verdicts have all failed to drop
                        // or revoke the packet, so a denied hit is charged
                        // to its denying rule alone. This now covers
                        // transit as well as LocalDelivery; foreign packets
                        // remain excluded (they are not the admitting
                        // rule's traffic).
                        if foreign_arrival_zone.is_none()
                            && let Some(counter) =
                                worker_ctx.forwarding.policy.resolve_session_hit_counter(
                                    flow_cache_policy_counter.as_ref(),
                                    resolved.metadata.policy_counter_idx,
                                )
                            {
                            policy_hit_coalescer.record(counter, meta.pkt_len as u64);
                            }
                        // TTL/hop-limit check on session-hit path: generate
                        // ICMP Time Exceeded for packets that would expire
                        // after decrement. #14642 suppresses errors for
                        // tunnel-decapped inners; distinguish that result
                        // from a non-expiring packet so it is dropped rather
                        // than falling through to the forward path. #19226:
                        // cover all MissingNeighbor hits (both lladdrless and
                        // ordinary) so TTL=1 expiring packets never fall into
                        // MissingNeighbor admission or mutate session state.
                        if matches!(
                            resolved.decision.resolution.disposition,
                            ForwardingDisposition::ForwardCandidate
                                | ForwardingDisposition::MissingNeighbor
                        ) {
                            // #14642/#14643: the builder returns None both
                            // when the packet does not expire and when its
                            // Time Exceeded is suppressed. Keep the expiry
                            // result so only a non-expiring hit may continue.
                            let ttl_would_expire = matches!(
                                packet_ttl_would_expire(packet_frame, meta),
                                Some(true)
                            );
                            // #5140: read the INNER packet via `packet_frame`
                            // (decapped frame post native-GRE, else `raw_frame`).
                            // The TTL/hop-limit test + the embedded original in
                            // the generated Time Exceeded are keyed on the
                            // inner-relative `meta` offsets; `desc` is carried
                            // only to recycle the outer UMEM slot (the reply is a
                            // freshly built prebuilt frame).
                            let local_icmp_te = build_local_time_exceeded_request(
                                packet_frame,
                                desc,
                                meta,
                                &worker_ctx.ident,
                                flow,
                                worker_ctx.forwarding,
                                worker_ctx.event_stream,
                                worker_ctx.dynamic_neighbors,
                                worker_ctx.ha_state,
                                now_secs,
                                telemetry.counters,
                            );
                            if let Some(request) = local_icmp_te {
                                binding.scratch.scratch_forwards.push(request);
                                // Don't recycle: the TE response references
                                // the original frame via desc.addr on the request.
                                // The continue skips recycle_now handling.
                                continue;
                            } else if ttl_would_expire {
                                // #14642: a suppressed TE for an expiring
                                // tunnel-decapped inner must not fall through
                                // to the session-hit forward path.
                                binding.scratch.scratch_recycle.push(desc.addr);
                                continue;
                            }
                        }
                        // #9950 (F-036/F-053): install fragment association for session-hit
                        // first fragments (forward hits of existing flows + reverse replies).
                        // Post-gate (after revocation/TTL/host-inbound/input-filter above),
                        // owner-only (foreign arrivals must not publish, #9519). Reuses the
                        // commit-site helpers: they self-gate on a first fragment with
                        // either a same-family address rewrite or exact-default no-NAT
                        // decision, plus ForwardCandidate and resolved neighbor; they
                        // store the hit decision (which for a reply is already the
                        // reverse via NatDecision::reverse). NAT64 remains separate;
                        // v4 installs carry reverse info for #10132.
                        if resolved.session_id != 0
                            && !resolved.install_failed
                            && foreign_arrival_zone.is_none()
                            && overlap_pre_9950.is_some()
                            && let Some(l3_packet) = packet_frame.get(
                                verified_l3_or_stamp(
                                    packet_frame,
                                    meta.l3_offset,
                                    meta.addr_family,
                                )..,
                            )
                        {
                            // Raw stage-9 override (mirrors the commit-site capture —
                            // arm-scoped shadows below do not reach this tail).
                            let frag_authority_zone_override =
                                ingress_zone_override.or(ambiguous_zone);
                            let frag_authority = frag_ingress_authority_with_nat_scope(
                                worker_ctx.forwarding,
                                meta,
                                frag_authority_zone_override,
                                ingress_nat_scope_ifindex.or(ambiguous_scope_ifindex),
                            );
                            let frag_session_key = &resolved.key;
                            let frag_session_id = resolved.session_id;
                            if nat64_install_forward_fragment_assoc(
                                worker_ctx.forwarding,
                                l3_packet,
                                meta.addr_family as i32,
                                frag_authority,
                                &resolved.decision,
                                frag_session_key,
                                frag_session_id,
                                now_ns,
                                session_nat64_reverse,
                            ) {
                                telemetry.counters.record_nat64_frag_assoc_evicted();
                            }
                            if same_family_or_plain_install_forward_fragment_assoc(
                                worker_ctx.forwarding,
                                l3_packet,
                                meta.addr_family as i32,
                                frag_authority,
                                &resolved.decision,
                                frag_session_key,
                                frag_session_id,
                                now_ns,
                            ) {
                                telemetry.counters.record_nat64_frag_assoc_evicted();
                            }
                        }
                        if foreign_arrival_zone.is_none() {
                            let mut deferred_promotion = resolved.deferred_synced_promotion.take();
                            if let Some(promotion) = deferred_promotion.as_mut() {
                                // Keep deferred promotion aligned with any
                                // Owner-only forwarding revalidation or reverse
                                // PBR steer applied in this arm.
                                promotion.decision = resolved.decision;
                                promotion.metadata = resolved.metadata;
                            }
                            if resolved.authority_deferred || deferred_promotion.is_some() {
                                deferred_owner_replay = Some(DeferredOwnerHitReplay {
                                    key: resolved.key,
                                    created: resolved.created,
                                    authority_deferred: resolved.authority_deferred,
                                    promotion: deferred_promotion,
                                });
                            }
                            deferred_owner_tcp_seq_note = pending_tcp_seq_note;
                        }
                        resolved.decision
                    } else {
                        // The absent-stamp exception must resolve the exact
                        // established candidate admitted above; it cannot fall
                        // through to MAIN policy or PBR on a second miss.
                        if absent_fabric_ingress_suspect {
                            binding.scratch.scratch_recycle.push(desc.addr);
                            continue;
                        }
                        // Fabric-ingress adoption (#16217, FZDiag12):
                        // the peer that owned the egress RG applied SNAT
                        // and fabric-redirected this packet, so it
                        // arrives here SNAT'd (`172.16.80.8:<sport>`) and
                        // misses the worker-local pre-NAT session lookup.
                        // The FIB demotes it ClusterTerminalHAInactive,
                        // both HAInactive->FabricRedirect converters are
                        // anti-loop gated on fabric ingress, and
                        // ClusterTerminalHAInactive is not slow-path
                        // eligible, so it discards forever with no
                        // session ever installed on the new owner. When
                        // the fabric LINK carried the packet (physical
                        // fabric ifindex, not merely a zone stamp) and it
                        // is not a SYN, adopt an ESTABLISHED session for
                        // the exact NAT'd wire tuple: resolve through the
                        // ordinary session-hit path, which materializes
                        // the worker row from the synced entry and
                        // re-resolves to a local WAN ForwardCandidate.
                        // Only a ForwardCandidate outcome is adopted —
                        // terminal-local, never re-redirected; anything
                        // else falls through to the ordinary miss
                        // discard, and a SYN keeps the existing
                        // punt/seed behavior exactly.
                        //
                        // #16217 (FZDiag16): the shared synced maps alone
                        // miss the heavy split tuples — on this node they
                        // hold only SyncImport replicas imported from the
                        // old owner, stuck at w=2 because every evidence
                        // collector excludes peer-synced rows. This
                        // node's OWN worker table may hold the completing
                        // pair as a local serving row (WorkerLocalImport/
                        // SharedPromote, Established). The gate therefore
                        // ALSO consults the local table (canonical key
                        // derived via the forward-wire alias / reverse-NAT
                        // probe): a local non-reverse serving row that is
                        // Established qualifies; pending/closing/
                        // reverse-only never adopt (fail-closed).
                        //
                        // #16217 (ha_inactive leg): the gate's proof
                        // (Established + this node is the forwarding-
                        // active owner of the egress RG, verified by
                        // `fabric_adoption_gate_for_wire` against the
                        // live FIB + HA snapshot) IS the HA-activity
                        // proof for this packet, so the resolve runs
                        // with `fabric_adopted = true`: a
                        // ForwardCandidate it produces must not be
                        // terminated as HAInactive/
                        // ClusterTerminalHAInactive by the receiving
                        // worker's HA enforcement (the last resolution
                        // the adopted tuples died on live), and
                        // `fabric_adopted_resolution` re-checks that
                        // ownership before restoring any candidate.
                        // Non-adopted resolves keep the fail-closed
                        // terminal bit-identically.
                        // #16217 (Opus final4): the gate-proved
                        // recovery for the adoption resolve below —
                        // same gate, same packet: the candidate's
                        // decision (install table + NAT) and the
                        // egress RG this node proved it owns. The
                        // recovery restores only candidates under
                        // that RG, re-resolved in that table.
                        let adopted_recovery =
                            if fabric_link_ingress && !crate::tcp_flags::has_syn(meta.tcp_flags) {
                            crate::afxdp::shared_ops::fabric_adoption_recovery_for_wire(
                                worker_ctx.forwarding,
                                worker_ctx.ha_state,
                                worker_ctx.forwarding_active_rgs,
                                now_secs,
                                sessions,
                                worker_ctx.shared_sessions,
                                worker_ctx.shared_forward_wire_sessions,
                                &worker_ctx.shared_owner_rg_indexes,
                                &flow.forward_key,
                                now_ns,
                                worker_ctx.dynamic_neighbors,
                            )
                        } else {
                            None
                        };
                        let adopted = if fabric_link_ingress
                            && !crate::tcp_flags::has_syn(meta.tcp_flags)
                            && crate::afxdp::shared_ops::fabric_adoption_gate_for_wire(
                                worker_ctx.forwarding,
                                worker_ctx.ha_state,
                                worker_ctx.forwarding_active_rgs,
                                now_secs,
                                sessions,
                                worker_ctx.shared_sessions,
                                worker_ctx.shared_forward_wire_sessions,
                                &worker_ctx.shared_owner_rg_indexes,
                                &flow.forward_key,
                                now_ns,
                                worker_ctx.dynamic_neighbors,
                            ) {
                            resolve_flow_session_decision_with_conntrack_and_payload_and_ack(
                                    sessions,
                                    binding.bpf_maps.session_map.handle(),
                                    crate::afxdp::session_glue::SharedSessionRefs {
                                        sessions: worker_ctx.shared_sessions,
                                        nat_sessions: worker_ctx.shared_nat_sessions,
                                        forward_wire_sessions: worker_ctx.shared_forward_wire_sessions,
                                        owner_rg_indexes: &worker_ctx.shared_owner_rg_indexes,
                                        peer_worker_commands: worker_ctx.peer_worker_commands,
                                        worker_commands_by_id: worker_ctx.worker_commands_by_id,
                                    conntrack: crate::afxdp::session_glue::ConntrackFds {
                                        v4: conntrack_v4_fd,
                                        v6: conntrack_v6_fd,
                                    },
                                        tick: crate::afxdp::session_glue::Tick::from_ns(now_ns),
                                    },
                                    worker_ctx.forwarding,
                                    worker_ctx.ha_state,
                                    worker_ctx.dynamic_neighbors,
                                    flow,
                                    meta.protocol,
                                    meta.tcp_flags,
                                    tcp_payload_len(packet_frame, meta),
                                    meta.ingress_ifindex as i32,
                                    meta.ingress_vlan_id,
                                    fabric_ingress_for_session,
                                    fabric_link_ingress,
                                    ha_startup_grace_until_secs,
                                    worker_id,
                                    None,
                                    // #17063: no segment ack is parsed at
                                    // this miss site; the session-hit site
                                    // threads the parsed ack.
                                    None,
                                    // #16217: the gate above already
                                    // proved Established + this node is
                                    // the RG owner post-takeover; the
                                    // adopted ForwardCandidate must not
                                    // be terminated as ha_inactive by
                                    // the receiving worker's HA-activity
                                    // enforcement.
                                    true,
                                    adopted_recovery,
                                )
                            .filter(|resolved| {
                                matches!(
                                    resolved.decision.resolution.disposition,
                                    ForwardingDisposition::ForwardCandidate
                                )
                            })
                        } else {
                            None
                        };
                        if let Some(resolved) = adopted {
                            telemetry.counters.session_misses += 1;
                            dbg_count!(telemetry.dbg.session_miss += 1);
                            // #16217: mark the session fabric-established at
                            // adoption so every subsequent packet (flow-cache
                            // hit revalidation and session-hit re-resolve)
                            // keeps the adopted exemption instead of dying on
                            // the ha_inactive terminal. Marks the gate's
                            // local serving row and the row this resolve
                            // materialized (its resolved key).
                            sessions.mark_fabric_established_for_wire(&flow.forward_key, now_ns);
                            sessions.mark_fabric_established_for_wire(&resolved.key, now_ns);
                            // #19476: apply session-hit authority to the adopted
                            // hit once: carry revocation authority to the transit
                            // RST invalidation gate, suppress flow-cache seeding
                            // on foreign-stamped arrivals, and gate the #19175
                            // reverse-synthesis close replay on Owner authority.
                            apply_adopted_hit_authority(
                                worker_ctx.forwarding,
                                resolved.key,
                                &resolved.metadata,
                                resolved.origin,
                                resolved.created,
                                resolved.authority_deferred,
                                meta,
                                fabric_ingress_for_session,
                                fabric_arrival_zone,
                                &mut session_hit_may_revoke,
                                &mut flow_cache_install_failed,
                                &mut deferred_owner_replay,
                            );
                            resolved.decision
                        } else {
                        telemetry.counters.session_misses += 1;
                        dbg_count!(telemetry.dbg.session_miss += 1);
                        if !input_filter_denied_before_screens {
                            match stage_screen_syn_cookie_ack_on_session_miss_with_ambiguous(
                                Some(flow),
                                packet_frame,
                                meta,
                                ingress_zone_override,
                                ambiguous_zone,
                                now_ns,
                                now_secs,
                                screen,
                                telemetry.counters,
                                worker_ctx,
                            ) {
                                StageOutcome::RecycleAndContinue => {
                                    binding.scratch.scratch_recycle.push(desc.addr);
                                    continue;
                                }
                                StageOutcome::Continue(SynCookieAckOutcome::Pass) => {}
                                StageOutcome::Continue(SynCookieAckOutcome::Validated) => {
                                    // Triple-review fold: do not answer
                                    // yet. The ACK has been cryptographically
                                    // validated, but this pre-resolution
                                    // stage still sees only the raw tuple.
                                    // Remember it and let the authoritative
                                    // miss path (DNAT/NPTv6/NAT64/PBR route,
                                    // HA, martian, translated policy tuple)
                                    // decide below whether an ACK-RST is
                                    // earned. This also preserves the
                                    // screen stage's side-effect-free
                                    // ordering: no TX is emitted here.
                                    validated_syn_cookie_ack = true;
                                }
                            }
                        }
                        let resolution_target =
                            parse_packet_destination_from_frame(packet_frame, meta)
                                .unwrap_or(flow.dst_ip);
                        // #15117: on-link NDP (ICMPv6 133-137, hop 255) to
                        // a v6 static-NAT / IP-only DNAT external must reach
                        // the kernel proxy-NDP untranslated. Suppress every
                        // destination translation for such a packet: the
                        // resolution below then runs on the ORIGINAL
                        // destination, so a locally owned external resolves
                        // LocalDelivery and any other destination takes the
                        // normal FIB/policy path — never a rewrite. Echo
                        // (128) and off-link (hop != 255) are unaffected.
                        let ndp_hop255 =
                            crate::afxdp::frame::is_ndp_hop255_frame(packet_frame, meta);
                        // #6478: the cluster-peer return fast path was REMOVED.
                        // It fast-pathed session-less fabric-ingress TCP
                        // SYN-ACK / ACK / ICMP echo-reply forms into a NAT-less
                        // `SessionOrigin::ReverseFlow` seed gated only on the
                        // forgeable zone-encoded stamp — after #6458's stamp
                        // validation a forged frame can still pass V1 on any
                        // node whose claimed zone's RG is remote, so the seed
                        // stayed forgeable. Session-less fabric-ingress
                        // packets now take the normal miss path below: policy
                        // under the #6458-validated zone, NAT applied, a
                        // FORWARD session when permitted (the Junos
                        // no-syn-check asymmetric pickup, #3152). The sync-race
                        // sub-window the fast path covered (a peer-punted
                        // return packet arriving before its synced session)
                        // reverts to a bounded drop, which the #6478 verifier
                        // explicitly prefers over unauthenticated seeding; a
                        // genuine established flow's return is still served by
                        // the synced session in the production resolver
                        // (`resolve_flow_session_decision_with_conntrack_and_payload_and_ack`)
                        // before this point.

                        // --- DNAT pre-routing ---
                        // #6473: Junos evaluates static NAT BEFORE
                        // destination NAT (Junos NAT overview, first-packet
                        // order: static NAT → destination NAT → route →
                        // policy → reverse static → source NAT; "static NAT
                        // rules take precedence over destination NAT
                        // rules"). The pre-#6473 code checked the DNAT pool
                        // table first and only fell back to static-DNAT on
                        // a miss, so an external address covered by BOTH a
                        // static rule and a DNAT pool rule took the pool
                        // translation and the static mapping was silently
                        // shadowed (policy is written for the static
                        // tuple). The outbound direction already evaluates
                        // static SNAT first (source_nat_decision_for_flow
                        // in nat_exception.rs); this aligns the inbound
                        // direction with Junos and with the outbound order.
                        // Behavior change: on an overlapping static+pool
                        // config the static mapping now wins, and the
                        // static rule's hit counter advances instead of the
                        // pool rule's. The translated destination affects
                        // FIB lookup.
                        //
                        // #5802: derive the pre-routing DNAT/static-NAT/NPTv6
                        // scope identity from the LOGICAL VLAN unit that received
                        // the frame, NOT the physical bind `meta.ingress_ifindex`.
                        // `prerouting_ingress_scope` resolves the logical unit
                        // ifindex (the same identity the later zone-policy /
                        // filter / CoS path uses, #3021) and reads the zone /
                        // config-name / routing-instance the scoped `from zone` /
                        // `from interface` / `from routing-instance` matches
                        // against. Scoping on the physical parent let a packet on
                        // one VLAN unit match another unit's scoped NAT rule (or
                        // miss its own) on a trunk whose units sit in distinct
                        // zones / interfaces / routing-instances — a NAT
                        // scope-escape. Non-VLAN ports resolve logical == physical
                        // so their behavior is byte-identical. `logical_ifindex`
                        // is threaded into the zone-pair policy below so both
                        // sites share ONE logical-unit ingress identity.
                        // #16045: ambiguous arrivals reach here with the
                        // claimed zone/scope withheld. Resolve the same
                        // local fabric/logical identity, stamped ambiguous,
                        // so scoped pre-routing matchers fail closed on a
                        // constrained match. Claimed zone never granted.
                        let ambiguous_provenance = ambiguous_zone.is_some();
                        let prerouting_scope = if ambiguous_provenance {
                            prerouting_ingress_scope_ambiguous(
                                worker_ctx.forwarding,
                                meta.ingress_ifindex as i32,
                                meta.ingress_vlan_id,
                            )
                        } else {
                            prerouting_ingress_scope(
                                worker_ctx.forwarding,
                                meta.ingress_ifindex as i32,
                                meta.ingress_vlan_id,
                                ingress_zone_override,
                                ingress_nat_scope_ifindex,
                            )
                        };
                        let &PreroutingIngressScope {
                            logical_ifindex: ingress_logical,
                            zone_name: ingress_zone_name,
                            ifname: ingress_ifname_dnat,
                            routing_instance: ingress_ri_dnat,
                            ambiguous_provenance: scope_ambiguous,
                        } = &prerouting_scope;
                        // #3437: the DNAT `match application` term may pin a
                        // source-port (H10) and an ICMP type/code (H11). Supply
                        // the flow's source port and the packet's ICMP
                        // (type, code) so an application-scoped DNAT only fires
                        // for the source-port / ICMP message it intends; a
                        // non-ICMP packet yields None and never satisfies an
                        // ICMP-type-constrained entry (fail closed).
                        let dnat_packet_icmp = policy_packet_icmp(packet_frame, meta);
                        // #17197: the three DNAT tiers (static ->
                        // persistent -> dynamic pool) live in
                        // `prerouting_dnat_verdict`, shared with the
                        // Stage-11 IPsec claim discriminator (which
                        // calls the non-counting peek twin). No NAT
                        // rule counter is charged and no lease hold is
                        // taken by the verdict; those side effects
                        // (counter charge at committed install,
                        // persistent lease hold) are applied here. The
                        // persistent tier's counted write guard is the
                        // pre-extraction poll-loop telemetry, unchanged.
                        // #6473 (Junos order): static DNAT first.
                        // #15117: suppressed for on-link NDP (see above).
                        let nat_t0 = obs_batch.start_stage();
                        let dnat_verdict = prerouting_dnat_verdict(
                            worker_ctx.forwarding,
                            &meta,
                            flow,
                            &prerouting_scope,
                            dnat_packet_icmp,
                            ndp_hop255,
                            now_ns,
                        );
                        obs_batch.end_stage(crate::afxdp::stage_profile::ProfileStage::Nat, nat_t0, 1);
                        let pre_routing_dnat = match dnat_verdict {
                            PreroutingDnatVerdict::Static(decision, counter)
                            | PreroutingDnatVerdict::Dynamic(decision, counter) => {
                                // #2218: the counter is recorded into
                                // the outer-scoped
                                // `pre_routing_dnat_counter` and
                                // incremented only at a committed
                                // session install (here or the later
                                // MissingNeighbor seed path).
                                pre_routing_dnat_counter = counter;
                                Some(decision)
                            }
                            PreroutingDnatVerdict::Persistent(decision, lease_key) => {
                                persistent_inbound_lease_key = lease_key;
                                Some(decision)
                            }
                            PreroutingDnatVerdict::Poisoned(counter) => {
                                // #16483: mirror the #15534 flowless
                                // contract — the poisoned rule's hit
                                // counter is counted here because no
                                // session is ever installed for this
                                // dropped packet (the healthy
                                // `pre_routing_dnat_counter` is only
                                // charged at a committed install).
                                if let Some(c) = &counter {
                                    c.add(meta.pkt_len as u64);
                                }
                                binding.scratch.scratch_recycle.push(desc.addr);
                                continue;
                            }
                            PreroutingDnatVerdict::Denied => {
                                binding.scratch.scratch_recycle.push(desc.addr);
                                continue;
                            }
                            PreroutingDnatVerdict::None => None,
                        };

                        // --- NPTv6 inbound pre-routing ---
                        // If dst matches an external NPTv6 prefix, translate the
                        // destination to the internal prefix. This is stateless
                        // prefix translation (RFC 6296) -- no L4 checksum update.
                        let nptv6_inbound = if !ndp_hop255 && pre_routing_dnat.is_none() {
                            if let IpAddr::V6(mut dst_v6) = resolution_target {
                                // #5176: gate NPTv6 inbound on the packet's
                                // INGRESS zone so a rule-set scoped `from zone X`
                                // never translates traffic arriving from another
                                // zone (security-domain crossing).
                                // #16045: ambiguous provenance fails closed on a zone-scoped claim.
                                let nptv6_result = if scope_ambiguous {
                                        worker_ctx
                                            .forwarding
                                            .nptv6
                                            .translate_inbound_ambiguous_provenance_result(
                                                &mut dst_v6,
                                                ingress_zone_name,
                                            )
                                } else {
                                        worker_ctx.forwarding.nptv6.translate_inbound_result(
                                            &mut dst_v6,
                                            ingress_zone_name,
                                        )
                                };
                                match nptv6_result {
                                    crate::nptv6::Nptv6Translation::Translated => {
                                        worker_ctx.forwarding.nptv6.record_translation(true);
                                        Some(dst_v6)
                                    }
                                    crate::nptv6::Nptv6Translation::NoMatch => None,
                                    crate::nptv6::Nptv6Translation::Untranslatable => {
                                            worker_ctx
                                                .forwarding
                                                .nptv6
                                                .record_untranslatable_drop();
                                        // Untranslatable is terminal: RFC
                                        // §3.7's all-zero IID is an explicit
                                        // MUST-drop; §3.2 directs discard of
                                        // the unmapped internal subnet. The
                                        // all-ones edge is the scoped review
                                        // rule. Never route or NAT unchanged.
                                        binding.scratch.scratch_recycle.push(desc.addr);
                                        continue;
                                    }
                                }
                            } else {
                                None
                            }
                        } else {
                            None
                        };

                        // --- NAT64 pre-routing ---
                        // If dst is IPv6 matching a NAT64 prefix, extract IPv4
                        // dest and allocate an IPv4 SNAT address. Route lookup
                        // must use the IPv4 destination.
                        //
                        // #2291: tri-state lookup. The pre-fix code collapsed
                        // "prefix matched but no source pool" into "no match"
                        // (a bare Option whose None meant both), so a matched-
                        // but-unallocatable destination fell through to IPv6
                        // route lookup on the SYNTHETIC NAT64 address — a
                        // fail-OPEN that could leak it upstream on a default
                        // IPv6 route. Now MatchUnavailable fails CLOSED (drop +
                        // counter); only NoPrefixMatch continues IPv6 routing.
                            let nat64_match = if !ndp_hop255
                                && pre_routing_dnat.is_none()
                                && nptv6_inbound.is_none()
                            {
                                if let IpAddr::V6(dst_v6) = resolution_target {
                                    // #5623: gate on SOURCE eligibility BEFORE any
                                    // NAT64 allocation/translation. RFC 6146 §3.5
                                    // mandates dropping an incoming IPv6 packet whose
                                    // source itself lies within a configured Pref64 —
                                    // a looping/synthesized "already-translated"
                                    // source (the §5 hairpin construction), including
                                    // the lower/upper Pref64 boundary and any embedded
                                    // non-global v4. `classify_ipv6_packet` folds that
                                    // check ahead of the unchanged destination match,
                                    // so an eligible global-unicast source translates
                                    // exactly as before. An IPv6 destination always
                                    // pairs with an IPv6 source at L3; the V4 arm is
                                    // unreachable for a real packet and degrades to the
                                    // dest-only classify rather than asserting.
                                    let nat64_result = match flow.forward_key.src_ip {
                                        // #15678: enforce the rule-set's ingress
                                        // scope (from-zone / routing-instance /
                                        // source-address) using the pre-routing
                                        // scope identity resolved above.
                                        IpAddr::V6(src_v6) => {
                                            // #16045: ambiguous provenance fails closed on constrained matches.
                                            if scope_ambiguous {
                                                worker_ctx.forwarding.nat64.classify_ipv6_packet_ambiguous_provenance_scoped(src_v6, dst_v6, ingress_zone_name, ingress_ri_dnat)
                                            } else {
                                                worker_ctx
                                                    .forwarding
                                                    .nat64
                                                    .classify_ipv6_packet_scoped(
                                                        src_v6,
                                                        dst_v6,
                                                        ingress_zone_name,
                                                        ingress_ri_dnat,
                                                    )
                                            }
                                        }
                                        IpAddr::V4(_) => {
                                            worker_ctx.forwarding.nat64.classify_ipv6_dest(dst_v6)
                                        }
                                    };
                                    match nat64_result {
                                        crate::nat64::Nat64Match::NoPrefixMatch => None,
                                        // #4381: the source `(snat_v4, port)` is no
                                        // longer allocated here — it is allocated
                                        // per-flow at the Permit branch below so a
                                        // denied flow never consumes a pool port.
                                        crate::nat64::Nat64Match::MatchReady {
                                            prefix_idx,
                                            dst_v4,
                                            dst_v6,
                                        } => Some((prefix_idx, dst_v4, dst_v6)),
                                        crate::nat64::Nat64Match::IneligibleSource => {
                                            // #5623: RFC 6146 §3.5 source/hairpin drop.
                                            // The source is inside a configured Pref64
                                            // (looping/synthesized). Fail closed with a
                                            // distinct counter BEFORE route lookup,
                                            // policy, or `allocate_source` — no session,
                                            // BIB, or allocation state is minted.
                                            telemetry.counters.record_nat64_ineligible_source();
                                            binding.scratch.scratch_recycle.push(desc.addr);
                                            continue;
                                        }
                                        crate::nat64::Nat64Match::IneligibleDestination => {
                                            // #6475: RFC 6052 §3.1 non-global
                                            // embedded-destination drop. The extracted
                                            // v4 destination is 0.0.0.0/8, 127.0.0.0/8,
                                            // 169.254.0.0/16, 224.0.0.0/4, or
                                            // 240.0.0.0/4 — e.g. `64:ff9b::127.0.0.1`,
                                            // which would otherwise resolve
                                            // LocalDelivery to the localhost-only
                                            // control plane (gRPC 50051 / REST 8080)
                                            // once lo0 lands in `state.local_v4`.
                                            // Fail closed with a distinct counter
                                            // BEFORE route lookup, policy, or
                                            // `allocate_source` — no session, BIB, or
                                            // allocation state is minted.
                                            telemetry.counters.record_nat64_ineligible_dest();
                                            binding.scratch.scratch_recycle.push(desc.addr);
                                            continue;
                                        }
                                        crate::nat64::Nat64Match::MatchUnavailable => {
                                            // Fail closed: a NAT64 prefix matched
                                            // but the source pool is empty/exhausted.
                                            // Drop rather than route the synthetic
                                            // IPv6 destination as ordinary IPv6.
                                            telemetry.counters.cold().nat64_no_source_pool += 1;
                                            binding.scratch.scratch_recycle.push(desc.addr);
                                            continue;
                                        }
                                    }
                                } else {
                                    None
                                }
                            } else {
                                None
                            };

                            let effective_resolution_target =
                                if let Some((_, dst_v4, _)) = &nat64_match {
                            IpAddr::V4(*dst_v4)
                        } else if let Some(internal_dst) = nptv6_inbound {
                            IpAddr::V6(internal_dst)
                        } else {
                            match &pre_routing_dnat {
                                Some(d) => d.rewrite_dst.unwrap_or(resolution_target),
                                None => resolution_target,
                            }
                        };
                        // #2345: Junos evaluates the inbound security policy
                        // against the POST-translation destination tuple. For
                        // the SAME-FAMILY destination translations that happen
                        // BEFORE the route/zone lookup — DNAT, static-DNAT, and
                        // inbound NPTv6 — the policy must match on the translated
                        // (real/internal) destination address + port, in the
                        // zone derived from that translated destination, NOT the
                        // original public/virtual destination. The egress zone
                        // (`to_zone_id`) is already derived from
                        // `effective_resolution_target`, so the zone is correct;
                        // these bindings carry the translated address + port into
                        // the policy-match call so the address/port match also
                        // runs on the post-translation tuple. Port-based DNAT
                        // carries a destination-port rewrite, and so does a
                        // static-DNAT rule that maps a port (`static_nat.rs` sets
                        // `rewrite_dst_port` from the rule's `mapped_port`). A
                        // whole-address static rule and NPTv6 leave it unset, so
                        // the original port flows through only for those (#9694).
                        //
                        // #2358: NAT64 inbound now also matches the
                        // POST-translation destination — the real internal IPv4
                        // host the synthetic NAT64 address was extracted to —
                        // consistent with Junos/SRX (destination translation
                        // precedes the policy lookup). NAT64 is a CROSS-FAMILY
                        // translation: the flow source stays IPv6 while the
                        // translated destination is IPv4, so the policy match runs
                        // on a mixed (V6 src, V4 dst) tuple. `policy.rs`
                        // `try_match_rule` grew a dedicated (V6 src, V4 dst) arm
                        // (#2358) that matches the source against the rule's IPv6
                        // source set and the destination against the rule's IPv4
                        // destination set, so an operator writes a NAT64 policy
                        // against the real IPv4 server + its destination zone (the
                        // `to_zone_id` is already derived from the v4
                        // `effective_resolution_target`). MIGRATION: policies
                        // previously authored against the synthetic IPv6 NAT64
                        // prefix no longer match — rewrite them against the real
                        // IPv4 host. `effective_resolution_target` is already the
                        // extracted IPv4 destination for a NAT64 match, so it
                        // carries the correct post-translation tuple for all
                        // inbound destination translations (DNAT/static-DNAT/
                        // NPTv6/NAT64). See `docs/next-features/twice-nat.md`.
                        let policy_dst_ip = effective_resolution_target;
                        let policy_dst_port = pre_routing_dnat
                            .as_ref()
                            .and_then(|d| d.rewrite_dst_port)
                            .unwrap_or(flow.forward_key.dst_port);
                        // #2620: session-MISS path — an Accept verdict here
                        // proceeds to ingress_route_table_override (the routing
                        // evaluator), so pass routing_eval_follows = true. The
                        // precheck then counts only on the terminal
                        // discard/reject exit (the routing evaluator owns the
                        // Accept/defer exit count).
                        let flt_t0 = obs_batch.start_stage();
                        let input_filter_eval = if tunnel_outer_filter_accepted {
                            NonPbrInputFilterEval {
                                action: crate::filter::FilterAction::Accept,
                                cached_log: None,
                                policer_drop: false,
                            }
                        } else {
                            evaluate_non_pbr_input_filter(
                                worker_ctx.forwarding,
                                crate::afxdp::frame::term_match_extra_from_frame(
                                    packet_frame,
                                    meta,
                                ),
                                Some(flow),
                                meta,
                                ingress_zone_override,
                                true,
                                // #14120: the disposition is not resolved
                                // yet at this precheck. Transit meters in
                                // its TX-selection leg; a LocalDelivery
                                // verdict captures + meters the policer
                                // handles at its install site below, so the
                                // first host-bound packet is charged exactly
                                // once and never twice.
                                crate::filter::InputPolicerMeter::DeferToTxSelection,
                                now_ns,
                            )
                        };
                        obs_batch.end_stage(crate::afxdp::stage_profile::ProfileStage::Filter, flt_t0, 1);
                        // #2617: emit the matched input-filter `then log` event
                        // on THIS (session-miss / first) packet, regardless of
                        // the term's terminal action. Previously the emit fired
                        // only inside the `action != Accept` branch below and at
                        // the ForwardCandidate session-install success site
                        // (~L1850); the install emit was removed in this fix in
                        // favour of this single early site. The old layout left
                        // two accept-path gaps:
                        //
                        //   - LocalDelivery (host-bound) accepted flows never
                        //     reached the install emit, so an accepted `then log`
                        //     never fired on the miss packet.
                        //   - A ForwardCandidate flow whose session install was
                        //     refused (max-sessions admission) dropped via
                        //     `continue` BEFORE the install emit, losing the
                        //     audit record entirely for a cache-declined /
                        //     short-lived permitted flow.
                        //
                        // Emitting once here — before the action branch — gives
                        // exactly-once miss-packet semantics across every accept
                        // exit (forward, local-delivery, install-refused) and is
                        // bit-identical to the non-accept path's prior immediate
                        // emit. The log_match comes from the SAME counted
                        // evaluation at ~L838, so emitting it does not re-count
                        // the filter hit. The flow-cache descriptor populated
                        // later stores the log via
                        // established_input_filter_log (the non-counting
                        // derivation, #17038) for cache-hit replay on
                        // SUBSEQUENT packets; the miss packet does not take the
                        // cache-hit path, so the same packet is never
                        // double-logged.
                        // #2521/#3615: filter `then reject` synthesizes an active
                        // reply (TCP RST / ICMP unreachable) like policy reject;
                        // `discard` remains a silent drop. Enqueue the reply
                        // FIRST so the `then log` filter-log below reports the
                        // TRUTHFUL action — a reject whose reply fail-closes logs
                        // DENY, not REJECT.
                        let reject_reply_enqueued =
                            if let crate::filter::FilterAction::Reject(reject_msg) =
                                input_filter_eval.action
                            {
                                enqueue_filter_reject_reply(
                                    &mut binding.tx_pipeline,
                                    worker_ctx.forwarding,
                                    worker_ctx.event_stream,
                                    binding.ifindex,
                                    packet_frame,
                                    meta,
                                    flow,
                                    telemetry.counters,
                                    reject_msg,
                                )
                            } else {
                                false
                            };
                        // #15949 (H34-04 arm 2): the input-filter PERMIT
                        // log is NOT emitted here. Whether this packet's
                        // ingress policer meters at the early LocalDelivery
                        // gate below depends on its FINAL disposition
                        // (route/PBR/HA resolution has not run yet), so
                        // emission defers until that classification is
                        // known — immediately after HA finalization,
                        // before lo0/junos-host. At HEAD the emit fired
                        // here unconditionally and the LocalDelivery
                        // policer metered only at the install site, so a
                        // red host-bound packet left a false PERMIT audit
                        // record. Classifying on the effective target's
                        // address-family sets instead (the first attempt)
                        // missed LocalDelivery targets outside
                        // local_v4/local_v6 and double-metered transit
                        // packets routed via a local-set VIP; the gate
                        // below keys on `decision.resolution.disposition`
                        // via `miss_input_policer_gate_covers`.
                        let mut miss_local_input_policers =
                            crate::filter::CachedThreeColorPolicers::default();
                        if input_filter_eval.action != crate::filter::FilterAction::Accept {
                            if let Some(cached_log) = input_filter_eval.cached_log {
                                emit_input_filter_log_match(
                                    worker_ctx.forwarding,
                                    worker_ctx.event_stream,
                                    flow,
                                    meta,
                                    cached_log,
                                    FilterLogSource::Input,
                                    reject_reply_enqueued,
                                    now_ns,
                                );
                            }
                            binding.scratch.scratch_recycle.push(desc.addr);
                            continue;
                        }
                        // #4392: a PBR `then { routing-instance X; reject |
                        // discard; }` term is a DENY, not a forward. Pass the
                        // reject sink so a flow-backed `reject` synthesizes the
                        // RST/ICMP reply (byte-identical to a non-PBR
                        // `then reject`); on `RouteOverride::Drop` recycle the
                        // frame and skip the route-lookup/forward entirely.
                        let route_override = match tunnel_outer_pbr_route_override.take() {
                            Some(route_override) => route_override,
                            None if tunnel_outer_filter_accepted => {
                                crate::afxdp::forwarding::ingress_route_table_override_uncounted(
                                    worker_ctx.forwarding,
                                    packet_frame,
                                    meta,
                                    flow,
                                    ingress_zone_override,
                                    now_ns,
                                    Some(PbrRejectSink {
                                        tx_pipeline: &mut binding.tx_pipeline,
                                        ingress_ifindex: binding.ifindex,
                                        counters: &mut *telemetry.counters,
                                    }),
                                )
                            }
                            None => ingress_route_table_override(
                                worker_ctx.forwarding,
                                packet_frame,
                                meta,
                                flow,
                                ingress_zone_override,
                                worker_ctx.event_stream,
                                now_ns,
                                Some(PbrRejectSink {
                                    tx_pipeline: &mut binding.tx_pipeline,
                                    ingress_ifindex: binding.ifindex,
                                    counters: &mut *telemetry.counters,
                                }),
                            ),
                        };
                        let route_override = crate::afxdp::mpls_stage::apply_mpls_vrf_fallback(
                            route_override,
                            &mut mpls_vrf_disposition,
                            worker_ctx.forwarding,
                        );
                        let (route_table_override, pbr_install_table) = match route_override {
                            RouteOverride::Drop => {
                                // #11061: count ambiguous-quarantine drops (Unresolvable-sourced
                                // PBR Drop on a quarantined domain). Effective
                                // domain, not the raw flow stamp: the resolver
                                // that produced this Drop consulted the same
                                // fallback.
                                if crate::afxdp::forwarding::effective_routing_domain_for_flow(
                                    worker_ctx.forwarding,
                                    flow.forward_key.routing_domain,
                                    meta.ingress_ifindex as i32,
                                    meta.ingress_vlan_id,
                                    ingress_zone_override,
                                ) >= crate::session::AMBIGUOUS_FABRIC_DOMAIN_BASE
                                {
                                    telemetry.counters.record_ambiguous_fabric_zone_drop();
                                }
                                binding.scratch.scratch_recycle.push(desc.addr);
                                continue;
                            }
                            RouteOverride::Table {
                                table,
                                domain,
                                check,
                            } => (Some(table), Some((domain, check))),
                            RouteOverride::None => (None, None),
                        };

                        // #9752: report which arm produced the resolution — only
                        // the table arm consults a route table (the override or
                        // the default); the blocked-tunnel arm synthesizes
                        // NoRoute, ingress-interface precedence is table-free,
                        // and interface-NAT local delivery is gated by this
                        // selected table. The stamp below follows the arm.
                        let fib_t0 = obs_batch.start_stage();
                        let (mut resolution, resolved_in_table) =
                            if should_block_tunnel_interface_nat_session_miss(
                                worker_ctx.forwarding,
                                effective_resolution_target,
                                meta.protocol,
                                route_table_override.as_deref(),
                            ) {
                                (
                                    no_route_resolution(Some(effective_resolution_target)),
                                    false,
                                )
                            } else if let Some(local) =
                                ingress_interface_local_resolution_on_session_miss(
                                    worker_ctx.forwarding,
                                    meta.ingress_ifindex as i32,
                                    meta.ingress_vlan_id,
                                    effective_resolution_target,
                                    meta.protocol,
                                )
                            {
                                (local, false)
                            } else if let Some(local) =
                                interface_nat_local_resolution_on_session_miss(
                                    worker_ctx.forwarding,
                                    effective_resolution_target,
                                    meta.protocol,
                                    route_table_override.as_deref(),
                                )
                            {
                                (local, false)
                            } else if pre_routing_dnat.is_none()
                                && nptv6_inbound.is_none()
                                && nat64_match.is_none()
                            {
                                // #15118: no DNAT/static/NPTv6/NAT64 rule
                                // translated this packet. If its wire
                                // destination is a NAT-registered address, it
                                // is local only for a flow a rule could match
                                // (or a to-self target); otherwise suppress
                                // the NAT local shortcut and follow the FIB.
                                // #15768: resolve in the caller's
                                // PBR/native-VRF table with the packet's ICMP
                                // context, and stamp installing-table
                                // provenance (`true`) — this arm performs the
                                // same in-table FIB lookup as the else arm.
                                (
                                    enforce_ha_resolution_snapshot(
                                        worker_ctx.forwarding,
                                        worker_ctx.ha_state,
                                        now_secs,
                                        lookup_forwarding_resolution_for_nat_flow(
                                            worker_ctx.forwarding,
                                            Some(worker_ctx.dynamic_neighbors),
                                            &flow,
                                            ingress_zone_name,
                                            ingress_ifname_dnat,
                                            ingress_ri_dnat,
                                            route_table_override.as_deref(),
                                            dnat_packet_icmp,
                                        )
                                        .resolution,
                                    ),
                                    true,
                                )
                            } else {
                                // #19215: use the per-flow 5-tuple ECMP hash on
                                // translated misses (DNAT/NPTv6/NAT64) too so
                                // miss selection and session-hit revalidation
                                // select the exact same ECMP member.
                                (
                                    enforce_ha_resolution_snapshot(
                                        worker_ctx.forwarding,
                                        worker_ctx.ha_state,
                                        now_secs,
                                        match route_table_override.as_deref() {
                                            Some(table_name) => {
                                                lookup_forwarding_resolution_with_dynamic_for_flow_in_table(
                                                    worker_ctx.forwarding,
                                                    worker_ctx.dynamic_neighbors,
                                                    effective_resolution_target,
                                                    &flow.forward_key,
                                                    table_name,
                                                )
                                            }
                                            None => {
                                                lookup_forwarding_resolution_with_dynamic_for_flow(
                                                    worker_ctx.forwarding,
                                                    worker_ctx.dynamic_neighbors,
                                                    effective_resolution_target,
                                                    &flow.forward_key,
                                                )
                                            }
                                        }
                                        .resolution,
                                    ),
                                    true,
                                )
                            };
                        obs_batch.end_stage(crate::afxdp::stage_profile::ProfileStage::Fib, fib_t0, 1);
                        // #19579: Intent-based weighted forwarding groups.
                        // Evaluated ONLY on transit FIB resolutions (never before
                        // blocked-tunnel, ingress-interface local delivery,
                        // interface-NAT local delivery, or FIB LocalDelivery) so
                        // catch-all forwarding policies cannot hijack router-local
                        // (SSH/BGP/ICMP/DNS) or interface-NAT traffic.
                        // Fast path: single Acquire load on `is_configured()` —
                        // zero cost and zero allocations when unconfigured.
                        if resolved_in_table
                            && resolution.disposition != ForwardingDisposition::LocalDelivery
                            && worker_ctx
                                .forwarding
                                .forwarding_groups
                                .is_configured()
                        {
                            let fg_pkt = crate::forwarding_groups::PacketTuple {
                                ingress_ifindex: meta.ingress_ifindex as i32,
                                src_ip: flow.forward_key.src_ip,
                                dst_ip: effective_resolution_target,
                                proto: meta.protocol,
                                src_port: flow.forward_key.src_port,
                                dst_port: flow.forward_key.dst_port,
                                app_id: 0,
                            };
                            if let Some(out) = worker_ctx
                                .forwarding
                                .forwarding_groups
                                .evaluate_packet(
                                    &fg_pkt,
                                    packet_frame.len() as u64,
                                    crate::forwarding_groups::FwdDecision::UNDECIDED,
                                    true,
                                )
                            {
                                match out.verdict {
                                    crate::forwarding_groups::policy::ForwardingVerdict::Drop => {
                                        binding.scratch.scratch_recycle.push(desc.addr);
                                        continue;
                                    }
                                    crate::forwarding_groups::policy::ForwardingVerdict::Member {
                                        next_hop: Some(fg_nh),
                                        ..
                                    } => {
                                        resolution = enforce_ha_resolution_snapshot(
                                            worker_ctx.forwarding,
                                            worker_ctx.ha_state,
                                            now_secs,
                                            lookup_forwarding_resolution_with_dynamic(
                                                worker_ctx.forwarding,
                                                worker_ctx.dynamic_neighbors,
                                                fg_nh,
                                            )
                                            .resolution,
                                        );
                                    }
                                    // Interface-only (`next_hop: None`) members
                                    // and `Fib` verdicts keep the transit FIB
                                    // resolution without double-counting member
                                    // packets (`verdict_for` skips member counter
                                    // updates when `next_hop` is `None`).
                                    crate::forwarding_groups::policy::ForwardingVerdict::Member {
                                        next_hop: None,
                                        ..
                                    }
                                    | crate::forwarding_groups::policy::ForwardingVerdict::Fib => {}
                                }
                            }
                        }
                        // #10685: NAT64 targeting a firewall-owned IPv4 is not
                        // a valid helper LocalDelivery. This disposition hands
                        // the original IPv6 frame to the kernel without NAT64
                        // translation, but the kernel owns no matching
                        // synthetic address. Drop before LocalMiss session
                        // installation and reinject, regardless of the
                        // host-bound policy result.
                        if nat64_match.is_some()
                            && resolution.disposition == ForwardingDisposition::LocalDelivery
                        {
                            dbg_count!(telemetry.dbg.policy_deny += 1);
                            telemetry.counters.touched = true;
                            binding.scratch.scratch_recycle.push(desc.addr);
                            continue;
                        }
                        let fabric_ingress = packet_fabric_ingress;
                        let mut resolution =
                            prefer_local_forward_candidate_for_fabric_ingress_for_flow(
                                worker_ctx.forwarding,
                                worker_ctx.ha_state,
                                worker_ctx.dynamic_neighbors,
                                now_secs,
                                fabric_ingress,
                                Some(&flow.forward_key),
                                effective_resolution_target,
                                route_table_override.as_deref(),
                                resolution,
                            );
                        // #19171 (raw-lookup census U1): judge a WireGuard
                        // transit miss on its SELECTED peer's outer egress
                        // right after HA enforcement (before session/NAT
                        // admission and punt-seed handling). Using
                        // `effective_resolution_target` covers native v4/v6,
                        // DNAT, NPTv6, and NAT64 forward without reparsing the
                        // frame. Converting to HAInactive here prevents a
                        // direct miss from installing a poisoned authoritative
                        // local session/SNAT/HA-sync (it seeds a FabricPuntSeed
                        // under the peer's RG instead) and lets a fabric-link
                        // miss drop cleanly with zero sessions.
                        let miss_wg_selected_peer_inactive_rg =
                            crate::afxdp::frame::wg_transit_selected_peer_inactive_rg_for_dst(
                                resolution,
                                worker_ctx.forwarding,
                                worker_ctx.ha_state,
                                now_secs,
                                Some(effective_resolution_target),
                            );
                        if let Some(peer_rg) = miss_wg_selected_peer_inactive_rg {
                            resolution.disposition = ForwardingDisposition::HAInactive;
                            flow_cache_owner_rg_id = peer_rg;
                        }
                        let nptv6_nat = nptv6_inbound.map(|internal_dst| NatDecision {
                            rewrite_src: None,
                            rewrite_dst: Some(IpAddr::V6(internal_dst)),
                            nat64: false,
                            nptv6: true,
                            ..NatDecision::default()
                        });
                        // #9752: stamp the installing table (arm provenance;
                        // every re-resolve (C2) runs in the stamped table).
                        let (install_table_domain, install_table_check) =
                            crate::afxdp::forwarding::install_table_stamp_for_miss(
                                pbr_install_table,
                                resolved_in_table,
                                resolution,
                            );
                        // #9951: keep routing-leak provenance independent of
                        // the PBR installing-table stamp. A target-table
                        // next-hop change keeps this incarnation and therefore
                        // preserves deliberate WAN-failover pinning.
                        let leak_incarnation =
                            crate::afxdp::forwarding::leak_incarnation_for_resolution(
                                worker_ctx.forwarding,
                                effective_resolution_target,
                                route_table_override.as_deref(),
                            );
                        let mut decision = SessionDecision {
                            resolution,
                            nat: nptv6_nat.or(pre_routing_dnat).unwrap_or_default(),
                            install_table_domain,
                            install_table_check,
                        };
                        // #919/#922: zero-allocation zone-pair resolution
                        // direct from u16 IDs — no String materialisation
                        // on the per-flow miss path.
                        //
                        // #3021: resolve the LOGICAL ingress ifindex for the
                        // zone-pair policy. `ifindex_to_zone_id` is keyed by the
                        // logical unit ifindex (forwarding_build/interfaces.rs:76);
                        // a VLAN subinterface's physical bind ifindex maps only to
                        // its parent's FIRST-subinterface zone, so the raw physical
                        // index would evaluate the wrong zone-pair policy on a
                        // parent carrying multiple VLAN units in distinct zones.
                        // Mirrors filter.rs / cos_classify.rs; non-VLAN ports
                        // resolve physical == logical (unchanged). #5802: reuse the
                        // `ingress_logical` resolved once by `prerouting_ingress_scope`
                        // at the pre-routing DNAT site above — the pre-routing NAT
                        // scope and the zone-pair policy now share ONE logical-unit
                        // ingress identity.
                        // #6458 V2: a zone-encoded fabric stamp drives
                        // NEW-flow policy only when the resolution's owner
                        // RG is forwarding-active LOCALLY (the peer punts a
                        // new flow to us only because we own its egress
                        // RG). Otherwise the stamp is ignored and the
                        // fabric interface's own zone governs. Shadow the
                        // override so every zone-pair consumer below (this
                        // site, the NAT scope borrows, and the
                        // MissingNeighbor arm) sees the gated value.
                        // #5798: capture the RAW zone-encoded fabric ingress stamp
                        // BEFORE the RG gate shadows it. A fragment-association
                        // AUTHORITY must be a pure INGRESS property: the gated value
                        // below is a function of the RESOLUTION, which the non-first
                        // fragment's CONSULT cannot know — resolving is exactly what
                        // an association hit short-circuits. Keying install and
                        // consult on the raw stamp keeps the two symmetric BY
                        // CONSTRUCTION; stamping the gated value at install while the
                        // consult can only see the raw one would desynchronize them
                        // and turn legitimate same-domain fragments into misses.
                            let frag_authority_zone_override =
                                ingress_zone_override.or(ambiguous_zone);
                        let frag_authority_nat_scope_ifindex =
                            ingress_nat_scope_ifindex.or(ambiguous_scope_ifindex);
                        // #17031: the ONE admission rule (gate +
                        // #15916 promotion) in transit_policy.
                        let ingress_zone_override = admission_zone_override(
                            worker_ctx.forwarding,
                            worker_ctx.ha_state,
                            now_secs,
                            ingress_zone_override,
                            ambiguous_zone,
                            resolution,
                        );
                        // #14663 leg 3b: the fabric ingress scope is only
                        // trustworthy while its zone survived the owner-RG
                        // gate (mirrors the NAT-scope gating below); a
                        // rejected stamp must not steer BA classification.
                        if ingress_zone_override.is_none() {
                            meta.fabric_ingress_ifindex = 0;
                        }
                        // NAT scope identity is only authoritative when its
                        // zone survived the same owner-RG gate used for policy.
                        let ingress_nat_scope_ifindex = ingress_nat_scope_ifindex
                            .or(ambiguous_scope_ifindex)
                            .filter(|_| ingress_zone_override.is_some());
                        let (mut from_zone_id, mut to_zone_id) = session_miss_zone_pair_ids(
                            worker_ctx.forwarding,
                            ingress_logical,
                            ingress_zone_override,
                            resolution,
                        );
                        // #7770 authorization is on the real routed pair,
                        // before any HA fabric redirect changes the egress.
                        // #17190 fold (B3): this store is restored, not the
                        // burn-down's `let _ = &to_zone_id` read-back. The
                        // finalized-resolution store below
                        // (`admission_to_zone = if final_resolution...`)
                        // overwrites it on this path, but the store is
                        // loop-visible state: later descriptor iterations
                        // read `admission_to_zone` under `== 0` guards, and
                        // any future early-read path must see the routed
                        // pair's value, never a stale one.
                        let route_from_zone_id = from_zone_id;
                        let route_to_zone_id = to_zone_id;
                        note_admission_to_zone(&mut admission_to_zone, to_zone_id);
                        // Borrow zone names as &str for string-typed downstream
                        // callers (static_nat, match_source_nat_for_flow, debug
                        // log). No clone — the borrow lives only inside this
                        // miss-path block while `worker_ctx.forwarding` is held.
                        let mut from_zone: &str = worker_ctx
                            .forwarding
                            .zone_id_to_name
                            .get(&from_zone_id)
                            .map(|s| s.as_str())
                            .unwrap_or("");
                        let to_zone: &str;
                        // #2210 + #2209 + #19243: port-scan / IP-sweep screen
                        // detection at the new-flow / session-MISS
                        // decision. Running it HERE (not on the per-packet
                        // pre-session stage) is what fixes the #2210
                        // false positives: an established flow's packets
                        // are session HITS and never reach this point, so
                        // mid-stream packets/replies never inflate the
                        // counters. port-scan keeps its TCP-initial-SYN
                        // gate keyed per `(from_zone_id, src_ip, dst_ip)`;
                        // ip-sweep counts family-matched ICMP/ICMPv6 new
                        // flows keyed per `(from_zone_id, src_ip)`. State
                        // is bounded (see `screen/scan.rs`). The reason
                        // is `port-scan` / `ip-sweep`; emit + recycle in
                        // the shared block below.
                        // #2227 MINOR-5: parse the screen 5-tuple ONCE on
                        // this cold new-flow path. It feeds both the
                        // scan/sweep check below and the drop-event tuple
                        // if a drop fires. If the L3 header is unparseable
                        // (#2146 Err), fall back to a meta+flow info so the
                        // scan/sweep tuple and any drop event still carry
                        // the offending 5-tuple.
                        let l3_off = if meta.ingress_vlan_present != 0 {
                            18
                        } else {
                            14
                        };
                        let screen_pkt = extract_screen_info(
                            packet_frame,
                            meta.addr_family,
                            meta.protocol,
                            meta.tcp_flags,
                            meta.pkt_len,
                            flow.src_ip,
                            flow.dst_ip,
                            flow.forward_key.src_port,
                            flow.forward_key.dst_port,
                            l3_off,
                        )
                        .unwrap_or_else(|_| screen_parse_error_info(&meta, flow));
                        let new_flow_screen_reason = (if packet_fabric_ingress {
                            // #4155: a fabric-redirected packet was already
                            // screened on the peer ingress node before it
                            // crossed the fabric link. In the session-sync
                            // race window it can arrive here as a session MISS;
                            // re-running the miss-time SYN-flood and
                            // scan/sweep counters on the RG owner would
                            // double-count this new flow. The ingress node owns
                            // those counters, so skip them here.
                            // (Session-limit enforcement below still runs: it
                            // guards the owner's own SessionTable, which the
                            // ingress node did not populate.)
                            None
                        } else {
                            screen
                                .syn_ack_flood_drop_on_new_flow(
                                    from_zone,
                                    &screen_pkt,
                                    now_ns,
                                    now_secs,
                                )
                                .or_else(|| {
                                    screen.scan_sweep_drop_on_new_flow(
                                        from_zone,
                                        from_zone_id,
                                        &screen_pkt,
                                        // #4114: scan/sweep windows are microseconds.
                                        now_ns / 1_000,
                                    )
                                })
                        })
                        // #2134: per-IP session-limit enforcement at the
                        // new-flow decision. This check dominates all FOUR
                        // counted install sites below in this session-miss
                        // arm: LocalMiss host-inbound, ForwardFlow transit,
                        // FabricPuntSeed, and MissingNeighborSeed. In
                        // particular, it must stay before both transient-seed
                        // arms or those newly counted installs could bypass
                        // the quota. It fires exactly once per new flow before
                        // its session exists and reads the SessionTable count
                        // read-only (so an over-limit or rejected IP never gets
                        // a phantom map entry — #2128). Keys on the pre-NAT
                        // (`flow.src_ip`/`flow.dst_ip`), matching Junos
                        // per-source-IP semantics and the screen stage's
                        // own tuple. Evaluated only if miss-time flood or
                        // scan/sweep screening did not already decide a drop.
                        .or_else(|| {
                            new_flow_session_limit_drop(
                                worker_ctx.forwarding,
                                sessions,
                                from_zone,
                                from_zone_id,
                                flow.src_ip,
                                flow.dst_ip,
                            )
                        });
                        // #12872 (D7-04): drain a warning-band alarm raised by
                        // the session-miss SYN-ACK hook while its tuple and
                        // zone are still in scope. Otherwise it could attach
                        // to the next flow-backed packet on this worker.
                        // #13000: per-zone gate — the #12875 doctrine applied
                        // to the last ungated `syn_alarm_pending` drain. That
                        // flag is worker-GLOBAL and this session-miss arm runs
                        // for EVERY zone, so an ingress zone with no screen
                        // state of its own must not consume — and mis-attribute
                        // a log-only `syn-flood-alarm` against its own tuple
                        // and `from_zone_id` — a pending alarm a different,
                        // screened zone raised. `zone_has_screen_state` covers
                        // the same three sets as the screen stages (resolved
                        // profile, unresolved reference, inert reference), and
                        // the gate short-circuits BEFORE the take, so a zone
                        // with no screen state leaves the flag pending for the
                        // next screened-zone packet's drain instead of clearing
                        // it unserved.
                            if screen.zone_has_screen_state(from_zone)
                                && screen.take_syn_alarm_event()
                        {
                            emit_screen_alarm_event(
                                worker_ctx.event_stream,
                                &screen_pkt,
                                meta,
                                from_zone_id,
                                "syn-flood-alarm",
                                event_now_ns_from_secs(now_secs),
                            );
                        }
                        // #2234: surface a rare (logarithmic) operator alarm
                        // when the scan/sweep source table is saturated and
                        // the detector is displacing stale sources to stay
                        // able to track a fresh real scanner. This is NOT a
                        // drop — the packet still forwards — so it uses the
                        // ALARM emitter (RT_FLOW action PERMIT), which rides
                        // the screen event frame with a dedicated
                        // `scan-table-pressure` reason WITHOUT inflating the
                        // drop/deny counters. It fires at most a handful of
                        // times under a sustained flood (never per-flow), and
                        // is checked here on the cold session-miss path only
                        // (the same path that performs the eviction), so the
                        // hot established-flow path pays nothing.
                        if screen.take_scan_table_pressure_event() {
                            emit_screen_alarm_event(
                                worker_ctx.event_stream,
                                &screen_pkt,
                                meta,
                                from_zone_id,
                                "scan-table-pressure",
                                event_now_ns_from_secs(now_secs),
                            );
                        }
                        // #15949 fold 2 (Opus): this gate block now runs BEFORE the screen drop branch; HA finalization is
                        // folded into the gate block immediately below
                        // (before the screen drop branch), so the
                        // deferred log emit and the LocalDelivery
                        // policer gate classify on the FINAL disposition
                        // and run before a screen drop can consume the
                        // packet. `decision.resolution` is stamped there.
                        {
                            let pre_finalize_resolution = decision.resolution;
                            let final_resolution = finalize_new_flow_ha_resolution(
                                worker_ctx.forwarding,
                                worker_ctx.ha_state,
                                now_secs,
                                decision.resolution,
                                packet_fabric_ingress,
                                fabric_link_ingress,
                                meta.ingress_ifindex as i32,
                                from_zone_id,
                                ha_startup_grace_until_secs,
                            );
                            decision.resolution = final_resolution;
                            // #19236: `finalize_new_flow_ha_resolution` converts
                            // `HAInactive` into `FabricRedirect` without the
                            // miss-path NAT64 / inner-destination / dynamic-
                            // neighbor context. Re-stamp the peer-owned egress
                            // MTU summary with full miss context so Node A
                            // applies RFC 7915 NAT64 sizing, per-peer WG MTU,
                            // and dynamic outer routes accurately.
                            if decision.resolution.disposition
                                == ForwardingDisposition::FabricRedirect
                                && pre_finalize_resolution.disposition
                                    != ForwardingDisposition::FabricRedirect
                            {
                                decision.resolution = stamp_fabric_redirect_peer_mtu(
                                    decision.resolution,
                                    worker_ctx.forwarding,
                                    pre_finalize_resolution,
                                    Some(effective_resolution_target),
                                    Some(worker_ctx.dynamic_neighbors),
                                    nat64_match.is_some(),
                                );
                            }
                            // The counted policy/NAT path uses the finalized
                            // resolution's zone pair. Punt-seed authorization
                            // retains the original routed pair above (#7770).
                            (from_zone_id, to_zone_id) = session_miss_zone_pair_ids(
                                worker_ctx.forwarding,
                                ingress_logical,
                                ingress_zone_override,
                                final_resolution,
                            );
                            // #12865: accounting follows the routed egress
                            // zone, not the fabric transport parent's zone.
                            admission_to_zone = if final_resolution.disposition
                                == ForwardingDisposition::FabricRedirect
                            {
                                route_to_zone_id
                            } else {
                                to_zone_id
                            };
                            from_zone = worker_ctx
                                .forwarding
                                .zone_id_to_name
                                .get(&from_zone_id)
                                .map(|s| s.as_str())
                                .unwrap_or("");
                            to_zone = worker_ctx
                                .forwarding
                                .zone_id_to_name
                                .get(&to_zone_id)
                                .map(|s| s.as_str())
                                .unwrap_or("");
                            // #18820: an accepted gate can defer its policer
                            // charge when its LocalDelivery predictor misses.
                            // Skip this meter only when the gate actually charged.
                            if !tunnel_outer_filter_charged
                                && miss_input_policer_gate_covers(final_resolution.disposition)
                            {
                                let (verdict, policers) = meter_miss_local_input_policers(
                                    worker_ctx.forwarding,
                                    packet_frame,
                                    flow,
                                    meta,
                                    now_ns,
                                );
                                miss_local_input_policers = policers;
                                if verdict == MissLocalPolicerVerdict::Drop {
                                    // #15949 fold 3 (Opus): the screen
                                    // verdict was already computed above;
                                    // a red policer drop pre-empts the
                                    // screen branch below, but the screen
                                    // audit must not be lost. When the
                                    // packet is ALSO a screen drop, emit
                                    // and count the ScreenDrop here (the
                                    // drop reason stays the policer DENY
                                    // below). alarm-without-drop keeps
                                    // its log-only semantics: the alarm
                                    // fires, no drop is counted (the
                                    // packet still drops — on the
                                    // policer, not the screen).
                                    if let Some(reason) = new_flow_screen_reason {
                                        if screen.alarm_without_drop(from_zone) {
                                            emit_screen_alarm_event(
                                                worker_ctx.event_stream,
                                                &screen_pkt,
                                                meta,
                                                from_zone_id,
                                                reason,
                                                event_now_ns_from_secs(now_secs),
                                            );
                                            crate::afxdp::flood_counters::record_zone_flood_alarm(
                                                &worker_ctx.forwarding.flood_counter_slot_map,
                                                from_zone_id,
                                                reason,
                                            );
                                            screen.record_alarm_without_drop();
                                        } else {
                                            emit_screen_drop_event(
                                                worker_ctx.event_stream,
                                                &screen_pkt,
                                                meta,
                                                from_zone_id,
                                                reason,
                                                event_now_ns_from_secs(now_secs),
                                            );
                                            telemetry.counters.record_screen_drop(
                                                reason,
                                                from_zone_id,
                                                &worker_ctx.forwarding.flood_counter_slot_map,
                                            );
                                        }
                                    }
                                    if let Some(mut cached_log) = input_filter_eval.cached_log {
                                        cached_log.log_match.action =
                                            crate::filter::FilterAction::Discard;
                                        emit_input_filter_log_match(
                                            worker_ctx.forwarding,
                                            worker_ctx.event_stream,
                                            flow,
                                            meta,
                                            cached_log,
                                            FilterLogSource::Input,
                                            false,
                                            now_ns,
                                        );
                                    }
                                    dbg_count!(telemetry.dbg.local += 1);
                                    dbg_count!(telemetry.dbg.policy_deny += 1);
                                    telemetry.counters.touched = true;
                                    // #19299: no hold was acquired yet; discard
                                    // the read-only lookup key without rollback.
                                    let _ = persistent_inbound_lease_key.take();
                                    binding.scratch.scratch_recycle.push(desc.addr);
                                    continue;
                                }
                            }
                            if let Some(cached_log) = input_filter_eval.cached_log {
                                emit_input_filter_log_match(
                                    worker_ctx.forwarding,
                                    worker_ctx.event_stream,
                                    flow,
                                    meta,
                                    cached_log,
                                    FilterLogSource::Input,
                                    reject_reply_enqueued,
                                    now_ns,
                                );
                            }
                        }
                        if let Some(reason) = new_flow_screen_reason {
                            // The screen verdict is already decided; reuse
                            // the single parse above for the drop/alarm
                            // event's 5-tuple.
                            if screen.alarm_without_drop(from_zone) {
                                // Junos `alarm-without-drop`: the scan/sweep
                                // (or session-limit) check already ran and
                                // updated its tracker; suppress only the drop
                                // and raise a log-only alarm, then fall
                                // through and install the new flow normally.
                                emit_screen_alarm_event(
                                    worker_ctx.event_stream,
                                    &screen_pkt,
                                    meta,
                                    from_zone_id,
                                    reason,
                                    event_now_ns_from_secs(now_secs),
                                );
                                // #12873: keep session-miss audit alarms in the
                                // same per-zone flood tally as ordinary screen
                                // stage alarms. The recorder ignores reasons
                                // outside the three flood families.
                                crate::afxdp::flood_counters::record_zone_flood_alarm(
                                    &worker_ctx.forwarding.flood_counter_slot_map,
                                    from_zone_id,
                                    reason,
                                );
                                screen.record_alarm_without_drop();
                            } else {
                                emit_screen_drop_event(
                                    worker_ctx.event_stream,
                                    &screen_pkt,
                                    meta,
                                    from_zone_id,
                                    reason,
                                    event_now_ns_from_secs(now_secs),
                                );
                                telemetry.counters.record_screen_drop(
                                    reason,
                                    from_zone_id,
                                    &worker_ctx.forwarding.flood_counter_slot_map,
                                );
                                binding.scratch.scratch_recycle.push(desc.addr);
                                continue;
                            }
                        }
                        // Triple-review fold: a cryptographically
                        // validated SYN-cookie ACK earns its ACK-RST only
                        // now, after this miss path has selected the
                        // translated route/tuple and finalized HA. The
                        // final-admission helper repeats martian + policy
                        // on that authoritative tuple; LocalDelivery is
                        // admitted without a transit-policy requirement
                        // Final fold: a SYN that survived the early
                        // prescreen as a cookie challenge earns its
                        // SYN-ACK under exactly the same
                        // disposition-specific final/host admission as
                        // a validated ACK (translated/PBR tuple for
                        // transit; host gates for LocalDelivery). This
                        // is the single reply decision point; no earlier
                        // stage has emitted a challenge reply.
                        if let Some(challenge) = deferred_syn_cookie_challenge.take() {
                            // Predicate-only rework (#15947, #16537):
                            // O(1)-in-pool-size fence predicate; pool
                            // addresses are never enumerated per SYN.
                            let l3 = ForwardPacketMeta::from(meta).l3_addrs_unfiltered();
                            let fence_outcome = match l3 {
                                Some((source, destination)) => {
                                    nat_exception::syn_cookie_challenge_fence(
                                        worker_ctx.forwarding,
                                        meta.ingress_ifindex as i32,
                                        meta.ingress_vlan_id,
                                        ingress_nat_scope_ifindex,
                                        from_zone,
                                        to_zone,
                                        decision.resolution.egress_ifindex,
                                        flow,
                                        effective_resolution_target,
                                        policy_dst_port,
                                        decision.nat,
                                        nat64_match,
                                        policy_packet_icmp(packet_frame, meta),
                                        source,
                                        destination,
                                    )
                                }
                                None => nat_exception::ChallengeFence::Fenced,
                            };
                            let candidate_ok =
                                fence_outcome != nat_exception::ChallengeFence::NoCandidate;
                            let fence_dropped = (l2_group_unicast_ip
                                && owned_packet_frame.is_none())
                                || fence_outcome == nat_exception::ChallengeFence::Fenced;
                            let admitted = candidate_ok
                                && l3.is_some()
                                && !fence_dropped
                                && if decision.resolution.disposition
                                    == ForwardingDisposition::LocalDelivery
                                {
                                    syn_cookie_host_admission(
                                        worker_ctx.forwarding,
                                        flow,
                                        packet_frame,
                                        meta,
                                        ingress_zone_override,
                                        effective_resolution_target,
                                        policy_dst_port,
                                        now_ns,
                                    )
                                } else {
                                    syn_cookie_final_admission_with_fence(
                                        worker_ctx.forwarding,
                                        worker_ctx.ha_state,
                                        flow,
                                        meta,
                                        ingress_zone_override,
                                        packet_fabric_ingress,
                                        fabric_link_ingress,
                                        ha_startup_grace_until_secs,
                                        decision.resolution,
                                        effective_resolution_target,
                                        policy_dst_port,
                                        decision.nat.rewrite_dst,
                                        fence_dropped,
                                        now_ns,
                                        now_secs,
                                    )
                                };
                            if admitted {
                                enqueue_syn_cookie_reply(
                                    &mut binding.tx_pipeline,
                                    worker_ctx.forwarding,
                                    worker_ctx.event_stream,
                                    binding.ifindex,
                                    packet_frame,
                                    meta,
                                    Some(flow),
                                    SynCookieReply::SynAck(challenge),
                                    telemetry.counters,
                                );
                            }
                            binding.scratch.scratch_recycle.push(desc.addr);
                            continue;
                        }
                        // because its host gates run on the normal path.
                        if validated_syn_cookie_ack {
                            let admitted = if decision.resolution.disposition
                                == ForwardingDisposition::LocalDelivery
                            {
                                syn_cookie_host_admission(
                                    worker_ctx.forwarding,
                                    flow,
                                    packet_frame,
                                    meta,
                                    ingress_zone_override,
                                    effective_resolution_target,
                                    policy_dst_port,
                                    now_ns,
                                )
                            } else {
                                syn_cookie_final_admission(
                                    worker_ctx.forwarding,
                                    worker_ctx.ha_state,
                                    flow,
                                    meta,
                                    ingress_zone_override,
                                    packet_fabric_ingress,
                                    fabric_link_ingress,
                                    ha_startup_grace_until_secs,
                                    decision.resolution,
                                    effective_resolution_target,
                                    policy_dst_port,
                                    decision.nat.rewrite_dst,
                                    now_ns,
                                    now_secs,
                                )
                            };
                            if admitted {
                                enqueue_syn_cookie_reply(
                                    &mut binding.tx_pipeline,
                                    worker_ctx.forwarding,
                                    worker_ctx.event_stream,
                                    binding.ifindex,
                                    packet_frame,
                                    meta,
                                    Some(flow),
                                    SynCookieReply::AckRst,
                                    telemetry.counters,
                                );
                            }
                            binding.scratch.scratch_recycle.push(desc.addr);
                            continue;
                        }
                        // #11413/#10689: share the pure destination/source
                        // class verdict with SYN-cookie admission while keeping
                        // each miss-path counter and drop order here.
                        let miss_class_verdict = transit_class_verdict(
                            worker_ctx.forwarding,
                            flow,
                            ForwardPacketMeta::from(meta),
                            decision.resolution,
                            flow.dst_ip,
                            decision.nat.rewrite_dst,
                            fabric_arrival_zone,
                        );
                        if let Some(drop) = miss_class_verdict.drop {
                            match drop {
                                TransitClassDrop::Destination => {
                                    telemetry.counters.record_martian_drop();
                                }
                                TransitClassDrop::Source => {
                                    telemetry.counters.record_transit_source_martian_drop();
                                }
                            }
                            binding.scratch.scratch_recycle.push(desc.addr);
                            continue;
                        }
                        // #10597 G5: apply the local-only fence to the
                        // pipeline's final FIB resolution. This intentionally
                        // allows addresses owned by lo0/management/another
                        // interface; the earlier ingress-interface helpers
                        // were only advisory and are not sufficient here.
                        if is_injected
                            && decision.resolution.disposition
                                != ForwardingDisposition::LocalDelivery
                        {
                            crate::afxdp::wg_uncovered_forward::WG_UNCOVERED_NONLOCAL_TOTAL
                                .fetch_add(1, Ordering::Relaxed);
                            binding.scratch.scratch_recycle.push(desc.addr);
                            continue;
                        }
                        // #4400/#10270: fail closed on any non-SYN TCP
                        // session-MISS packet. A bare ACK/PSH/data tuple with
                        // no matching session is either a late segment for an
                        // already-expired flow or a midstream flow this
                        // firewall never observed; forwarding it would admit
                        // traffic without conntrack state. Bare RST/FIN is the
                        // original #4400 subset and would otherwise churn
                        // immediately-closing entries.
                        // Dropping here, before the ForwardCandidate /
                        // MissingNeighbor install sites below, makes the
                        // session-MISS path fail closed. Only the two TRANSIT
                        // dispositions that seed a new local session from
                        // this packet's flags are gated: LocalDelivery
                        // (host-inbound to the RE) is deliberately exempt so a
                        // peer control packet for a firewall-originated session
                        // (BGP, IKE, management) still reaches the local stack,
                        // and NoRoute / FabricRedirect / HAInactive never seed
                        // a local session from this packet. Established and
                        // HA-synced sessions are session HITS served by
                        // the production resolver
                        // (`resolve_flow_session_decision_with_conntrack_and_payload_and_ack`)
                        // before this miss path.
                        // A SYN-bearing packet is always eligible; the
                        // configured no-syn-check opt-out also admits
                        // mid-stream ACK/data, while strict-syn-check
                        // overrides it. `tcp-rst` answers only non-SYN misses
                        // dropped here; an inbound RST is never answered.
                        // Proven non-SYN drops are counted as
                        // `strict-syn-check` in the aggregate `screen_drops`
                        // tally. A #16007 flags-unknown drop instead uses
                        // the existing `syn-frag` per-reason counter: the
                        // packet is a first fragment whose unseen flags are
                        // precisely the syn-frag screen's subject, so
                        // fallback admission (when stage 10 did not drop
                        // it first) must not hide it in the strict-SYN tally.
                        // No per-packet event is emitted: a non-SYN
                        // session-miss flood must not become a log storm.
                        // #10729 X2-F6: evaluate the SYN gate on the flowless
                        // effective protocol — a v6+AH non-SYN must not be
                        // dropped as a TCP miss (it is flowless proto 51, and
                        // v4+AH never reaches this gate as TCP).
                            let syn_protocol = crate::afxdp::frame::flowless_effective_protocol(
                                packet_frame,
                                meta,
                            );
                        // #16007: a tiny first fragment's flags are UNKNOWN,
                        // so it fails closed on LocalDelivery too — the one
                        // disposition the proven-flags gate exempts. A proven
                        // non-SYN LocalDelivery packet still reaches the
                        // local stack (peer RST/FIN for firewall-originated
                        // flows); an unseen-flags fragment is not proven
                        // anything, and delivering it would hand the kernel
                        // a first fragment whose SYN lives only in the
                        // reassembled datagram. Scoped to UNKNOWN only, so
                        // the deliberate LocalDelivery exemption is intact
                        // for every packet whose flags were actually read.
                        let tcp_flags_unknown =
                            crate::afxdp::icmp::meta_l4_flags_unknown(packet_frame, meta);
                        // #19462: `no-syn-check-in-tunnel` applies to both
                        // tunnel-decapped arrivals and mid-stream TCP misses
                        // egressing into a tunnel (native GRE/WG, IPsec xfrmi,
                        // or kernel-routed tunnel). Gate the predicate on the
                        // knob and a non-SYN, non-closing TCP miss so the
                        // default path pays zero extra checks or set lookups.
                        let is_tunnel = worker_ctx.forwarding.tcp_no_syn_check_in_tunnel
                            && syn_protocol == crate::ip_proto::PROTO_TCP
                            && !tcp_flags_unknown
                            && !crate::tcp_flags::is_closing(meta.tcp_flags)
                            && !crate::tcp_flags::has_syn(meta.tcp_flags)
                            && session_miss_is_tunnel(
                                worker_ctx.forwarding,
                                meta.meta_flags,
                                &decision.resolution,
                            );
                        if (matches!(
                            decision.resolution.disposition,
                            ForwardingDisposition::ForwardCandidate
                                | ForwardingDisposition::MissingNeighbor
                        ) || (tcp_flags_unknown
                            && decision.resolution.disposition
                                == ForwardingDisposition::LocalDelivery))
                            && strict_syn_check_drops_new_flow_tunnel_with_payload(
                            syn_protocol,
                            meta.tcp_flags,
                            tcp_flags_unknown,
                            worker_ctx.forwarding.tcp_no_syn_check,
                            worker_ctx.forwarding.tcp_strict_syn_check,
                            worker_ctx.forwarding.tcp_no_syn_check_in_tunnel,
                            is_tunnel,
                            tcp_payload_len(packet_frame, meta),
                                )
                            {
                            // #11304: Junos `tcp-rst` applies at this transit
                            // session-miss drop, never at a policy-deny site.
                            let _ = enqueue_session_miss_rst(
                                &mut binding.tx_pipeline,
                                worker_ctx.forwarding,
                                worker_ctx.event_stream,
                                binding.ifindex,
                                packet_frame,
                                meta,
                                flow,
                                telemetry.counters,
                                from_zone_id,
                                tcp_flags_unknown,
                            );
                            telemetry.counters.record_screen_drop(
                                if tcp_flags_unknown {
                                    "syn-frag"
                                } else {
                                    "strict-syn-check"
                                },
                                from_zone_id,
                                &worker_ctx.forwarding.flood_counter_slot_map,
                            );
                            binding.scratch.scratch_recycle.push(desc.addr);
                            continue;
                        }
                        // Debug: log session miss with flow details (throttled)
                        #[cfg(feature = "debug-log")]
                        {
                            if session_miss_debug_log_allowed(telemetry.dbg.session_miss) {
                                eprintln!(
                                    "DBG SESS_MISS[{}]: {}:{} -> {}:{} proto={} tcp_flags=0x{:02x} ingress_if={} disp={:?} egress_if={} neigh={:?} zone={}->{}",
                                    telemetry.dbg.session_miss,
                                    flow.src_ip,
                                    flow.forward_key.src_port,
                                    flow.dst_ip,
                                    flow.forward_key.dst_port,
                                    meta.protocol,
                                    meta.tcp_flags,
                                    meta.ingress_ifindex,
                                    resolution.disposition,
                                    resolution.egress_ifindex,
                                    resolution.neighbor_mac.map(|m| format!(
                                        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                                        m[0], m[1], m[2], m[3], m[4], m[5]
                                    )),
                                    from_zone,
                                    to_zone,
                                );
                            }
                        }
                        if let Some(debug) = debug.as_mut() {
                            debug.from_zone = Some(from_zone_id);
                            debug.to_zone = Some(to_zone_id);
                        }
                        // #5690: a non-query ICMP error is FLOWLESS (#3290
                        // discards its metadata pseudo-port so it never seeds a
                        // session), so it never reaches this flow-backed
                        // session-miss arm — a flow-backed ICMP packet here is
                        // always an identifier-bearing query (echo), never an
                        // error. The old `is_embedded_icmp_error` skip of the
                        // local-delivery caching below was therefore a structural
                        // no-op; the generic embedded-ICMP NAT reversal it guarded
                        // now runs on the flowless path
                        // (`embedded_icmp::try_reverse_embedded_icmp_error`).
                        // #3070 + #3485: on the session-MISS local-delivery path,
                        // the host-inbound-traffic zone gate runs BEFORE the lo0
                        // host-bound filter. A host-bound packet (destined to a
                        // firewall-local interface IP) whose system-service /
                        // protocol is not in the INGRESS zone's host-inbound set
                        // is denied (silent drop, Junos posture) and never cached.
                        // #3405: a CONFIGURED zone with no host-inbound stanza
                        // default-DENIES host-bound traffic (it ships an EMPTY
                        // token set, not admit-all). Admit-all now applies only
                        // to a zone absent from the snapshot entirely (legacy /
                        // truly-unconfigured). Lifeline interfaces (fxp0/em0/
                        // fab*) never reach this local-delivery classifier
                        // (#3682). SSOT: docs/host-inbound-service-matrix.md.
                        // A host-inbound DENY drops with NO lo0 side-effects (no
                        // reject reply, no lo0 counter/log) — before #3485 the lo0
                        // filter ran first, so a denied service still triggered its
                        // reject/RST/counter/log (codex-review-118 M1). Only an
                        // ADMITTED packet pays the lo0 evaluation. Gated on
                        // LocalDelivery so transit traffic never pays for it.
                        let is_local_delivery_miss = decision.resolution.disposition
                            == ForwardingDisposition::LocalDelivery;
                        let mut host_bound_dst_miss = None;
                        if is_local_delivery_miss {
                            let host_bound_dst = host_bound_policy_dst(
                                flow,
                                flow.forward_key.dst_port,
                                Some(policy_dst_ip),
                                Some(policy_dst_port),
                            );
                            host_bound_dst_miss = Some(host_bound_dst);
                            // #3171: first L4 byte = ICMP/ICMPv6 type, so
                            // error/PMTUD control messages are admitted on a
                            // ping-less zone (mirrors the kernel chain). 0
                            // for non-ICMP (ignored by host_inbound_admits).
                            // #5140: read the INNER type via `packet_frame`
                            // (decapped frame post native-GRE, else
                            // `raw_frame`) — `meta.l4_offset` is inner-relative
                            // after `stage_native_gre_decap`, so the outer
                            // `raw_frame` would read the wrong byte and could
                            // host-admit an ordinary echo as an exempt error.
                            let icmp_first_l4_byte = packet_frame
                                .get(meta.l4_offset as usize)
                                .copied()
                                .unwrap_or(0);
                            let reply_ctx = InterfaceNatHostReplyContext {
                                dst_ip: effective_resolution_target,
                                dst_port: host_bound_dst.1,
                                protocol: meta.protocol,
                                tcp_flags: meta.tcp_flags,
                                tcp_flags_unknown,
                                has_inbound_nat_translation: pre_routing_dnat.is_some()
                                    || nptv6_inbound.is_some(),
                                resolving_table: route_table_override.as_deref(),
                            };
                            let host_inbound_admitted =
                                crate::afxdp::forwarding::host_inbound_admits_iface_for_destination(
                                    worker_ctx.forwarding,
                                    // #3609: the host-inbound override is keyed by
                                    // the LOGICAL unit ifindex (already resolved
                                    // above for the zone-pair lookup); pass it, not
                                    // the raw physical `meta.ingress_ifindex`.
                                    ingress_logical,
                                    from_zone_id,
                                    meta.protocol,
                                    host_bound_dst.1,
                                    host_bound_dst.0.is_ipv6(),
                                    icmp_first_l4_byte,
                                    host_bound_dst.0,
                                );
                            if !host_inbound_admitted {
                                // #19214: replies to firewall-originated
                                // TCP/UDP flows sourced from MAIN-table
                                // interface-SNAT addresses arrive on XSK as
                                // session misses with an ephemeral destination
                                // port. Delegate qualifying candidates to the
                                // dedicated reply-only TUN (`xpf-usp2`) WITHOUT
                                // running userspace `lo0`: kernel `inet
                                // xpf_hostinbound` `chain host_reply_guard`
                                // (priority -5, strictly before `xpf_lo0` at 0
                                // and `chain input` at 10) accepts only `ct
                                // state established,related ct direction reply`
                                // and drops every other `xpf-usp2` packet so
                                // unsolicited probes trigger zero `lo0` side
                                // effects (#3485) and genuine replies evaluate
                                // kernel `xpf_lo0` once.
                                if is_interface_nat_host_reply_delegation_candidate(
                                    worker_ctx.forwarding,
                                    &reply_ctx,
                                ) {
                                    host_reply_delegated = true;
                                } else {
                                    // Host-inbound denied: silent drop, never
                                    // cached.
                                    dbg_count!(telemetry.dbg.local += 1);
                                    // #3610/M07: own debug counter, not policy_deny.
                                    dbg_count!(telemetry.dbg.host_inbound_deny += 1);
                                    telemetry.counters.touched = true;
                                    // #3326: account the host-inbound deny so
                                    // `GlobalCtrHostInboundDeny` reflects the drop
                                    // (REST/Prometheus/`show security flow
                                    // statistics`).
                                    telemetry.counters.cold().host_inbound_denied_packets += 1;
                                    // #3610: emit the tuple-rich host-inbound deny
                                    // event so an operator can see WHICH host-bound
                                    // flow was dropped, not just an aggregate
                                    // counter (reuses the policy-deny event
                                    // machinery with a distinct host-inbound reason).
                                    emit_host_inbound_deny(
                                        worker_ctx.forwarding,
                                        worker_ctx.event_stream,
                                        flow,
                                        meta,
                                        from_zone_id,
                                        policy_dst_port,
                                        now_ns,
                                    );
                                    binding.scratch.scratch_recycle.push(desc.addr);
                                    continue;
                                }
                            } else if worker_ctx.forwarding.policy.has_junos_host_rules()
                                && is_interface_nat_host_reply_delegation_candidate(
                                    worker_ctx.forwarding,
                                    &reply_ctx,
                                )
                                && matches!(
                                    junos_host_policy_eval(
                                        worker_ctx.forwarding,
                                        flow,
                                        host_bound_dst,
                                        from_zone_id,
                                        meta.pkt_len as u64,
                                        true,
                                        policy_packet_icmp(packet_frame, meta),
                                        now_ns,
                                        true,
                                    ),
                                    Some(result) if !matches!(result.action, PolicyAction::Permit)
                                )
                            {
                                // #19214: ingress zone admitted the tuple, but
                                // `to-zone junos-host` would deny/reject it
                                // while the owner zone denies the port. Kernel
                                // `ct direction reply accept` precedes
                                // `junos-host`; delegate to `xpf-usp2` without
                                // running userspace `lo0`, without setting
                                // `host_inbound_gate_proof`, and without
                                // caching `LocalMiss`.
                                host_reply_delegated = true;
                            } else {
                                // Normal host-inbound admitted path: evaluate
                                // userspace `lo0` filter and stamp Trusted proof.
                                let lo0_extra = crate::afxdp::frame::term_match_extra_from_frame(
                                    packet_frame,
                                    meta,
                                );
                                let (lo0_action, lo0_log) = lo0_action_for_solicited_reply(
                                    worker_ctx.forwarding,
                                    ingress_logical,
                                    lo0_extra,
                                    flow,
                                    meta,
                                    ingress_zone_override,
                                    now_ns,
                                );
                                // Reaching the admitted arm proves the H2
                                // host-inbound gate passed for this packet.
                                host_inbound_gate_proof = true;
                                // #2521/#3615: `filter_terminal` enqueues the lo0
                                // reject reply FIRST, then emits the lo0
                                // filter-log with the TRUTHFUL action (a
                                // suppressed reject logs DENY, not REJECT), and
                                // returns true iff the packet must be dropped
                                // (discard/reject). An accepted lo0 `then log`
                                // flow still emits and falls through.
                                if filter_terminal(
                                    &mut binding.tx_pipeline,
                                    worker_ctx.forwarding,
                                    worker_ctx.event_stream,
                                    binding.ifindex,
                                    packet_frame,
                                    meta,
                                    flow,
                                    telemetry.counters,
                                    lo0_action,
                                    lo0_log,
                                    now_ns,
                                ) {
                                    dbg_count!(telemetry.dbg.local += 1);
                                    dbg_count!(telemetry.dbg.policy_deny += 1);
                                    binding.scratch.scratch_recycle.push(desc.addr);
                                    continue;
                                }
                            }
                        }
                        // #3019/#3706: `to-zone junos-host` security policy on
                        // the session-MISS local-delivery path, AFTER
                        // host-inbound admission (Junos order). A matching
                        // junos-host deny/reject drops and emits the policy-deny
                        // RT_FLOW; an explicit `then reject` may reply, but
                        // plain `deny` stays silent. A matching PERMIT is carried forward so its
                        // `then log` selection + admitting policy id + counter
                        // handle can be stamped onto the installed session
                        // (#3706); a no-match continues to local delivery with
                        // the default no-policy metadata. No-op unless a
                        // junos-host policy is configured.
                        let junos_host_outcome = if is_local_delivery_miss && !host_reply_delegated
                        {
                            let policy_dst = host_bound_dst_miss.expect(
                                "host_bound_dst computed for LocalDelivery miss",
                            );
                            junos_host_local_policy(
                                worker_ctx.forwarding,
                                worker_ctx.event_stream,
                                &mut binding.tx_pipeline,
                                binding.ifindex,
                                packet_frame,
                                telemetry.counters,
                                flow,
                                meta,
                                // #9529: post-translation destination.
                                policy_dst,
                                decision.nat,
                                from_zone_id,
                                meta.pkt_len as u64,
                                now_ns,
                                false,
                                true,
                            )
                        } else {
                            JunosHostLocalPolicy::NoMatch
                        };
                        if matches!(junos_host_outcome, JunosHostLocalPolicy::Dropped) {
                            dbg_count!(telemetry.dbg.local += 1);
                            dbg_count!(telemetry.dbg.policy_deny += 1);
                            telemetry.counters.touched = true;
                            binding.scratch.scratch_recycle.push(desc.addr);
                            continue;
                        }
                        // A declined authenticated keepalive has no inner
                        // flow to cache. A LocalMiss on its outer listener tuple
                        // would make session-first XDP steering redirect the
                        // next handshake into the worker, whose trusted
                        // reinjection is rejected by the physical-ingress
                        // WireGuard owner-zone guard. Leave listener tuples
                        // sessionless so handshake traffic reaches its socket.
                        // #14317/#15949 (H34-04 arm 2): EVERY LocalDelivery
                        // miss already metered its input policer at the
                        // early gate above (before the PERMIT log, lo0,
                        // and junos-host), which owns exactly the packets
                        // both arms below serve — cacheable and not. The
                        // late per-arm meters are gone so no packet is
                        // charged twice; the cacheable arm stores the
                        // gate's handles on the installed session.
                        let cache_local_delivery = is_local_delivery_miss
                            && !host_reply_delegated
                            && should_cache_local_delivery_session_on_miss(
                                worker_ctx.forwarding,
                                effective_resolution_target,
                                decision.resolution,
                                meta.protocol,
                                meta.tcp_flags,
                                tcp_flags_unknown,
                            )
                            && !(flow.forward_key.protocol == PROTO_UDP
                                && crate::afxdp::wg::decap::is_wg_listener_tuple(
                                    flow.forward_key.dst_port,
                                    flow.forward_key.dst_ip,
                                    meta,
                                    worker_ctx.forwarding,
                                ));
                        if cache_local_delivery {
                            // #3706: a matching `to-zone junos-host then permit
                            // [log ...]` policy admitted this host-bound flow, so
                            // stamp its log selection, admitting policy id, and
                            // per-rule hit-counter handle onto the installed
                            // session — parity with the transit permit path. The
                            // #2508/#3056/#3073 comments below ("host-local
                            // sessions are not policy-forwarded, so they carry no
                            // log / policy id / counter") predate junos-host
                            // permit-policy matching and are true ONLY for a
                            // no-match host-local session; an explicit permit DOES
                            // have an admitting policy + logging selection.
                            let (
                                host_log_session_init,
                                host_log_session_close,
                                host_policy_id,
                                host_policy_counter_idx,
                                host_inactivity_timeout,
                            ) = match &junos_host_outcome {
                                JunosHostLocalPolicy::Permit(result) => (
                                    result.log_session_init,
                                    result.log_session_close,
                                    result.policy_id,
                                    result.policy_counter_idx,
                                    result.inactivity_timeout,
                                ),
                                // No junos-host policy matched: default no-policy
                                // host-local metadata. Dropped never reaches here.
                                _ => (false, false, 0, 0, None),
                            };
                            // #3706/#3322: bind the admitting rule's shared hit
                            // counter here, where `host_policy_counter_idx` still
                            // indexes the rule that admitted this flow, so a later
                            // live policy reorder cannot re-point the count.
                            // `hit_counter_by_idx(0)` is None (the no-match case).
                            let host_policy_counter = worker_ctx
                                .forwarding
                                .policy
                                .hit_counter_by_idx(host_policy_counter_idx)
                                .cloned();
                            let local_metadata = SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false, ingress_zone: from_zone_id,
                            egress_zone: to_zone_id,
                            ingress_zone_check: crate::session::zone_vintage_check_for_id(
                                &worker_ctx.forwarding.zone_id_to_name,
                                from_zone_id,
                            ),
                            egress_zone_check: crate::session::zone_vintage_check_for_id(
                                &worker_ctx.forwarding.zone_id_to_name,
                                to_zone_id,
                            ),
                            // #4983: stamp the session's TRUE ingress identity from the frame that
                            // created it — the binding it was actually received on plus its 802.1Q
                            // tag. Recorded ONCE here and never re-derived from the zone, which is
                            // the approximation `show/clear security flow session interface <name>`
                            // is being freed from.
                            // #15951: fabric arrivals stamp the (0,0) identity
                            // like the transit install (#7096), instead of
                            // claiming the local fabric NIC as the peer's
                            // ingress interface.
                            ingress_ifindex: crate::session::stamped_ingress_identity(
                                meta.ingress_ifindex,
                                meta.ingress_vlan_id,
                                packet_fabric_ingress,
                            )
                            .0,
                            ingress_vlan_id: crate::session::stamped_ingress_identity(
                                meta.ingress_ifindex,
                                meta.ingress_vlan_id,
                                packet_fabric_ingress,
                            )
                            .1,
                            forward_ingress_vlan_id: None,
                            owner_rg_id: 0,
                            fabric_ingress: packet_fabric_ingress,
                            is_reverse: false,
                            // Keep firewall-local sessions in the helper only for HA
                            // state. Publish only the exact observed key back into the
                            // BPF session map so subsequent established packets bypass
                            // userspace and return directly to the kernel.
                            nat64_reverse: None,
                            // #2508/#3706: a matching `to-zone junos-host then
                            // permit log` policy's per-policy RT_FLOW SYSLOG
                            // selection (a no-match host-local session carries
                            // none, so both stay false).
                            log_session_init: host_log_session_init,
                            log_session_close: host_log_session_close,
                            // #3056/#3706: the admitting junos-host policy's ID
                            // so the live-session BPF-compat publish and the
                            // SESSION_CREATE/CLOSE RT_FLOW records reference the
                            // policy that admitted the host-bound flow (0 only
                            // for a no-match host-local session).
                            policy_id: host_policy_id,
                            // #12863: preserve the matched junos-host permit's
                            // application idle timeout; no-match sessions
                            // retain the use-global sentinel.
                                inactivity_timeout_ns:
                                    crate::session::app_inactivity_timeout_ns(
                                host_inactivity_timeout,
                            ),
                            // #3073/#3706: the admitting junos-host rule's
                            // hit-counter handle (0 / None for a no-match
                            // host-local session).
                            policy_counter_idx: host_policy_counter_idx,
                            policy_counter: host_policy_counter,
                            // #15951 rebase: stamp the validated NAT scope
                            // like the transit install (#15176), using the
                            // gated fabric scope or the locally resolved
                            // logical unit. LocalDelivery DNAT sessions are
                            // revalidated by source_nat_revocation_on_session_hit
                            // (which runs before the #9563 LocalDelivery
                            // zone-policy decline), so a None here would
                            // rebuild an empty scope and falsely revoke a
                            // fabric/scope-specific DNAT-to-local session.
                            nat_scope_ifindex: if packet_fabric_ingress {
                                ingress_nat_scope_ifindex
                            } else {
                                Some(ingress_logical)
                            }, };
                            // #16532: LocalMiss admission parity with the
                            // transit (#10890/#16019) and MissingNeighbor
                            // sites. Previously this arm defaulted capacity
                            // to `true` (or only credited an owner closing
                            // pair) and let the raw install refuse at cap,
                            // so a table held at cap by sheddable unreplied
                            // embryos dropped every new host-bound SYN,
                            // SYN|ACK and non-TCP first packet while a
                            // transit initial SYN on the same table was
                            // admitted by shedding. Run the same preflight:
                            // `can_admit_new_flow(1, ..)` — which sheds at
                            // the 90% watermark for a qualifying newcomer
                            // (TCP initial SYN; any non-TCP first packet) —
                            // and release shed rows with the same
                            // NAT/BPF/shared-row sequence as transit. Only a
                            // genuine remaining refusal fails closed (#15951).
                            //
                            // SYN|ACK (TCP with ACK set) is not an initial
                            // SYN, so `can_admit_new_flow`'s TCP arm retains
                            // the hard cap for it and no shed runs on its
                            // behalf; that mirrors the transit non-SYN rule
                            // (#10890: a non-initial SYN retains the hard
                            // cap). The issue's optional reserved host-local
                            // headroom for non-TCP/SYN|ACK is NOT taken:
                            // non-TCP newcomers already qualify for shedding
                            // under #16019 protocol symmetry, and a static
                            // headroom would strand transit slots and break
                            // the `can_admit` post-preflight infallibility
                            // contract shared by every install site. The
                            // asymmetry closed here is the one the probe
                            // proved — initial SYNs (and, via #16019,
                            // non-TCP first packets) now shed instead of
                            // refusing at a full table.
                            let local_reuse_fits =
                                if let Some(reuse_key) = owner_syn_reuse_key.as_ref() {
                                    sessions.can_admit_after_closing_tcp_pair_for_syn(
                                        1,
                                        reuse_key,
                                        meta.tcp_flags,
                                    )
                                } else {
                                    sessions.can_admit(1)
                                };
                            let (local_session_capacity_available, local_pressure_shed) =
                                if local_reuse_fits {
                                    (true, crate::session::PressureShedSessions::new())
                                } else {
                                    sessions.can_admit_new_flow(
                                        1,
                                        meta.protocol,
                                        meta.tcp_flags,
                                    )
                                };
                            // #17012: LocalMiss already sheds victims for
                            // #16532; share the same teardown, including its
                            // lease-failure refusal and worker-wide cache fence.
                                let local_shed_teardown_allowed = if local_pressure_shed.is_empty()
                                {
                                true
                            } else {
                                let session_map = binding.bpf_maps.session_map.handle();
                                let current_ifindex = binding.ifindex;
                                let flow_cache = &mut binding.flow.flow_cache;
                                session_admission::teardown_pressure_shed_victims(
                                    sessions,
                                    local_pressure_shed,
                                    session_admission::ShedTeardownCtx {
                                        forwarding: worker_ctx.forwarding,
                                        session_map,
                                        conntrack_v4_fd,
                                        conntrack_v6_fd,
                                        worker_id,
                                        peer_worker_commands: worker_ctx.peer_worker_commands,
                                        worker_commands_by_id: worker_ctx.worker_commands_by_id,
                                        shared_sessions: worker_ctx.shared_sessions,
                                        shared_nat_sessions: worker_ctx.shared_nat_sessions,
                                        shared_forward_wire_sessions: worker_ctx
                                            .shared_forward_wire_sessions,
                                        shared_owner_rg_indexes: worker_ctx
                                            .shared_owner_rg_indexes,
                                        now_ns,
                                    },
                                    &mut |key| {
                                        flow_cache.invalidate_slot(key, current_ifindex);
                                        for other in left.iter_mut().chain(right.iter_mut()) {
                                            other
                                                .flow
                                                .flow_cache
                                                .invalidate_slot(key, other.ifindex);
                                        }
                                    },
                                )
                            };
                            if owner_syn_reuse
                                && local_session_capacity_available
                                && local_shed_teardown_allowed
                            {
                                crate::afxdp::shared_ops::evict_owner_closing_tcp_pair_for_syn(
                                    sessions,
                                    worker_ctx.shared_sessions,
                                    worker_ctx.shared_nat_sessions,
                                    worker_ctx.shared_forward_wire_sessions,
                                    &worker_ctx.shared_owner_rg_indexes,
                                    worker_ctx.forwarding,
                                    now_ns,
                                    owner_syn_reuse_key
                                        .as_ref()
                                        .expect("owner SYN reuse has a closing candidate"),
                                    meta.tcp_flags,
                                );
                            }
                            // #14120/#15949 (H34-04 arm 2): the early gate
                            // already metered THIS first packet and captured
                            // its handles; store them on the installed entry
                            // for per-hit replay without metering twice.
                            let local_input_policers = miss_local_input_policers.clone();
                            // #15951: a cacheable host-bound packet whose session
                            // cannot be installed must NOT fall through to the
                            // Trusted slow-path reinject: delivery without an
                            // installed session has no logging/lease/revalidation
                            // anchor and no conntrack publication for replies.
                            // Fail closed — count the refusal and recycle. This
                            // covers both the capacity-refused arm and an
                            // install-helper failure after a passing preflight.
                                if local_session_capacity_available
                                    && local_shed_teardown_allowed
                                && install_helper_local_session_on_miss(
                                    sessions,
                                    binding.bpf_maps.session_map.handle(),
                                    worker_ctx.shared_sessions,
                                    worker_ctx.shared_nat_sessions,
                                    worker_ctx.shared_forward_wire_sessions,
                                    &worker_ctx.shared_owner_rg_indexes,
                                    &flow.forward_key,
                                    decision,
                                    local_metadata.clone(),
                                    SessionOrigin::LocalMiss,
                                    now_ns,
                                    meta.protocol,
                                    meta.tcp_flags,
                                    worker_ctx.forwarding.has_routing_domains,
                                    worker_ctx.forwarding.has_multiple_zones,
                                )
                            {
                                crate::afxdp::session_glue::seed_forward_tcp_epilogue(
                                    sessions,
                                    &flow.forward_key,
                                    packet_frame,
                                    tcp_payload_len(packet_frame, meta),
                                    meta.tcp_flags,
                                );
                                // #15111: host-local inbound session anchors the lease hold.
                                if let Some(hold) = acquire_persistent_inbound_hold(
                                    worker_ctx.forwarding,
                                    persistent_inbound_lease_key.take(),
                                    decision.nat,
                                    now_ns,
                                ) {
                                    sessions.set_persistent_lease_hold(
                                        &flow.forward_key,
                                        Some(hold),
                                    );
                                }
                                telemetry.counters.session_creates += 1;
                                dbg_count!(telemetry.dbg.session_create += 1);
                                // #14120: replay state for LocalDelivery
                                // hits (see capture above).
                                if !local_input_policers.is_empty() {
                                    sessions.set_input_policers(
                                        &flow.forward_key,
                                        local_input_policers.clone(),
                                    );
                                }
                                // #2218: a DNAT/static-DNAT to a firewall-
                                // local service commits its translation
                                // here. No SNAT is applied on the local-
                                // delivery path, so only the pre-routing
                                // DNAT counter is bumped, once.
                                if let Some(c) = pre_routing_dnat_counter.as_ref() {
                                    c.add(meta.pkt_len as u64);
                                }
                                // #2008 M5: stamp the resolved application id.
                                // #3321: directional resolution (service = dst
                                // forward / src reverse).
                                // #3416: this is the DNAT-to-firewall-local
                                // delivery path — resolve the forward service
                                // port from the post-translation (rewritten)
                                // destination so the local-service conntrack row
                                // shows the admitting application (e.g. the
                                // private :22), not the public port.
                                let app_id = worker_ctx.forwarding.app_catalog.lookup_admitted(
                                    flow.forward_key.protocol,
                                    flow.forward_key.src_port,
                                    flow.forward_key.dst_port,
                                    local_metadata.is_reverse,
                                    decision.nat.rewrite_dst_port,
                                );
                                // #5213: stamp the stable id from the installed
                                // host-local entry so the mirror row matches
                                // RT_FLOW.
                                    let install_info =
                                        sessions.installed_session_info(&flow.forward_key).expect(
                                            "successful local session install has a table entry",
                                        );
                                let session_id = install_info.session_id;
                                // #13926: anchor an admitted host-bound first
                                // fragment to its LocalMiss session. Non-first
                                // fragments can then inherit this exact
                                // host-delivery decision; orphan tails still
                                // take the flowless host-inbound gate.
                                if let Some(l3_packet) = packet_frame.get(
                                    verified_l3_or_stamp(
                                        packet_frame,
                                        meta.l3_offset,
                                        meta.addr_family,
                                    )..,
                                ) {
                                    let authority = frag_ingress_authority_with_nat_scope(
                                        worker_ctx.forwarding,
                                        meta,
                                        ingress_zone_override.or(ambiguous_zone),
                                        ingress_nat_scope_ifindex.or(ambiguous_scope_ifindex),
                                    );
                                    if same_family_or_plain_install_forward_fragment_assoc(
                                        worker_ctx.forwarding,
                                        l3_packet,
                                        meta.addr_family as i32,
                                        authority,
                                        &decision,
                                        &flow.forward_key,
                                        session_id,
                                        now_ns,
                                    ) {
                                        telemetry.counters.record_nat64_frag_assoc_evicted();
                                    }
                                }
                                // #8125: see the sibling site.
                                let timeout_secs = install_info.timeout_secs;
                                publish_bpf_conntrack_entry(
                                    conntrack_v4_fd,
                                    conntrack_v6_fd,
                                    &flow.forward_key,
                                    decision,
                                    &local_metadata,
                                    worker_ctx.forwarding.alg_disable_flags,
                                    app_id,
                                    session_id,
                                    timeout_secs,
                                    SessionOrigin::LocalMiss,
                                    install_info.conntrack_state,
                                );
                            } else {
                                sessions.note_admission_refused();
                                // #19299: LocalMiss install refused before any
                                // persistent inbound hold was acquired.
                                let _ = persistent_inbound_lease_key.take();
                                binding.scratch.scratch_recycle.push(desc.addr);
                                continue;
                            }
                        }
                        // #5690: the generic embedded-ICMP NAT reversal is
                        // NOT wired here. A non-query ICMP error is FLOWLESS
                        // (#3290 discards its pseudo-port so it never seeds a
                        // session), so it never enters this flow-backed arm;
                        // the reversal runs on the flowless path via
                        // `embedded_icmp::try_reverse_embedded_icmp_error`.
                        if decision.resolution.disposition
                            == ForwardingDisposition::ForwardCandidate
                        {
                                let owner_rg_id = owner_rg_for_resolution(
                                    worker_ctx.forwarding,
                                    decision.resolution,
                                );
                            flow_cache_owner_rg_id = owner_rg_id;
                            // #850: allow-dns-reply admits sessionless DNS replies
                            // through policy (not around it). Always evaluate policy;
                            // the session-install step below is skipped only when
                            // the knob matches AND no NAT is required (to avoid
                            // orphan NAT state without a session anchor).
                            //
                            // #1620: cold-path latency histogram pre-eval gate.
                            // Per plan v4 §4.4: open a scoped &mut binding.cold_path
                            // borrow that ENDS before evaluate_policy_*, so no
                            // mutable cold_path borrow overlaps the policy call.
                            let (cp_sample_tag, cp_t_in) = {
                                let cp = &mut binding.cold_path;
                                cp.sample_phase = cp.sample_phase.wrapping_add(1);
                                    let tag =
                                        (cp.sample_phase & worker_ctx.cold_path_sample_mask) == 0;
                                let t = if tag {
                                    crate::afxdp::cold_path_hist::sample_tsc_start()
                                } else {
                                    0
                                };
                                (tag, t)
                            };
                            // #2345: match on the POST-translation destination
                            // tuple (translated dst addr + port) in the
                            // translated-dst zone. `policy_dst_ip` /
                            // `policy_dst_port` collapse to the original dst when
                            // no inbound destination translation applies.
                            // #3020: extract the ICMP/ICMPv6 type/code so an
                            // icmp-type-constrained application term
                            // (`junos-icmp-ping` = echo-request only) is enforced. `None` for
                            // non-ICMP flows and for ICMP frames whose L4 header
                            // is not safely readable (truncated / non-first
                            // fragment), so such terms fail closed.
                            let admission_verdict = transit_admission_verdict(
                                worker_ctx.forwarding,
                                &AdmissionInput {
                                    flow,
                                    meta: ForwardPacketMeta::from(meta),
                                    resolution: decision.resolution,
                                    class_dst: flow.dst_ip,
                                    translated_dst: decision.nat.rewrite_dst,
                                    policy_dst: policy_dst_ip,
                                    protocol: flow.forward_key.protocol,
                                    policy_dst_port,
                                    policy_icmp: policy_packet_icmp(packet_frame, meta),
                                    from_zone_id,
                                    to_zone_id,
                                    fabric_arrival_zone,
                                    now_ns,
                                },
                                Some(miss_class_verdict),
                            );
                                let policy_result = crate::policy::count_policy_evaluation_result(
                                    &worker_ctx.forwarding.policy,
                                    from_zone_id,
                                    to_zone_id,
                                    admission_verdict.policy_result.expect(
                                        "class-admitted ForwardCandidate has policy result",
                                    ),
                                    meta.pkt_len as u64,
                                );
                            // #1620: cold-path latency histogram post-eval record.
                            // q32-skip + wrapper_underflow_count per plan v4 §4.4.
                            if cp_sample_tag {
                                let t_out = crate::afxdp::cold_path_hist::sample_tsc_end();
                                let q32 = binding.cold_path.ns_per_tsc_q32;
                                if q32 != 0 {
                                    let delta_tsc = t_out.saturating_sub(cp_t_in);
                                        let raw_ns =
                                            ((delta_tsc as u128 * q32 as u128) >> 32) as u64;
                                    let baseline = binding.cold_path.wrapper_ns_baseline;
                                    let delta_ns = if raw_ns < baseline {
                                        binding.cold_path.wrapper_underflow_count = binding
                                            .cold_path
                                            .wrapper_underflow_count
                                            .saturating_add(1);
                                        0
                                    } else {
                                        raw_ns - baseline
                                    };
                                    // #1635/#19536: direct slot map lookup;
                                    // skip on miss or on a `#18560` held pass
                                    // (whose retained `cold_path_slot_map` can
                                    // disagree with the current view's zeroed
                                    // `binding.cold_path` slots).
                                    binding.cold_path.record_policy_sample_for_pass(
                                        &worker_ctx.forwarding.cold_path_slot_map,
                                        pass.held_pass,
                                        from_zone_id,
                                        to_zone_id,
                                        delta_ns,
                                    );
                                }
                            }
                            if let PolicyAction::Permit = policy_result.action {
                                // #10691: Linux does not forward an IP-unicast
                                // frame received as an Ethernet group delivery.
                                // Keep zone policy evaluation, then drop before
                                // NAT, session installation, or egress effects.
                                if l2_group_unicast_ip && owned_packet_frame.is_none() {
                                    telemetry.counters.record_transit_l2_group_drop();
                                    binding.scratch.scratch_recycle.push(desc.addr);
                                    continue;
                                }
                                // #14668: Junos-default QR check. A UDP
                                // first packet TO port 53 with a parseable
                                // QR=1 DNS header is illegal when
                                // `allow-dns-reply` is unset: drop before
                                // NAT allocation or session install (no
                                // session is created) and count it. The
                                // check reuses the #10664 declared-end
                                // bound, so a truncated header is not
                                // illegal and proceeds normally. Placed
                                // inside Permit so a policy-denied packet
                                // is attributed to policy, not double-counted
                                // here. The src-port-53 sessionless fast
                                // path below is a distinct mechanism gated
                                // by the same knob.
                                if dns_illegal_reply_drop(
                                    worker_ctx.forwarding,
                                    flow,
                                    packet_frame,
                                    meta,
                                ) {
                                    telemetry.counters.record_dns_illegal_reply_drop();
                                    binding.scratch.scratch_recycle.push(desc.addr);
                                    continue;
                                }
                                // #12904: the #10683 selector fence must drop
                                // matching transit BEFORE any state or pool
                                // resource is consumed. Checking here — after
                                // policy admit, before NAT64/NPTv6/SNAT
                                // allocation and the forward/reverse session
                                // install below — keeps a fenced flow from
                                // publishing session entries, replicating to
                                // peers, or holding a translated pool
                                // identity. The pre-routing DNAT/NPTv6 tuple
                                // is already composed into `decision.nat`;
                                // the post-translation-only shapes are
                                // re-checked after allocation below.
                                if ForwardPacketMeta::from(meta)
                                    .l3_addrs_unfiltered()
                                    .is_some_and(|(source, destination)| {
                                        worker_ctx
                                            .forwarding
                                            .bindless_ipsec_selector_fence
                                            .matches_with_nat(source, destination, decision.nat)
                                    })
                                {
                                    dbg_count!(telemetry.dbg.policy_deny += 1);
                                    telemetry.counters.record_transit_ipsec_fence_drop();
                                    binding.scratch.scratch_recycle.push(desc.addr);
                                    continue;
                                }
                                // NAT64: cross-family translation takes
                                // priority over same-family SNAT.
                                let mut source_nat_release_key = None;
                                let mut source_nat_static = None;
                                // #2218: the matched SNAT/static-SNAT rule's
                                // per-rule hit counter, captured from the
                                // decision helper; incremented once at the
                                // committed forward install below.
                                let mut source_nat_counter: Option<
                                    std::sync::Arc<crate::nat::NatRuleCounter>,
                                > = None;
                                // #1852: gate pool-mode SNAT allocation
                                // for a non-first fragment (no L4 ports —
                                // allocating leaks a pool port + corrupts
                                // payload). Computed from the ingress
                                // frame at the L3 offset.
                                let snat_non_first_fragment = {
                                    // SPARK-m6: verify L3 — a wrong stamp flips
                                    // this gate (pool-port leak + payload harm).
                                    let l3 = verified_l3_or_stamp(
                                        packet_frame,
                                        meta.l3_offset,
                                        meta.addr_family,
                                    );
                                    l3 <= packet_frame.len()
                                        && is_non_first_fragment(
                                            &packet_frame[l3..],
                                            meta.addr_family,
                                        )
                                };
                                    let nat64_info = if let Some((
                                        prefix_idx,
                                        dst_v4,
                                        orig_dst_v6,
                                    )) = nat64_match
                                {
                                    // #4381: allocate a UNIQUE translated
                                    // (pool v4 source, L4 port/identifier) for
                                    // this admitted forward flow, reusing the
                                    // pool-mode SNAT PortAllocator (RFC 6146
                                    // BIB). Two v6 clients behind one pool
                                    // address that share a source port/echo id
                                    // now get distinct translated values, so
                                    // their reverse (v4->v6) tuples never
                                    // collide.
                                    let orig_src_v6 = match flow.src_ip {
                                        IpAddr::V6(v6) => v6,
                                        _ => std::net::Ipv6Addr::UNSPECIFIED,
                                    };
                                        match worker_ctx
                                            .forwarding
                                            .nat64
                                            .allocate_source_for_worker(
                                        prefix_idx,
                                        // #17072: the flow's own SessionKey carries
                                        // protocol/ports and its routing domain
                                        // (#9680), so there is no loose scope
                                        // `u32` to swap with `worker_id`.
                                        &flow.forward_key,
                                        dst_v4,
                                        now_ns,
                                        // #6522: THIS worker holds the NAT64
                                        // allocation it just made. Its
                                        // sibling replicas each reserve the
                                        // same record, so the owner's own bit
                                        // is what stops the last replica's
                                        // age-reap from freeing a live
                                        // `(pool_v4, port)`.
                                        worker_id,
                                        // #7799: the runtime drain quarantine.
                                        // NAT64 mints from its own allocator, a
                                        // third occupancy domain, so it must be
                                        // told which addresses a DRAINING
                                        // source-NAT pool still holds.
                                        &worker_ctx.forwarding.source_nat_rules,
                                        Some(&worker_ctx.forwarding.iface_nat_allocators),
                                    ) {
                                        Ok((snat_v4, translated_port)) => {
                                            decision.nat = Nat64State::forward_decision(
                                                snat_v4,
                                                dst_v4,
                                                translated_port,
                                            );
                                            // #2562/#5146: the first-fragment
                                            // association is NO LONGER installed
                                            // here. Source allocation is not the
                                            // commit point — the flow can still be
                                            // rolled back (hop-limit ICMP-TE,
                                            // admission refusal, install-partial),
                                            // and the rollback releases only the
                                            // pool port, leaving a pre-published
                                            // association live to hand a non-first
                                            // fragment a rolled-back verdict + a
                                            // now-reusable translation (#5146). The
                                            // install moved to the POST-COMMIT site
                                            // (inside `if forward_installed`),
                                            // alongside the ordinary-NAT install,
                                            // so it is published ONLY on the
                                            // outcome the anchor authorized.
                                            Some(Nat64ReverseInfo {
                                                orig_src_v6,
                                                orig_dst_v6,
                                            })
                                        }
                                        Err(reason) => {
                                            // Fail closed: no translated source
                                            // could be allocated. Drop rather
                                            // than emit a colliding translation.
                                            // Nothing was allocated or installed
                                            // yet on this flow, so a bare recycle
                                            // is a clean bail. #4520: attribute
                                            // transient port exhaustion
                                            // (nat64_pool_exhausted) distinctly
                                            // from a config/empty pool
                                            // (nat64_no_source_pool) — the reason
                                            // is carried on the Err.
                                                telemetry
                                                    .counters
                                                    .record_nat64_source_failure(reason);
                                            binding.scratch.scratch_recycle.push(desc.addr);
                                            continue;
                                        }
                                    }
                                } else {
                                    // Check NPTv6 outbound, then static NAT SNAT, then interface SNAT.
                                    // Use merge() to combine with any pre-routing DNAT
                                    // decision rather than overwriting it.
                                    // #9034: the post-DNAT PORT as well as the
                                    // address. `policy_dst_port` is the same
                                    // derivation policy matching already uses,
                                    // reused rather than re-spelled so the two
                                    // cannot drift apart.
                                    let nat_match_flow = flow.with_destination(
                                        effective_resolution_target,
                                        policy_dst_port,
                                    );
                                    // #17021: NPTv6-to-SNAT composition is the
                                    // one helper the MissingNeighbor seed also
                                    // uses (session_glue::compose_outbound_source_nat).
                                    match crate::afxdp::session_glue::compose_outbound_source_nat(
                                        worker_ctx.forwarding,
                                        decision,
                                        &nat_match_flow,
                                        meta.ingress_ifindex as i32,
                                        meta.ingress_vlan_id,
                                        ingress_nat_scope_ifindex,
                                        &from_zone,
                                        &to_zone,
                                        decision.resolution.egress_ifindex,
                                        now_ns,
                                        snat_non_first_fragment,
                                        policy_packet_icmp(packet_frame, meta),
                                        worker_id,
                                    ) {
                                        Ok(composed) => {
                                            decision = composed.decision;
                                            source_nat_release_key =
                                                composed.source_nat_release_key;
                                            source_nat_counter = composed.source_nat_counter;
                                            source_nat_static = composed.source_nat_static;
                                        }
                                        Err(
                                            crate::afxdp::session_glue::NatFailure::Untranslatable,
                                        ) => {
                                            binding.scratch.scratch_recycle.push(desc.addr);
                                            continue;
                                        }
                                        Err(crate::afxdp::session_glue::NatFailure::SourceNat(
                                            failure,
                                        )) => {
                                            record_source_nat_failure(
                                                telemetry,
                                                worker_ctx,
                                                meta,
                                                flow,
                                                from_zone_id,
                                                to_zone_id,
                                                desc.len,
                                                &failure,
                                            );
                                            binding.scratch.scratch_recycle.push(desc.addr);
                                            continue;
                                        }
                                    }
                                    None
                                };
                                // #15111/#16619/#19299: final NAT is composed; take the inbound lease hold whenever the persistent lookup admitted the flow and rewrite_dst survives composition (SNAT's remote-keyed lease does not cover it).
                                let mut persistent_inbound_acquired =
                                    AcquiredPersistentInboundHold::acquire(
                                        worker_ctx.forwarding,
                                        persistent_inbound_lease_key.take(),
                                        decision.nat,
                                        now_ns,
                                    );
                                // #12904: allocation composed the final NAT
                                // tuple (SNAT/NPTv6/NAT64 translated source),
                                // which can match a selector pair the
                                // original tuple did not. Re-check before
                                // the session install, BPF publication, or
                                // peer replication below, and undo the
                                // just-reserved translation so pool
                                // accounting is unchanged — the same
                                // rollback pair the hop-limit ICMP-TE bounce
                                // below uses. Skipped when nothing was
                                // allocated (the pre-check above already
                                // covered that unchanged decision).
                                if (source_nat_release_key.is_some() || nat64_info.is_some())
                                    && ForwardPacketMeta::from(meta)
                                        .l3_addrs_unfiltered()
                                        .is_some_and(|(source, destination)| {
                                            worker_ctx
                                                .forwarding
                                                .bindless_ipsec_selector_fence
                                                    .matches_with_nat(
                                                        source,
                                                        destination,
                                                        decision.nat,
                                                    )
                                        })
                                {
                                    if let Some(release_key) = source_nat_release_key.as_ref() {
                                        rollback_source_nat_allocation_for_worker(
                                            &worker_ctx.forwarding.iface_nat_allocators,
                                            &worker_ctx.forwarding.source_nat_rules,
                                            release_key,
                                            decision.nat,
                                            false,
                                            now_ns,
                                            worker_id,
                                        );
                                    }
                                    // #4381 parity: a NAT64 forward flow
                                    // allocated a translated pool port above;
                                    // roll it back too (self-gated on
                                    // `nat.nat64`).
                                    crate::nat64::rollback_nat64_allocation_for_worker(
                                        &worker_ctx.forwarding.nat64,
                                        &flow.forward_key,
                                        decision.nat,
                                        false,
                                        now_ns,
                                        worker_id,
                                    );
                                    persistent_inbound_acquired
                                        .rollback(worker_ctx.forwarding, now_ns);
                                    dbg_count!(telemetry.dbg.policy_deny += 1);
                                    telemetry.counters.record_transit_ipsec_fence_drop();
                                    binding.scratch.scratch_recycle.push(desc.addr);
                                    continue;
                                }
                                // #5140: read the INNER packet via `packet_frame`
                                // (decapped frame post native-GRE, else
                                // `raw_frame`). The TTL/hop-limit test + the
                                // embedded original in the generated Time Exceeded
                                // are keyed on the inner-relative `meta` offsets;
                                // `desc` is carried only to recycle the outer UMEM
                                // slot (the reply is a freshly built prebuilt
                                // frame).
                                // #14643: distinguish "not expiring" from
                                // "expiring but Time Exceeded suppressed".
                                // The builder returns None for both; only
                                // the former may fall through to session
                                // install. An expiring packet is never
                                // forwarded (rewrite refuses TTL<=1), so a
                                // suppressed reply must drop here — with
                                // the same NAT rollbacks the built-TE arm
                                // performs — mirroring the flow-cache-hit
                                // sibling in flow_cache_hit.rs.
                                let ttl_would_expire = matches!(
                                    packet_ttl_would_expire(packet_frame, meta),
                                    Some(true)
                                );
                                let local_icmp_te = build_local_time_exceeded_request(
                                    packet_frame,
                                    desc,
                                    meta,
                                    &worker_ctx.ident,
                                    flow,
                                    worker_ctx.forwarding,
                                    worker_ctx.event_stream,
                                    worker_ctx.dynamic_neighbors,
                                    worker_ctx.ha_state,
                                    now_secs,
                                    telemetry.counters,
                                );
                                if let Some(request) = local_icmp_te {
                                    if let Some(release_key) = source_nat_release_key.as_ref() {
                                        rollback_source_nat_allocation_for_worker(
                                            &worker_ctx.forwarding.iface_nat_allocators,
                                            &worker_ctx.forwarding.source_nat_rules,
                                            release_key,
                                            decision.nat,
                                            false,
                                            now_ns,
                                            worker_id,
                                        );
                                    }
                                    // #4381: a NAT64 forward flow whose hop-limit
                                    // expired allocated a translated pool port at
                                    // the branch above; roll it back so the
                                    // ICMP-TE bounce does not leak it (self-gated
                                    // on `nat.nat64`).
                                    crate::nat64::rollback_nat64_allocation_for_worker(
                                        &worker_ctx.forwarding.nat64,
                                        &flow.forward_key,
                                        decision.nat,
                                        false,
                                        now_ns,
                                        worker_id,
                                    );
                                    persistent_inbound_acquired
                                        .rollback(worker_ctx.forwarding, now_ns);
                                    binding.scratch.scratch_forwards.push(request);
                                    // #14831: consume the descriptor, as on
                                    // session hits. The prebuilt reply owns
                                    // its recycle; skip Live TX and accounting.
                                    continue;
                                } else if ttl_would_expire {
                                    if let Some(release_key) = source_nat_release_key.as_ref() {
                                        rollback_source_nat_allocation_for_worker(
                                            &worker_ctx.forwarding.iface_nat_allocators,
                                            &worker_ctx.forwarding.source_nat_rules,
                                            release_key,
                                            decision.nat,
                                            false,
                                            now_ns,
                                            worker_id,
                                        );
                                    }
                                    crate::nat64::rollback_nat64_allocation_for_worker(
                                        &worker_ctx.forwarding.nat64,
                                        &flow.forward_key,
                                        decision.nat,
                                        false,
                                        now_ns,
                                        worker_id,
                                    );
                                    persistent_inbound_acquired
                                        .rollback(worker_ctx.forwarding, now_ns);
                                    binding.scratch.scratch_recycle.push(desc.addr);
                                    continue;
                                } else {
                                    let mut created = 0u64;
                                    // #850: DNS-reply fast-path skips session install
                                    // when no NAT is required.  If NAT is required, fall
                                    // through to normal session install so NAT state is
                                    // anchored for GC.
                                    let dns_fastpath_admit = dns_reply_fastpath_admit(
                                        worker_ctx.forwarding,
                                        flow,
                                        &decision.nat,
                                        packet_frame,
                                        meta,
                                    );
                                    let track_in_userspace = decision.resolution.disposition
                                        != ForwardingDisposition::LocalDelivery
                                        && !dns_fastpath_admit;
                                    let install_local_reverse =
                                        should_install_local_reverse_session(
                                            decision,
                                            fabric_ingress,
                                        );
                                    // #1861 §5.2 / #10890: transaction boundary
                                    // for the forward+reverse install pair. The
                                    // table is per-worker single-threaded, so a
                                    // passing preflight makes both installs below
                                    // infallible within this descriptor iteration.
                                    // Once validated policy admits a TCP initial
                                    // SYN, #10890/#16019 sheds local unreplied
                                    // TCP sessions first at 90% capacity; no
                                    // established session is evicted. Any
                                    // remaining refusal follows the normal
                                    // rollback/drop path below.
                                    // `needed == 0` is the tracking-not-required
                                    // case (DNS fast-path, LocalDelivery): no
                                    // install is attempted and nothing changes.
                                    let needed_sessions = usize::from(track_in_userspace)
                                            + usize::from(
                                                track_in_userspace && install_local_reverse,
                                            );
                                    // The local closing rows will be reclaimed
                                    // only after this read-only capacity check,
                                    // so account for exactly the slots the
                                    // authorized tuple reuse can release.
                                    let reuse_fits =
                                        if let Some(reuse_key) = owner_syn_reuse_key.as_ref() {
                                            sessions.can_admit_after_closing_tcp_pair_for_syn(
                                                needed_sessions,
                                                reuse_key,
                                                meta.tcp_flags,
                                            )
                                        } else {
                                            sessions.can_admit(needed_sessions)
                                        };
                                    // #10890: if the reuse-aware check does not
                                    // fit, shed handshake-incomplete flows
                                    // before refusing. Shed only on failure so
                                    // a fitting replacement never kills embryos
                                    // gratuitously. Conservative: the shed check
                                    // does not re-credit the closing pair.
                                    let (admission_allowed, pressure_shed_sessions) =
                                        if needed_sessions == 0 || reuse_fits {
                                            (true, crate::session::PressureShedSessions::new())
                                        } else {
                                            sessions.can_admit_new_flow(
                                                needed_sessions,
                                                meta.protocol,
                                                meta.tcp_flags,
                                            )
                                        };
                                    // #17012: one cold teardown protocol owns
                                    // the all-key lease, reply recheck, shared
                                    // incarnation fence, BPF/conntrack/DNAT
                                    // cleanup, worker-wide cache invalidation,
                                    // NAT release, and peer replication.
                                    // A contended lease defers external cleanup
                                    // and makes every admission caller refuse.
                                        let shed_teardown_allowed = if pressure_shed_sessions
                                            .is_empty()
                                        {
                                        true
                                    } else {
                                            let session_map = binding.bpf_maps.session_map.handle();
                                        let current_ifindex = binding.ifindex;
                                        let flow_cache = &mut binding.flow.flow_cache;
                                        session_admission::teardown_pressure_shed_victims(
                                            sessions,
                                            pressure_shed_sessions,
                                            session_admission::ShedTeardownCtx {
                                                forwarding: worker_ctx.forwarding,
                                                session_map,
                                                conntrack_v4_fd,
                                                conntrack_v6_fd,
                                                worker_id,
                                                peer_worker_commands: worker_ctx
                                                    .peer_worker_commands,
                                                worker_commands_by_id: worker_ctx
                                                    .worker_commands_by_id,
                                                shared_sessions: worker_ctx.shared_sessions,
                                                shared_nat_sessions: worker_ctx
                                                    .shared_nat_sessions,
                                                shared_forward_wire_sessions: worker_ctx
                                                    .shared_forward_wire_sessions,
                                                shared_owner_rg_indexes: worker_ctx
                                                    .shared_owner_rg_indexes,
                                                now_ns,
                                            },
                                            &mut |key| {
                                                flow_cache
                                                    .invalidate_slot(key, current_ifindex);
                                                for other in
                                                    left.iter_mut().chain(right.iter_mut())
                                                {
                                                    other
                                                        .flow
                                                        .flow_cache
                                                        .invalidate_slot(key, other.ifindex);
                                                }
                                            },
                                        )
                                    };
                                    if needed_sessions > 0
                                        && (!admission_allowed || !shed_teardown_allowed)
                                    {
                                        sessions.note_admission_refused();
                                        persistent_inbound_acquired
                                            .rollback(worker_ctx.forwarding, now_ns);
                                        rollback_source_nat_allocation_for_worker(
                                            &worker_ctx.forwarding.iface_nat_allocators,
                                            &worker_ctx.forwarding.source_nat_rules,
                                            source_nat_release_key
                                                .as_ref()
                                                .unwrap_or(&flow.forward_key),
                                            decision.nat,
                                            false,
                                            now_ns,
                                            worker_id,
                                        );
                                        // #4381: also roll back any NAT64 pool
                                        // port (self-gated on `nat.nat64`).
                                        crate::nat64::rollback_nat64_allocation_for_worker(
                                            &worker_ctx.forwarding.nat64,
                                            &flow.forward_key,
                                            decision.nat,
                                            false,
                                            now_ns,
                                            worker_id,
                                        );
                                        binding.scratch.scratch_recycle.push(desc.addr);
                                        continue;
                                    }
                                    // SessionTable mutation and its conntrack
                                    // publication below. Refuse this packet
                                    // rather than mutating local truth and
                                    // silently dropping a mirror write.
                                    // #10312: derive the reply target's table
                                    // from the forward ingress' native domain.
                                    // Never inherit the directional PBR table.
                                    let (reverse_context, reverse_decision) =
                                        crate::afxdp::shared_ops::reverse_session_decision_for_flow(
                                            worker_ctx.forwarding,
                                            worker_ctx.ha_state,
                                            worker_ctx.dynamic_neighbors,
                                            flow,
                                            meta.ingress_ifindex as i32,
                                            meta.ingress_vlan_id,
                                            from_zone_id,
                                            fabric_ingress,
                                            now_secs,
                                            false,
                                            decision.nat,
                                        );
                                    // Install the reverse entry even if the initial reply-side
                                    // resolution is not immediately usable. On live traffic the
                                    // first server reply can arrive before the reverse neighbor
                                    // state has converged on every worker, and dropping the reverse
                                    // entry creation turns that race into a hard policy miss. The
                                    // hit path re-resolves on demand and can fall back to the
                                    // cached decision when neighbor convergence is still in flight.

                                    // For NAT64: the reverse key is IPv4 (different AF
                                    // from the forward IPv6 key). The reply arrives as
                                    // IPv4: src=dst_v4, dst=snat_v4.
                                        let (reverse_key, reverse_protocol) = if nat64_info
                                            .is_some()
                                        {
                                        let nat = decision.nat;
                                        let dst_v4 = match nat.rewrite_dst {
                                            Some(IpAddr::V4(v4)) => v4,
                                            _ => Ipv4Addr::UNSPECIFIED,
                                        };
                                        let snat_v4 = match nat.rewrite_src {
                                            Some(IpAddr::V4(v4)) => v4,
                                            _ => Ipv4Addr::UNSPECIFIED,
                                        };
                                        // Map protocol: ICMPv6→ICMP for the reverse key.
                                        let rev_proto = match meta.protocol {
                                            PROTO_ICMPV6 => PROTO_ICMP,
                                            p => p,
                                        };
                                        // #4381: the reply's L4 field the server
                                        // replies TO is the UNIQUE translated
                                        // source port / echo identifier (carried
                                        // in `rewrite_src_port`), NOT the
                                        // original v6 client value. The reverse
                                        // key must therefore key on the
                                        // translated value or the reply misses
                                        // the session. For TCP/UDP the reply's
                                        // destination port is the translated
                                        // port; for ICMP echo the reply's
                                        // identifier (mapped to `src_port` by
                                        // `parse_flow_ports`) is the translated
                                        // id.
                                        let translated_l4 = nat
                                            .rewrite_src_port
                                            .unwrap_or(flow.forward_key.src_port);
                                            let (src_port, dst_port) = if matches!(
                                                meta.protocol,
                                                PROTO_ICMP | PROTO_ICMPV6
                                            ) {
                                                (translated_l4, flow.forward_key.dst_port)
                                            } else {
                                                (flow.forward_key.dst_port, translated_l4)
                                            };
                                        (
                                            SessionKey {
                                                addr_family: libc::AF_INET as u8,
                                                protocol: rev_proto,
                                                src_ip: IpAddr::V4(dst_v4),
                                                dst_ip: IpAddr::V4(snat_v4),
                                                src_port,
                                                dst_port,
                                                discriminator: Default::default(),
                                                // #9033: carry the forward flow's
                                                // routing domain. The sibling arm below
                                                // builds its reverse companion through
                                                // `reverse_session_key`, which preserves
                                                // it verbatim, so hardcoding 0 here gave
                                                // the same flow a different identity
                                                // purely because it took the NAT64
                                                // branch -- and the reply, whose key IS
                                                // domain-stamped on ingress, then missed
                                                // this installed companion.
                                                //
                                                // This is an INSTALLED companion, not a
                                                // reverse-MATCH index key. The
                                                // deliberate domain-agnostic convention
                                                // in session/key.rs belongs to
                                                // `reverse_wire_key` /
                                                // `reverse_canonical_key`, whose probes
                                                // are zeroed to match by
                                                // `reverse_match_key`; that pairing is
                                                // self-consistent and independent of
                                                // what an installed session carries.
                                                //
                                                // The `discriminator` above is left as
                                                // it is on purpose: NAT64 is v6<->v4
                                                // translation, not tunnelling, and the
                                                // embedded-ICMP discriminator erasure is
                                                // #9031's subject, which needs the
                                                // quoted GRE header parsed rather than a
                                                // field copied.
                                                routing_domain: flow.forward_key.routing_domain,
                                            },
                                            rev_proto,
                                        )
                                    } else {
                                        (flow.reverse_key_with_nat(decision.nat), meta.protocol)
                                    };
                                    let install_permits = if track_in_userspace {
                                        let mut gate_keys = vec![flow.forward_key.clone()];
                                        if install_local_reverse {
                                            gate_keys.push(reverse_key.clone());
                                        }
                                        match crate::afxdp::bpf_map::global_tuple_gate()
                                            .try_acquire_installs(gate_keys)
                                        {
                                            Ok(permits) => permits,
                                            Err(_) => {
                                                sessions.note_admission_refused();
                                                persistent_inbound_acquired
                                                    .rollback(worker_ctx.forwarding, now_ns);
                                                rollback_source_nat_allocation_for_worker(
                                                    &worker_ctx.forwarding.iface_nat_allocators,
                                                    &worker_ctx.forwarding.source_nat_rules,
                                                    source_nat_release_key
                                                        .as_ref()
                                                        .unwrap_or(&flow.forward_key),
                                                    decision.nat,
                                                    false,
                                                    now_ns,
                                                    worker_id,
                                                );
                                                crate::nat64::rollback_nat64_allocation_for_worker(
                                                    &worker_ctx.forwarding.nat64,
                                                    &flow.forward_key,
                                                    decision.nat,
                                                    false,
                                                    now_ns,
                                                    worker_id,
                                                );
                                                binding.scratch.scratch_recycle.push(desc.addr);
                                                continue;
                                            }
                                        }
                                    } else {
                                        Vec::new()
                                    };
                                    let mut install_permits = install_permits.into_iter();
                                    let _forward_install_permit = install_permits.next();
                                    let reverse_install_permit = install_permits.next();
                                    // #3322: bind the admitting rule's shared
                                    // hit counter ONCE here, where
                                    // `policy_result.policy_counter_idx` still
                                    // indexes the rule that just admitted this
                                    // flow. Carried on both session entries and
                                    // the flow-cache entry so a later live
                                    // policy reorder cannot re-point the count.
                                    let bound_policy_counter = worker_ctx
                                        .forwarding
                                        .policy
                                        .hit_counter_by_idx(policy_result.policy_counter_idx)
                                        .cloned();
                                    // #17021: the one forward-session metadata
                                    // builder (session_glue::forward_session_metadata)
                                    // owns the nat_scope ternary (#15176) and the
                                    // stamped ingress identity (#4983/#7096), so the
                                    // MissingNeighbor seed cannot diverge again.
                                    let forward_metadata =
                                        crate::afxdp::session_glue::forward_session_metadata(
                                            crate::afxdp::session_glue::ForwardMetaInput {
                                                forwarding: worker_ctx.forwarding,
                                                ingress_zone: from_zone_id,
                                                egress_zone: to_zone_id,
                                                ingress_ifindex: meta.ingress_ifindex,
                                                ingress_vlan_id: meta.ingress_vlan_id,
                                                ingress_nat_scope_ifindex,
                                                fabric_ingress,
                                                decision,
                                                policy_result: Some(policy_result),
                                                nat64_reverse: nat64_info,
                                                owner_rg_id: Some(owner_rg_id),
                                            },
                                        );
                                    let nat_scope_ifindex = forward_metadata.nat_scope_ifindex;
                                    let (stamped_ifindex, stamped_vlan) = (
                                        forward_metadata.ingress_ifindex,
                                        forward_metadata.ingress_vlan_id,
                                    );
                                    // #3073: carry the admitting rule's handle so
                                    // the flow-cache entry populated for this new
                                    // flow re-counts its cached packets. #3322:
                                    // also carry the bound handle.
                                    flow_cache_policy_counter_idx =
                                        policy_result.policy_counter_idx;
                                    flow_cache_policy_counter = bound_policy_counter.clone();
                                    // Preserve the incumbent until capacity and
                                    // global tuple admission have both succeeded.
                                    // This is the final state change before the
                                    // preflighted replacement install.
                                    if owner_syn_reuse && track_in_userspace {
                                        crate::afxdp::shared_ops::evict_owner_closing_tcp_pair_for_syn(
                                            sessions,
                                            worker_ctx.shared_sessions,
                                            worker_ctx.shared_nat_sessions,
                                            worker_ctx.shared_forward_wire_sessions,
                                            &worker_ctx.shared_owner_rg_indexes,
                                            worker_ctx.forwarding,
                                            now_ns,
                                            owner_syn_reuse_key
                                                .as_ref()
                                                .expect("owner SYN reuse has a closing candidate"),
                                            meta.tcp_flags,
                                        );
                                    }
                                    let forward_installed = track_in_userspace
                                        && sessions
                                            .install_with_protocol_with_origin_and_source_nat(
                                                flow.forward_key.clone(),
                                                decision,
                                                forward_metadata.clone(),
                                                SessionOrigin::ForwardFlow,
                                                now_ns,
                                                meta.protocol,
                                                meta.tcp_flags,
                                                source_nat_static,
                                            );
                                        let forward_install_info =
                                            forward_installed.then(|| {
                                        sessions
                                            .installed_session_info(&flow.forward_key)
                                            .expect("successful forward install has a table entry")
                                    });
                                    if forward_installed {
                                        if let Some(hold) = persistent_inbound_acquired.commit() {
                                            sessions.set_persistent_lease_hold(
                                                &flow.forward_key,
                                                Some(hold),
                                            );
                                        }
                                    }
                                    if forward_installed {
                                        crate::afxdp::session_glue::seed_forward_tcp_epilogue(
                                            sessions,
                                            &flow.forward_key,
                                            packet_frame,
                                            tcp_payload_len(packet_frame, meta),
                                            meta.tcp_flags,
                                        );
                                    }
                                    if forward_installed {
                                        if let Some(incarnation) = leak_incarnation {
                                            sessions.stamp_leak_incarnation(
                                                &flow.forward_key,
                                                incarnation,
                                            );
                                        }
                                    }
                                    if track_in_userspace && !forward_installed {
                                        // #1861 §5.2 residual: impossible by
                                        // construction after a passing
                                        // can_admit (cap is the only install
                                        // failure mode; nothing mutates the
                                        // table mid-iteration). Debug: loud.
                                        // Release (#1855 contract): count,
                                        // roll back, drop — never half-commit.
                                        debug_assert!(
                                            false,
                                            "forward install failed after can_admit preflight"
                                        );
                                        sessions.note_install_partial();
                                        persistent_inbound_acquired
                                            .rollback(worker_ctx.forwarding, now_ns);
                                        rollback_source_nat_allocation_for_worker(
                                            &worker_ctx.forwarding.iface_nat_allocators,
                                            &worker_ctx.forwarding.source_nat_rules,
                                            source_nat_release_key
                                                .as_ref()
                                                .unwrap_or(&flow.forward_key),
                                            decision.nat,
                                            false,
                                            now_ns,
                                            worker_id,
                                        );
                                        // #4381: also roll back any NAT64 pool
                                        // port (self-gated on `nat.nat64`).
                                        crate::nat64::rollback_nat64_allocation_for_worker(
                                            &worker_ctx.forwarding.nat64,
                                            &flow.forward_key,
                                            decision.nat,
                                            false,
                                            now_ns,
                                            worker_id,
                                        );
                                        binding.scratch.scratch_recycle.push(desc.addr);
                                        continue;
                                    }
                                    if forward_installed {
                                        created += 1;
                                        // #2218: count the per-rule NAT
                                        // translation hit ONCE per committed
                                        // translated forward flow. This is
                                        // the cold-path success point — past
                                        // every rollback door (ICMP-TE
                                        // bounce, max_sessions refusal,
                                        // install-partial), so a rolled-back
                                        // SNAT allocation is never counted.
                                        // DNAT/static-DNAT and SNAT/static-
                                        // SNAT counters are independent Arcs;
                                        // a DNAT+SNAT flow bumps both.
                                        let nat_hit_len = meta.pkt_len as u64;
                                        if let Some(c) = pre_routing_dnat_counter.as_ref() {
                                            c.add(nat_hit_len);
                                        }
                                        if let Some(c) = source_nat_counter.as_ref() {
                                            c.add(nat_hit_len);
                                        }
                                        // #5689/#11412: install a same-family NAT /
                                        // NPTv6 OR plain-forward fragment association
                                        // for the FIRST fragment of this committed flow.
                                        // Non-first fragments inherit the committed
                                        // decision: translated fragments get the
                                        // address-only rewrite and plain fragments
                                        // inherit the forwarding verdict. NAT64 has its
                                        // own association (with reverse info) at the
                                        // same commit site.
                                        if let Some(l3_packet) = packet_frame.get(
                                            verified_l3_or_stamp(
                                                packet_frame,
                                                meta.l3_offset,
                                                meta.addr_family,
                                            )..,
                                        ) {
                                            // #5146: publish the NAT64 association after
                                            // the flow has COMMITTED (past `can_admit`
                                            // and a successful forward session install).
                                            // NAT64 and same-family-or-plain helpers
                                            // self-gate; at most one installs for any
                                            // given first fragment.
                                            let frag_authority =
                                                frag_ingress_authority_with_nat_scope(
                                                    worker_ctx.forwarding,
                                                    meta,
                                                    frag_authority_zone_override,
                                                    frag_authority_nat_scope_ifindex,
                                                );
                                            let frag_session_id = forward_install_info
                                                .expect("installed forward session info")
                                                .session_id;
                                            if frag_session_id != 0 {
                                                if nat64_install_forward_fragment_assoc(
                                                    worker_ctx.forwarding,
                                                    l3_packet,
                                                    meta.addr_family as i32,
                                                    frag_authority,
                                                    &decision,
                                                    &flow.forward_key,
                                                    frag_session_id,
                                                    now_ns,
                                                    None,
                                                ) {
                                                    telemetry
                                                        .counters
                                                        .record_nat64_frag_assoc_evicted();
                                                }
                                                if same_family_or_plain_install_forward_fragment_assoc(
                                                    worker_ctx.forwarding,
                                                    l3_packet,
                                                    meta.addr_family as i32,
                                                    frag_authority,
                                                    &decision,
                                                    &flow.forward_key,
                                                    frag_session_id,
                                                    now_ns,
                                                ) {
                                                    telemetry
                                                        .counters
                                                        .record_nat64_frag_assoc_evicted();
                                                }
                                            }
                                        }
                                        let forward_entry =
                                            crate::afxdp::session_glue::forward_synced_entry(
                                                sessions,
                                                flow.forward_key.clone(),
                                                decision,
                                                forward_metadata,
                                                source_nat_static,
                                                leak_incarnation,
                                                SessionOrigin::ForwardFlow,
                                                meta.protocol,
                                                meta.tcp_flags,
                                                forward_install_info
                                                    .expect("installed forward session info")
                                                    .session_id,
                                                forward_install_info
                                                    .expect("installed forward session info")
                                                    .handshake_state_wire,
                                            );
                                        // #1789: count failed publishes so
                                        // map-at-capacity / stale-fd
                                        // failures are visible in release
                                        // builds (was `let _ =`).
                                        if publish_live_session_entry(
                                            binding.bpf_maps.session_map.handle(),
                                            &flow.forward_key,
                                            decision.nat,
                                            false,
                                        )
                                        .is_err()
                                        {
                                            binding
                                                .live
                                                .session_publish_errors
                                                .fetch_add(1, Ordering::Relaxed);
                                        }
                                        // #4800: the single place a locally
                                        // learned transit forward flow is
                                        // installed — count it per binding so
                                        // the per-worker distribution of the
                                        // allocate/publish/replicate work is
                                        // observable, not inferred.
                                        binding
                                            .live
                                            .new_flow_installs
                                            .fetch_add(1, Ordering::Relaxed);
                                        // #6965: mirror the TRANSIT forward
                                        // session into the kernel-visible
                                        // conntrack map. Until this call
                                        // existed, `publish_bpf_conntrack_entry`
                                        // was reached only from the host-inbound
                                        // LocalMiss install, the
                                        // MissingNeighborSeed install and the
                                        // reverse-companion repair — so the
                                        // DOMINANT population, ordinary transit
                                        // flows, had NO row in the map that
                                        // `show security flow session`
                                        // enumerates. Not a row with a zeroed
                                        // identity: no row at all, which is why
                                        // #6656 saw 33 sessions on a node
                                        // carrying 4.6M rx packets.
                                        //
                                        // FORWARD ONLY. The reverse companion
                                        // installed below deliberately gets no
                                        // row: every `show`/`clear` call site
                                        // skips `IsReverse != 0` before
                                        // filtering, so a reverse row costs a
                                        // syscall per connection and can never
                                        // surface a flow. The forward row
                                        // already carries BOTH directions'
                                        // counters (#2501).
                                        //
                                        // Cost: one `bpf_map_update_elem` on
                                        // the new-flow path, which already
                                        // performs several (the steering
                                        // publish above is 1-4, `dnat_table`
                                        // below is 1). Measured at ~1.1-1.4us,
                                        // indistinguishable per-call from the
                                        // steering writes it joins — see
                                        // docs/log/6965.md.
                                        //
                                        // #2008 M5 / #3321 / #3416: directional
                                        // app resolution off the POST-DNAT
                                        // destination, identical to the
                                        // neighbor-seed site.
                                        let ct_app_id =
                                            worker_ctx.forwarding.app_catalog.lookup_admitted(
                                                flow.forward_key.protocol,
                                                flow.forward_key.src_port,
                                                flow.forward_key.dst_port,
                                                forward_entry.metadata.is_reverse,
                                                decision.nat.rewrite_dst_port,
                                            );
                                        // #5213: the stable id of the session
                                        // just installed, so the mirrored row
                                        // reports the SAME id RT_FLOW emits.
                                        let install_info = forward_install_info
                                            .expect("installed forward session info");
                                        let ct_session_id = install_info.session_id;
                                        // #8125: see the sibling site.
                                        let ct_timeout_secs = install_info.timeout_secs;
                                        publish_bpf_conntrack_entry_under_gate_with_source_nat(
                                            conntrack_v4_fd,
                                            conntrack_v6_fd,
                                            &flow.forward_key,
                                            decision,
                                            &forward_entry.metadata,
                                            worker_ctx.forwarding.alg_disable_flags,
                                            ct_app_id,
                                            ct_session_id,
                                            ct_timeout_secs,
                                            SessionOrigin::ForwardFlow,
                                            forward_entry.source_nat_static,
                                            install_info.conntrack_state,
                                        );
                                        publish_shared_session(
                                            worker_ctx.shared_sessions,
                                            worker_ctx.shared_nat_sessions,
                                            worker_ctx.shared_forward_wire_sessions,
                                            &worker_ctx.shared_owner_rg_indexes,
                                            &forward_entry,
                                        );
                                        // #18792 Phase 2: no eager sibling `UpsertSynced`
                                        // fan-out for locally-originated forward installs —
                                        // sibling workers lazily materialize from
                                        // `ShardedSharedSessions` on packet hit.
                                        // #2617: the input-filter `then log`
                                        // emit moved to the single early site at
                                        // the accept fall-through (~L876), so it
                                        // now fires once per miss packet across
                                        // every accept exit (forward,
                                        // local-delivery, install-refused). The
                                        // former per-install emit here would
                                        // double-log a successfully installed
                                        // ForwardCandidate flow once the early
                                        // site is in place.
                                    } else {
                                        // #1861: only reachable when
                                        // track_in_userspace == false (a true
                                        // install failure now drops above) —
                                        // no session anchors the NAT state, so
                                        // release any allocation. No-op for the
                                        // DNS fast-path (its guard requires no
                                        // NAT).
                                        persistent_inbound_acquired
                                            .rollback(worker_ctx.forwarding, now_ns);
                                        rollback_source_nat_allocation_for_worker(
                                            &worker_ctx.forwarding.iface_nat_allocators,
                                            &worker_ctx.forwarding.source_nat_rules,
                                            source_nat_release_key
                                                .as_ref()
                                                .unwrap_or(&flow.forward_key),
                                            decision.nat,
                                            false,
                                            now_ns,
                                            worker_id,
                                        );
                                        // #4381: also release any NAT64 pool port
                                        // when no session anchors it (self-gated
                                        // on `nat.nat64`).
                                        crate::nat64::rollback_nat64_allocation_for_worker(
                                            &worker_ctx.forwarding.nat64,
                                            &flow.forward_key,
                                            decision.nat,
                                            false,
                                            now_ns,
                                            worker_id,
                                        );
                                    }
                                    let _ = reverse_protocol; // used below for install
                                    let reverse_leak_incarnation =
                                        crate::afxdp::forwarding::leak_incarnation_for_resolution(
                                            worker_ctx.forwarding,
                                            reverse_key.dst_ip,
                                            reverse_context.install_table.as_deref(),
                                        );
                                    let reverse_metadata = SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false, ingress_zone: to_zone_id,
                                    egress_zone: from_zone_id,
                                    ingress_zone_check:
                                        crate::session::zone_vintage_check_for_id(
                                            &worker_ctx.forwarding.zone_id_to_name,
                                            to_zone_id,
                                        ),
                                    egress_zone_check:
                                        crate::session::zone_vintage_check_for_id(
                                            &worker_ctx.forwarding.zone_id_to_name,
                                            from_zone_id,
                                        ),
                                    // #4983: the reverse companion has NO ingress identity of its own —
                                    // the reply's ingress has not been OBSERVED yet, and routing may be
                                    // asymmetric, so there is nothing truthful to stamp. Note the forward
                                    // flow's egress IS available here (`decision.resolution.egress_ifindex`,
                                    // resolved above); it is simply the wrong datum, being a prediction of
                                    // where the reply will arrive rather than an observation of where it
                                    // did. Stamping either it or the forward frame's own ingress would put
                                    // a confident value on an unobserved binding. Left 0 = "no identity
                                    // carried"; the Go filter falls back to the zone approximation.
                                    ingress_ifindex: 0,
                                    ingress_vlan_id: 0,
                                    forward_ingress_vlan_id: (stamped_ifindex != 0)
                                        .then_some(stamped_vlan),
                                    owner_rg_id,
                                    fabric_ingress,
                                    is_reverse: true,
                                    nat64_reverse: nat64_info,
                                    // #2508: mirror the admitting policy's log
                                    // selection onto the reverse entry so the
                                    // close delta carries a consistent gate
                                    // regardless of which entry expires it.
                                    log_session_init: policy_result.log_session_init,
                                    log_session_close: policy_result.log_session_close,
                                    // #3056: mirror the admitting policy ID onto
                                    // the reverse companion so a row keyed on the
                                    // reverse tuple attributes the same policy.
                                    policy_id: policy_result.policy_id,
                                    // #3227: mirror the matched application term's
                                    // per-application inactivity (idle) timeout onto
                                    // the reverse entry so whichever entry the GC
                                    // expires uses the app's idle window.
                                    inactivity_timeout_ns:
                                        crate::session::app_inactivity_timeout_ns(
                                            policy_result.inactivity_timeout,
                                        ),
                                    // #3073: mirror the admitting rule's hit-counter
                                    // handle onto the reverse companion so reply
                                    // traffic of the flow counts against the same
                                    // policy as the forward direction. #3322:
                                    // mirror the reorder-stable bound handle too.
                                    policy_counter_idx: policy_result.policy_counter_idx,
                                    policy_counter: bound_policy_counter.clone(),
                                    nat_scope_ifindex, };
                                    // #1861 §5.2: the reverse install is gated on
                                    // forward_installed (was track_in_userspace —
                                    // a forward failure used to fall through and
                                    // still attempt the reverse, the latent
                                    // half-open-reverse hazard). At this point
                                    // track_in_userspace ⇒ forward_installed
                                    // (the residual arm above drops otherwise),
                                    // so this gate is explicit, not a behavior
                                    // fork.
                                    let reverse_installed = forward_installed
                                        && install_local_reverse
                                        && reverse_install_permit.is_some()
                                        && sessions
                                            .install_with_protocol_with_origin_and_source_nat_with_session_id(
                                                reverse_key.clone(),
                                                reverse_decision,
                                                reverse_metadata.clone(),
                                                SessionOrigin::ReverseFlow,
                                                now_ns,
                                                meta.protocol,
                                                meta.tcp_flags,
                                                // #18714: preserve forward SNAT provenance on
                                                // the local reverse companion (matching
                                                // `synthesized_synced_reverse_entry` and
                                                // `install_reverse_session_from_forward_match`).
                                                source_nat_static,
                                                forward_install_info
                                                    .expect("installed forward session info")
                                                    .session_id,
                                            );
                                    if forward_installed
                                        && install_local_reverse
                                        && !reverse_installed
                                    {
                                        // #1861 §5.2 residual (reverse half):
                                        // impossible after a passing can_admit
                                        // for needed_sessions == 2. Release
                                        // (#1855 contract): keep the committed
                                        // forward (the reply repair services
                                        // inbound), count, and suppress the
                                        // flow-cache entry so the partially-
                                        // installed flow is re-evaluated per
                                        // packet instead of being persisted.
                                        debug_assert!(
                                            false,
                                            "reverse install failed after can_admit preflight"
                                        );
                                        sessions.note_install_partial();
                                        flow_cache_install_failed = true;
                                    }
                                    if reverse_installed {
                                        if let Some(incarnation) = reverse_leak_incarnation {
                                                sessions.stamp_leak_incarnation(
                                                    &reverse_key,
                                                    incarnation,
                                                );
                                        }
                                        // #1789: count failed reverse-key
                                        // publishes (was `let _ =`; the
                                        // debug-only verify below re-reads
                                        // the map and cannot see the Err).
                                        // #9560 round 3: ENTRY-level, even though a
                                        // reverse entry derives exactly one row.
                                        // `install_with_protocol_with_origin` above
                                        // silently removed any same-key predecessor,
                                        // and a row-level publish claims the new row
                                        // without releasing the rows that predecessor
                                        // held — which is how a replaced reverse entry
                                        // left claims nothing would ever release.
                                        if publish_live_session_entry(
                                            binding.bpf_maps.session_map.handle(),
                                            &reverse_key,
                                            reverse_decision.nat,
                                            true,
                                        )
                                        .is_err()
                                        {
                                            binding
                                                .live
                                                .session_publish_errors
                                                .fetch_add(1, Ordering::Relaxed);
                                        }
                                        // Verify session keys and log creations (debug-only: BPF syscalls)
                                        if cfg!(feature = "debug-log") {
                                            if verify_session_key_in_bpf(
                                                binding.bpf_maps.session_map.fd,
                                                &reverse_key,
                                            ) {
                                                SESSION_PUBLISH_VERIFY_OK
                                                    .fetch_add(1, Ordering::Relaxed);
                                            } else {
                                                SESSION_PUBLISH_VERIFY_FAIL
                                                    .fetch_add(1, Ordering::Relaxed);
                                                debug_log!(
                                                    "SESS_VERIFY_FAIL: reverse key NOT found after publish! \
                                                             af={} proto={} {}:{} -> {}:{} (map_fd={})",
                                                    reverse_key.addr_family,
                                                    reverse_key.protocol,
                                                    reverse_key.src_ip,
                                                    reverse_key.src_port,
                                                    reverse_key.dst_ip,
                                                    reverse_key.dst_port,
                                                    binding.bpf_maps.session_map.fd,
                                                );
                                            }
                                            if !verify_session_key_in_bpf(
                                                binding.bpf_maps.session_map.fd,
                                                &flow.forward_key,
                                            ) {
                                                debug_log!(
                                                    "SESS_VERIFY_FAIL: forward key NOT found! \
                                                             af={} proto={} {}:{} -> {}:{}",
                                                    flow.forward_key.addr_family,
                                                    flow.forward_key.protocol,
                                                    flow.forward_key.src_ip,
                                                    flow.forward_key.src_port,
                                                    flow.forward_key.dst_ip,
                                                    flow.forward_key.dst_port,
                                                );
                                            }
                                            let logged = SESSION_CREATIONS_LOGGED
                                                .fetch_add(1, Ordering::Relaxed);
                                            if logged < 10 {
                                                debug_log!(
                                                    "SESS_CREATE[{}]: FWD af={} proto={} {}:{} -> {}:{} \
                                                             | REV af={} proto={} {}:{} -> {}:{} \
                                                             | NAT src={:?} dst={:?} \
                                                             | map_fd={} bpf_entries={}",
                                                    logged,
                                                    flow.forward_key.addr_family,
                                                    flow.forward_key.protocol,
                                                    flow.forward_key.src_ip,
                                                    flow.forward_key.src_port,
                                                    flow.forward_key.dst_ip,
                                                    flow.forward_key.dst_port,
                                                    reverse_key.addr_family,
                                                    reverse_key.protocol,
                                                    reverse_key.src_ip,
                                                    reverse_key.src_port,
                                                    reverse_key.dst_ip,
                                                    reverse_key.dst_port,
                                                    decision.nat.rewrite_src,
                                                    decision.nat.rewrite_dst,
                                                    binding.bpf_maps.session_map.fd,
                                                    count_bpf_session_entries(
                                                        binding.bpf_maps.session_map.fd
                                                    ),
                                                );
                                                dump_bpf_session_entries(
                                                    binding.bpf_maps.session_map.fd,
                                                    20,
                                                );
                                            }
                                        }
                                        created += 1;
                                        let reverse_session_id =
                                            sessions.session_id_for(&reverse_key);
                                        let (
                                            rev_created_ns,
                                            rev_last_activity_ns,
                                            rev_first_held_ns,
                                            rev_expires_after_ns,
                                            rev_seen_rg_epoch,
                                            rev_materialized_workers,
                                        ) = sessions.synced_lifecycle_for(&reverse_key);
                                        let reverse_entry = SyncedSessionEntry {
                                            sibling_last_seen_ns: 0,
                                            last_served_ns: 0,
                                            created_ns: rev_created_ns,
                                            last_activity_ns: rev_last_activity_ns,
                                            first_held_ns: rev_first_held_ns,
                                            expires_after_ns: rev_expires_after_ns,
                                            seen_rg_epoch: rev_seen_rg_epoch,
                                            materialized_workers: rev_materialized_workers,
                                            key: reverse_key,
                                            decision: reverse_decision,
                                            metadata: reverse_metadata,
                                            leak_incarnation: reverse_leak_incarnation
                                                .unwrap_or(0),
                                            origin: SessionOrigin::ReverseFlow,
                                            protocol: meta.protocol,
                                            tcp_flags: meta.tcp_flags,
                                            // Local reverse-flow learn (#2170): no peer gen.
                                            generation: 0,
                                            // #18718: publish the reverse row
                                            // with the forward's full stable
                                            // session ID, including its worker
                                            // namespace, so a same-tuple
                                            // replacement cannot match an old
                                            // reverse incarnation.
                                            session_id: reverse_session_id,
                                            tcp_close_class: 0,
                                            tcp_handshake_state: forward_install_info
                                                .expect("installed forward session info")
                                                .handshake_state_wire,
                                            rev_packets: sessions.rev_packets_for(&flow.forward_key),
                                            fwd_packets: 0,
                                            pptp_call_ids: 0,
                                            persistent_lease_hold: None,
                                            // #18714: publish forward SNAT provenance on the
                                            // shared reverse row so sibling workers never see
                                            // `source_nat_static: None` during revalidation.
                                            source_nat_static,
                                        };
                                        publish_shared_session(
                                            worker_ctx.shared_sessions,
                                            worker_ctx.shared_nat_sessions,
                                            worker_ctx.shared_forward_wire_sessions,
                                            &worker_ctx.shared_owner_rg_indexes,
                                            &reverse_entry,
                                        );
                                        // #18792 Phase 2: no eager sibling `UpsertSynced`
                                        // fan-out for locally-originated reverse installs.
                                    }
                                    if created > 0 {
                                        telemetry.counters.session_creates += created;
                                        dbg_count!(telemetry.dbg.session_create += created);
                                    }
                                    // #19583: run L7 DPI on session-miss Packet 1
                                    // (UDP QUIC Initial / DNS / WireGuard / NTP)
                                    // and suppress flow-cache seeding whenever
                                    // classification is still Pending.
                                    if worker_ctx.forwarding.has_dpi && forward_installed {
                                        if policy_result.pending_appid {
                                            sessions.mark_dpi_pending_appid(&flow.forward_key);
                                        }
                                        let miss_sid = forward_install_info
                                            .expect("installed forward session info")
                                            .session_id;
                                        let miss_meta = sessions
                                            .entry_with_origin(&flow.forward_key)
                                            .map(|(_, md, _)| md);
                                        if let Some(miss_meta) = miss_meta {
                                            let dpi_disp = dpi_hook::inspect_session_packet_dpi(
                                                sessions,
                                                worker_ctx.forwarding,
                                                worker_ctx.dynamic_neighbors,
                                                worker_ctx.ha_state,
                                                conntrack_v4_fd,
                                                conntrack_v6_fd,
                                                &flow.forward_key,
                                                flow,
                                                decision,
                                                &miss_meta,
                                                miss_sid,
                                                packet_frame,
                                                meta,
                                                now_ns,
                                                now_secs,
                                                policy_result.pending_appid,
                                            );
                                            match dpi_disp {
                                                dpi_hook::DpiHookDisposition::Continue {
                                                    cos_queue_id,
                                                    dscp_rewrite,
                                                } => {
                                                    dpi_cos_override = (cos_queue_id, dscp_rewrite);
                                                    if cos_queue_id.is_some()
                                                        || dscp_rewrite.is_some()
                                                    {
                                                        flow_cache_install_failed = true;
                                                    }
                                                }
                                                dpi_hook::DpiHookDisposition::Pending => {
                                                    flow_cache_install_failed = true;
                                                }
                                                dpi_hook::DpiHookDisposition::Steer {
                                                    cos_queue_id,
                                                    dscp_rewrite,
                                                    pbr_override,
                                                } => {
                                                    dpi_cos_override = (cos_queue_id, dscp_rewrite);
                                                    if let Some((new_res, tbl_domain, tbl_check)) =
                                                        pbr_override
                                                    {
                                                        sessions.update_decision_for_dpi_pbr(
                                                            &flow.forward_key,
                                                            new_res,
                                                            tbl_domain,
                                                            tbl_check,
                                                        );
                                                        decision.resolution = new_res;
                                                        decision.install_table_domain = tbl_domain;
                                                        decision.install_table_check = tbl_check;
                                                    }
                                                    flow_cache_install_failed = true;
                                                }
                                                dpi_hook::DpiHookDisposition::Deny {
                                                    policy_id,
                                                    app_id,
                                                }
                                                | dpi_hook::DpiHookDisposition::Reject {
                                                    policy_id,
                                                    app_id,
                                                } => {
                                                    let action = if matches!(
                                                        dpi_disp,
                                                        dpi_hook::DpiHookDisposition::Reject { .. }
                                                    ) {
                                                        PolicyAction::Reject
                                                    } else {
                                                        PolicyAction::Deny
                                                    };
                                                    deny_reply_and_emit(
                                                        &mut binding.tx_pipeline,
                                                        worker_ctx.forwarding,
                                                        worker_ctx.event_stream,
                                                        binding.ifindex,
                                                        packet_frame,
                                                        meta,
                                                        flow,
                                                        telemetry.counters,
                                                        &decision.nat,
                                                        from_zone_id,
                                                        to_zone_id,
                                                        owner_rg_id,
                                                        policy_id,
                                                        action,
                                                        app_id,
                                                        now_ns,
                                                    );
                                                    telemetry.counters.cold().policy_denied_packets +=
                                                        1;
                                                    sessions.dpi.remove_session(miss_sid);
                                                    delete_terminal_filtered_session(
                                                        sessions,
                                                        binding.bpf_maps.session_map.handle(),
                                                        crate::afxdp::session_glue::SharedSessionRefs {
                                                            sessions: worker_ctx.shared_sessions,
                                                            nat_sessions: worker_ctx
                                                                .shared_nat_sessions,
                                                            forward_wire_sessions: worker_ctx
                                                                .shared_forward_wire_sessions,
                                                            owner_rg_indexes: &worker_ctx
                                                                .shared_owner_rg_indexes,
                                                            peer_worker_commands: worker_ctx
                                                                .peer_worker_commands,
                                                            worker_commands_by_id: worker_ctx
                                                                .worker_commands_by_id,
                                                            conntrack:
                                                                crate::afxdp::session_glue::ConntrackFds {
                                                                    v4: conntrack_v4_fd,
                                                                    v6: conntrack_v6_fd,
                                                                },
                                                            tick: crate::afxdp::session_glue::Tick::from_ns(
                                                                now_ns,
                                                            ),
                                                        },
                                                        worker_ctx.forwarding,
                                                        &flow.forward_key,
                                                        decision,
                                                        &miss_meta,
                                                        SessionOrigin::ForwardFlow,
                                                        worker_id,
                                                    );
                                                    collect_revoked_flow_cache_keys(
                                                        &flow.forward_key,
                                                        &flow.forward_key,
                                                        decision.nat,
                                                        &mut binding
                                                            .scratch
                                                            .scratch_filter_revoked_keys,
                                                    );
                                                    dbg_count!(telemetry.dbg.policy_deny += 1);
                                                    binding.scratch.scratch_recycle.push(desc.addr);
                                                    continue;
                                                }
                                            }
                                        }
                                    }
                                }
                            } else {
                                // #2089/#11304/#3615: enqueue an explicit reject
                                // reply FIRST, then emit the truthful policy-deny
                                // RT_FLOW. `then reject` replies; plain `deny`
                                // always silently drops. Zone `tcp-rst` is handled
                                // only at the transit session-miss strict-SYN gate.
                                // A suppressed reject is logged as DENY, never REJECT.
                                // (#3615). `decision.nat` carries the inbound dst
                                // translation (#2345/#3058); the AppID is
                                // resolved from the POST-translation dst port
                                // (#2520/#3058) so a DNAT'd deny logs the inside
                                // app, not UNKNOWN(pre-NAT port).
                                // #19299: transit policy deny/reject occurs
                                // before any persistent inbound hold is
                                // acquired; discard the read-only lookup key.
                                let _ = persistent_inbound_lease_key.take();
                                let policy_app_id = resolve_policy_deny_app_id(
                                    &worker_ctx.forwarding.app_catalog,
                                    flow,
                                    policy_dst_port,
                                );
                                deny_reply_and_emit(
                                    &mut binding.tx_pipeline,
                                    worker_ctx.forwarding,
                                    worker_ctx.event_stream,
                                    binding.ifindex,
                                    packet_frame,
                                    meta,
                                    flow,
                                    telemetry.counters,
                                    &decision.nat,
                                    from_zone_id,
                                    to_zone_id,
                                    owner_rg_id,
                                    policy_result.policy_id,
                                    policy_result.action,
                                    policy_app_id,
                                    now_ns,
                                );
                                dbg_count!(telemetry.dbg.policy_deny += 1);
                                #[cfg(feature = "debug-log")]
                                if policy_deny_debug_log_allowed(telemetry.dbg.policy_deny) {
                                    debug_log!(
                                        "DBG POLICY_DENY[{}]: {}:{} -> {}:{} proto={} zone={}->{}  ingress_if={} egress_if={}",
                                        telemetry.dbg.policy_deny,
                                        flow.src_ip,
                                        flow.forward_key.src_port,
                                        flow.dst_ip,
                                        flow.forward_key.dst_port,
                                        meta.protocol,
                                        from_zone,
                                        to_zone,
                                        meta.ingress_ifindex,
                                        resolution.egress_ifindex,
                                    );
                                }
                                // #3615: the deny/reject reply was enqueued by
                                // `deny_reply_and_emit` above (before the event
                                // emit) so the RT_FLOW action reflects the actual
                                // reply outcome.
                                decision.resolution.disposition =
                                    ForwardingDisposition::PolicyDenied;
                                stage_flow_cache_deny_seed(
                                    &mut binding.flow.flow_cache,
                                    Some(flow),
                                    meta,
                                    validation,
                                    decision,
                                    owner_rg_id,
                                    from_zone_id,
                                    to_zone_id,
                                    policy_result.policy_counter_idx,
                                    worker_ctx
                                        .forwarding
                                        .policy
                                        .hit_counter_by_idx(policy_result.policy_counter_idx)
                                        .cloned(),
                                    Some(CachedPolicyDeny {
                                        action: policy_result.action,
                                        policy_id: policy_result.policy_id,
                                        application_id: policy_app_id,
                                        reply_allowed: true,
                                    }),
                                    crate::afxdp::frame::term_match_extra_from_frame(
                                        packet_frame,
                                        meta,
                                    )
                                    .to_static(),
                                    ingress_zone_override,
                                    now_ns,
                                    now_secs,
                                    worker_ctx,
                                );
                            }
                        } else if matches!(
                            decision.resolution.disposition,
                            ForwardingDisposition::HAInactive
                                | ForwardingDisposition::ClusterTerminalHAInactive
                        ) && !fabric_link_ingress
                        {
                            // #15742: capture seed eligibility BEFORE this arm
                            // rewrites the disposition to FabricRedirect; the
                            // seed install runs after the redirect below.
                            let seed_pre_disposition = decision.resolution.disposition;
                            // #15742h: a cluster-terminal resolution zeroes
                            // its egress, so owner/zone attribution must read
                            // the would-be egress stamped on source_ifindex
                            // (mirrors the tail safety net). Reading the
                            // zeroed egress yielded RG 0 and egress-zone 0,
                            // so the punt seed was never minted live and the
                            // peer's return hit wan->lan default-deny.
                            let terminal_source = if seed_pre_disposition
                                == ForwardingDisposition::ClusterTerminalHAInactive
                            {
                                decision.resolution.source_ifindex
                            } else {
                                0
                            };
                            let owner_rg_id = if let Some(peer_rg) =
                                miss_wg_selected_peer_inactive_rg
                            {
                                peer_rg
                            } else if terminal_source > 0 {
                                owner_rg_for_flow(worker_ctx.forwarding, terminal_source)
                            } else {
                                    owner_rg_for_resolution(
                                        worker_ctx.forwarding,
                                        decision.resolution,
                                    )
                            };
                            if owner_rg_id > 0 {
                                flow_cache_owner_rg_id = owner_rg_id;
                            }
                            let seed_to_zone_id =
                                if terminal_source > 0 && route_to_zone_id == 0 {
                                    worker_ctx.forwarding.egress_zone_id(terminal_source)
                                } else {
                                    route_to_zone_id
                                };
                            // New flow to inactive RG: fabric-redirect to the peer
                            // that owns the egress RG.  Use from_zone_arc directly
                            // (always in scope) rather than going through the debug
                            // struct which may not have been populated.
                            // #919/#922: ID-keyed redirect — no name lookup.
                            if let Some(redirect) = resolve_fabric_redirect_for_ingress_identity(
                                worker_ctx.forwarding,
                                Some(route_from_zone_id),
                                fabric_nat_scope_ifindex_for_redirect,
                            ) {
                                // #12865: capture the adjudicated egress zone
                                // before the redirect replaces the egress
                                // ifindex with the fabric transport parent.
                                if admission_to_zone == 0 {
                                    admission_to_zone = worker_ctx
                                        .forwarding
                                        .egress_zone_id(decision.resolution.egress_ifindex);
                                }
                                // #19236: carry the pre-redirect peer-owned
                                // egress MTU budget onto the FabricRedirect so
                                // Node A emits PMTUD against the real egress
                                // rather than forwarding oversize frames across
                                // the fabric to a peer that suppresses PTBs.
                                decision.resolution = stamp_fabric_redirect_peer_mtu(
                                    redirect,
                                    worker_ctx.forwarding,
                                    decision.resolution,
                                    Some(effective_resolution_target),
                                    Some(worker_ctx.dynamic_neighbors),
                                    nat64_match.is_some(),
                                );
                            }
                            // #15742: split-RG cluster-terminal flows reach
                            // this arm (not the seed else-if below, which the
                            // else-if chain would skip after conversion).
                            // Install the punt seed judged on the
                            // pre-redirect disposition.
                            // #18174: never for a packet whose TTL / hop limit
                            // expires here — the poll tail answers it with a
                            // local Time Exceeded instead of redirecting it, so
                            // a seed would only leave a session row (a punt seed
                            // emits no HA delta) for a flow that never left this
                            // node, the
                            // FabricRedirect twin of the #14643 rollback the
                            // ForwardCandidate miss path performs.
                            if should_seed_fabric_punt(
                                seed_pre_disposition,
                                packet_fabric_ingress,
                                decision.nat,
                            ) && !matches!(packet_ttl_would_expire(packet_frame, meta), Some(true))
                            {
                                let seed_owner_rg = owner_rg_id;
                                if let Some(seed_metadata) = fabric_punt_seed_metadata(
                                    worker_ctx.forwarding,
                                    route_from_zone_id,
                                    seed_to_zone_id,
                                    seed_owner_rg,
                                    meta.ingress_ifindex,
                                    meta.ingress_vlan_id,
                                    flow.src_ip,
                                    flow.dst_ip,
                                    flow.forward_key.protocol,
                                    flow.forward_key.src_port,
                                    flow.forward_key.dst_port,
                                    policy_packet_icmp(packet_frame, meta),
                                    now_ns,
                                ) && (owned_packet_frame.is_some() || !l2_group_unicast_ip)
                                {
                                        let reuse_fits =
                                            if let Some(reuse_key) = owner_syn_reuse_key.as_ref() {
                                                sessions.can_admit_after_closing_tcp_pair_for_syn(
                                                    1,
                                                    reuse_key,
                                                    meta.tcp_flags,
                                                )
                                            } else {
                                                sessions.can_admit(1)
                                            };
                                        let (admission_allowed, pressure_shed_sessions) =
                                            if reuse_fits {
                                                (true, crate::session::PressureShedSessions::new())
                                            } else {
                                                sessions.can_admit_new_flow(
                                                    1,
                                                    meta.protocol,
                                                    meta.tcp_flags,
                                                )
                                            };
                                        let shed_teardown_allowed = if pressure_shed_sessions
                                            .is_empty()
                                        {
                                            true
                                        } else {
                                            let session_map = binding.bpf_maps.session_map.handle();
                                            let current_ifindex = binding.ifindex;
                                            let flow_cache = &mut binding.flow.flow_cache;
                                            session_admission::teardown_pressure_shed_victims(
                                                sessions,
                                                pressure_shed_sessions,
                                                session_admission::ShedTeardownCtx {
                                                    forwarding: worker_ctx.forwarding,
                                                    session_map,
                                                    conntrack_v4_fd,
                                                    conntrack_v6_fd,
                                                    worker_id,
                                                    peer_worker_commands: worker_ctx
                                                        .peer_worker_commands,
                                                    worker_commands_by_id: worker_ctx
                                                        .worker_commands_by_id,
                                                    shared_sessions: worker_ctx.shared_sessions,
                                                    shared_nat_sessions: worker_ctx
                                                        .shared_nat_sessions,
                                                    shared_forward_wire_sessions: worker_ctx
                                                        .shared_forward_wire_sessions,
                                                    shared_owner_rg_indexes: worker_ctx
                                                        .shared_owner_rg_indexes,
                                                    now_ns,
                                                },
                                                &mut |key| {
                                                    flow_cache
                                                        .invalidate_slot(key, current_ifindex);
                                                    for other in
                                                        left.iter_mut().chain(right.iter_mut())
                                                    {
                                                        other
                                                            .flow
                                                            .flow_cache
                                                            .invalidate_slot(key, other.ifindex);
                                                    }
                                                },
                                            )
                                        };
                                        if admission_allowed && shed_teardown_allowed {
                                            if owner_syn_reuse {
                                                crate::afxdp::shared_ops::evict_owner_closing_tcp_pair_for_syn(
                                                    sessions,
                                                    worker_ctx.shared_sessions,
                                                    worker_ctx.shared_nat_sessions,
                                                    worker_ctx.shared_forward_wire_sessions,
                                                    &worker_ctx.shared_owner_rg_indexes,
                                                    worker_ctx.forwarding,
                                                    now_ns,
                                                    owner_syn_reuse_key
                                                        .as_ref()
                                                        .expect(
                                                            "owner SYN reuse has a closing candidate",
                                                        ),
                                                    meta.tcp_flags,
                                                );
                                            }
                                            if install_helper_local_session_on_miss(
                                                sessions,
                                                binding.bpf_maps.session_map.handle(),
                                                worker_ctx.shared_sessions,
                                                worker_ctx.shared_nat_sessions,
                                                worker_ctx.shared_forward_wire_sessions,
                                                &worker_ctx.shared_owner_rg_indexes,
                                                &flow.forward_key,
                                                decision,
                                                seed_metadata,
                                                SessionOrigin::FabricPuntSeed,
                                                now_ns,
                                                meta.protocol,
                                                meta.tcp_flags,
                                                worker_ctx.forwarding.has_routing_domains,
                                                worker_ctx.forwarding.has_multiple_zones,
                                            ) {
                                                crate::afxdp::session_glue::seed_forward_tcp_epilogue(
                                                    sessions,
                                                    &flow.forward_key,
                                                    packet_frame,
                                                    tcp_payload_len(packet_frame, meta),
                                                    meta.tcp_flags,
                                                );
                                                if let Some(hold) = acquire_persistent_inbound_hold(
                                                    worker_ctx.forwarding,
                                                    persistent_inbound_lease_key.take(),
                                                    decision.nat,
                                                    now_ns,
                                                ) {
                                                    sessions.set_persistent_lease_hold(
                                                        &flow.forward_key,
                                                        Some(hold),
                                                    );
                                                }
                                            }
                                        } else {
                                            sessions.note_admission_refused();
                                        }
                                    }
                            }
                        } else if should_seed_fabric_punt(
                            decision.resolution.disposition,
                            packet_fabric_ingress,
                            decision.nat,
                        ) && !matches!(packet_ttl_would_expire(packet_frame, meta), Some(true))
                        {
                            // #7770: PUNT SEED. This flow is about to cross the
                            // fabric because the peer owns its egress RG, and it
                            // is leaving here UNADJUDICATED — the session-miss
                            // policy + install block above runs only for
                            // `ForwardCandidate`. That is what costs the first
                            // packet of every new flow during a sustained RG
                            // split: the peer's REPLY comes back over the fabric
                            // in ~1-3 ms, we still have no session for the flow
                            // (its HA sync lands ~200 ms later), and `wan -> lan`
                            // has no permit BY DESIGN, so the reply hits the
                            // default deny. See `fabric_punt_seed_metadata` for
                            // the full chain and for why the authorisation has to
                            // live here rather than in the fabric stamp.
                            //
                            // Adjudicate the flow's REAL zone pair —
                            // `route_from_zone_id` / `route_to_zone_id` were
                            // resolved before the redirect, so the to-zone
                            // remains the true egress zone, not the fabric parent's.
                            //
                            // THIS SEED HELPER NEVER CHANGES THE CURRENT PACKET'S
                            // DISPOSITION. A deny, an unresolvable zone pair, or
                            // a full session table leaves `decision` unchanged
                            // and the punt proceeds as before, with the peer
                            // adjudicating it as it does today. The only
                            // behavior it changes is that the RETURN of a flow
                            // THIS node ingressed and THIS node's policy
                            // permitted is now admitted by a session instead of
                            // denied.
                            //
                            // Separately, #12179 charges permitted seeds against
                            // session quotas. The earlier new-flow check can drop
                            // a punted flow before this arm when its source quota
                            // is full (`default-session-limit-src` for the 4096/
                            // worker default or global override, or
                            // `session-limit-src` for a configured screen limit,
                            // unless opted out via `unlimited`), or an enabled
                            // destination quota is full (`session-limit-dst`).
                            // Those quota drops are separate from this helper's
                            // disposition handling.
                            //
                            // The three conditions of `should_seed_fabric_punt`
                            // — and in particular why the non-fabric-ingress one
                            // is the security property of this change rather than
                            // a defensive nicety — are documented on that
                            // function, which is a function precisely so they can
                            // be driven directly.
                                let owner_rg_id = miss_wg_selected_peer_inactive_rg
                                    .unwrap_or_else(|| {
                                        owner_rg_for_resolution(
                                            worker_ctx.forwarding,
                                            decision.resolution,
                                        )
                                    });
                                if owner_rg_id > 0 {
                                    flow_cache_owner_rg_id = owner_rg_id;
                                }
                            if let Some(seed_metadata) = fabric_punt_seed_metadata(
                                worker_ctx.forwarding,
                                route_from_zone_id,
                                route_to_zone_id,
                                owner_rg_id,
                                // The non-fabric gate above makes the frame's own
                                // ingress identity the TRUE one, so it is read
                                // straight off the meta rather than through the
                                // #7096 stamped-identity dance the fabric-ingress
                                // case needs.
                                meta.ingress_ifindex,
                                meta.ingress_vlan_id,
                                flow.src_ip,
                                flow.dst_ip,
                                flow.forward_key.protocol,
                                flow.forward_key.src_port,
                                flow.forward_key.dst_port,
                                policy_packet_icmp(packet_frame, meta),
                                now_ns,
                            ) {
                                // `fabric_punt_seed_metadata` has already
                                // adjudicated policy. Do not create a local
                                // session for a non-host native delivery; the
                                // common post-HA gate below recycles it.
                                if owned_packet_frame.is_some() || !l2_group_unicast_ip {
                                    let reuse_fits =
                                        if let Some(reuse_key) = owner_syn_reuse_key.as_ref() {
                                            sessions.can_admit_after_closing_tcp_pair_for_syn(
                                                1,
                                                reuse_key,
                                                meta.tcp_flags,
                                            )
                                        } else {
                                            sessions.can_admit(1)
                                        };
                                        let (admission_allowed, pressure_shed_sessions) =
                                            if reuse_fits {
                                        (true, crate::session::PressureShedSessions::new())
                                    } else {
                                        sessions.can_admit_new_flow(
                                            1,
                                            meta.protocol,
                                            meta.tcp_flags,
                                        )
                                    };
                                        let shed_teardown_allowed = if pressure_shed_sessions
                                            .is_empty()
                                        {
                                            true
                                        } else {
                                            let session_map = binding.bpf_maps.session_map.handle();
                                            let current_ifindex = binding.ifindex;
                                            let flow_cache = &mut binding.flow.flow_cache;
                                            session_admission::teardown_pressure_shed_victims(
                                                sessions,
                                                pressure_shed_sessions,
                                                session_admission::ShedTeardownCtx {
                                                    forwarding: worker_ctx.forwarding,
                                                    session_map,
                                                    conntrack_v4_fd,
                                                    conntrack_v6_fd,
                                                    worker_id,
                                                    peer_worker_commands: worker_ctx
                                                        .peer_worker_commands,
                                                    worker_commands_by_id: worker_ctx
                                                        .worker_commands_by_id,
                                                    shared_sessions: worker_ctx.shared_sessions,
                                                    shared_nat_sessions: worker_ctx
                                                        .shared_nat_sessions,
                                                    shared_forward_wire_sessions: worker_ctx
                                                        .shared_forward_wire_sessions,
                                                    shared_owner_rg_indexes: worker_ctx
                                                        .shared_owner_rg_indexes,
                                                    now_ns,
                                                },
                                                &mut |key| {
                                                    flow_cache
                                                        .invalidate_slot(key, current_ifindex);
                                                    for other in
                                                        left.iter_mut().chain(right.iter_mut())
                                                    {
                                                        other
                                                            .flow
                                                            .flow_cache
                                                            .invalidate_slot(key, other.ifindex);
                                                    }
                                                },
                                            )
                                        };
                                    if admission_allowed && shed_teardown_allowed {
                                        if owner_syn_reuse {
                                            crate::afxdp::shared_ops::evict_owner_closing_tcp_pair_for_syn(
                                                sessions,
                                                worker_ctx.shared_sessions,
                                                worker_ctx.shared_nat_sessions,
                                                worker_ctx.shared_forward_wire_sessions,
                                                &worker_ctx.shared_owner_rg_indexes,
                                                worker_ctx.forwarding,
                                                now_ns,
                                                owner_syn_reuse_key
                                                    .as_ref()
                                                    .expect("owner SYN reuse has a closing candidate"),
                                                meta.tcp_flags,
                                            );
                                        }
                                        if install_helper_local_session_on_miss(
                                            sessions,
                                            binding.bpf_maps.session_map.handle(),
                                            worker_ctx.shared_sessions,
                                            worker_ctx.shared_nat_sessions,
                                            worker_ctx.shared_forward_wire_sessions,
                                            &worker_ctx.shared_owner_rg_indexes,
                                            &flow.forward_key,
                                            decision,
                                            seed_metadata,
                                            SessionOrigin::FabricPuntSeed,
                                            now_ns,
                                            meta.protocol,
                                            meta.tcp_flags,
                                            worker_ctx.forwarding.has_routing_domains,
                                            worker_ctx.forwarding.has_multiple_zones,
                                        ) {
                                            crate::afxdp::session_glue::seed_forward_tcp_epilogue(
                                                sessions,
                                                &flow.forward_key,
                                                packet_frame,
                                                tcp_payload_len(packet_frame, meta),
                                                meta.tcp_flags,
                                            );
                                            // #15111: punt seed anchors the inbound hold.
                                            if let Some(hold) = acquire_persistent_inbound_hold(
                                                worker_ctx.forwarding,
                                                persistent_inbound_lease_key.take(),
                                                decision.nat,
                                                now_ns,
                                            ) {
                                                sessions.set_persistent_lease_hold(
                                                    &flow.forward_key,
                                                    Some(hold),
                                                );
                                            }
                                        }
                                    } else {
                                        sessions.note_admission_refused();
                                    }
                                }
                            }
                        }
                        decision
                        }
                    }
                } else if let Some((hit, sessionless_local_passthrough)) = packet_frame
                    .get(verified_l3_or_stamp(packet_frame, meta.l3_offset, meta.addr_family)..)
                    .and_then(|l3| {
                        // #2562: NAT64 forward non-first fragment fast path. A
                        // NAT64 association (installed by the FIRST fragment on
                        // the cold path above) lets that fragment inherit the
                        // first fragment's permitted verdict, egress resolution,
                        // AND NAT64 translation so the datagram reassembles at the
                        // receiver instead of dropping fail-closed (#4617). An
                        // unassociated NAT64 fragment falls through to normal
                        // flowless L3 enforcement and drops fail-closed. The
                        // generic same-family/plain consult below also handles
                        // non-first NAT and plain fragments; only non-first
                        // fragment keys reach either cache lookup.
                        // #5798: consult under THIS fragment's OWN ingress
                        // authority. A fragment from a different security domain
                        // that merely reproduces (src, dst, ident) now builds a
                        // DIFFERENT key, misses, and falls through to the full
                        // enforcement arm below under its real identity — instead
                        // of inheriting the first domain's permit + egress + NAT.
                        // Here `ingress_zone_override` is still the RAW stamp (the
                        // RG-gated shadow is bound later, in the miss arm), which
                        // is the same value the install captured.
                        let frag_authority = frag_ingress_authority_with_nat_scope(
                            worker_ctx.forwarding,
                            meta,
                            ingress_zone_override.or(ambiguous_zone),
                            ingress_nat_scope_ifindex.or(ambiguous_scope_ifindex),
                        );
                        nat64_consult_forward_fragment_assoc(
                            worker_ctx.forwarding,
                            l3,
                            meta.addr_family as i32,
                            frag_authority,
                            now_ns,
                            |session_key, session_id| {
                                (sessions.session_id_for(session_key) == session_id
                                    && sessions.has_session_hit_at(session_key, now_ns))
                                    || worker_ctx.shared_sessions.with_entry(session_key, |entry| {
                                        entry.is_some_and(|entry| entry.session_id == session_id)
                                    })
                            },
                            worker_ctx.ha_state,
                            now_secs,
                        )
                        .map(|(decision, reverse)| {
                            session_nat64_reverse = reverse;
                            (decision, false)
                        })
                        // #5689/#11412: fall back to the same-family NAT / NPTv6
                        // OR plain-forward fragment association. NAT fragments
                        // inherit their address-only rewrite, while a plain
                        // fragment's exact-default decision preserves the
                        // first-fragment forwarding verdict. NAT64 is tried first;
                        // each datagram installs one association and only one
                        // helper can return a decision.
                        .or_else(|| {
                            same_family_or_plain_consult_forward_fragment_assoc(
                                worker_ctx.forwarding,
                                l3,
                                meta.addr_family as i32,
                                frag_authority,
                                now_ns,
                                |session_key, session_id| {
                                    (sessions.session_id_for(session_key) == session_id
                                        && sessions.has_session_hit_at(session_key, now_ns))
                                        || worker_ctx.shared_sessions.with_entry(
                                            session_key,
                                            |entry| {
                                                entry.is_some_and(|entry| {
                                                    entry.session_id == session_id
                                                })
                                            },
                                        )
                                },
                                worker_ctx.ha_state,
                                now_secs,
                            )
                        })
                    })
                {
                    fragment_association_hit = true;
                    // #5798 (required-fix #4): an association HIT may inherit the
                    // first fragment's STATEFUL zone-policy permit + NAT
                    // translation + egress route — but it must NOT inherit
                    // per-packet INTERFACE INPUT FILTER semantics. The input
                    // filter is evaluated per packet, and a non-first fragment
                    // carries its own L3 identity, so a `from is-fragment then
                    // discard` (or address / protocol) term must still catch it.
                    //
                    // Before this gate the filter ran ONLY in the miss `else`
                    // branch below, so even a correctly-authority-scoped
                    // SAME-domain hit skipped it entirely — the authority key
                    // alone does NOT close this half of the defect.
                    //
                    // Evaluated with the SAME inputs, in the same shape, as the
                    // miss branch's copy below (frame-derived `extra` carrying
                    // is_fragment + l4_present=false, the RAW pre-RG-gate
                    // `ingress_zone_override` that site also uses) so hit and
                    // miss cannot diverge on what the filter sees. Screen /
                    // IPsec are NOT repeated here: `stage_screen_check` already
                    // runs earlier in this loop for every packet, hit or miss.
                    let hit_l3_ctx =
                        crate::afxdp::frame::l3_enforcement_flow_from_frame(packet_frame, meta);
                    if let Some(l3_flow) = hit_l3_ctx.as_ref() {
                        // #9894 (GPT-2): this evaluation runs on an L3-only
                        // enforcement context whose ports are 0-substituted by
                        // construction (#3291) — mark them unknown so
                        // port-constrained terms fail closed instead of
                        // matching the synthetic value.
                        let input_eval = if tunnel_outer_filter_accepted {
                            // The gate already performed the counted and logged
                            // underlay evaluation; do not replay its effects.
                            NonPbrInputFilterEval {
                                action: crate::filter::FilterAction::Accept,
                                cached_log: None,
                                policer_drop: false,
                            }
                        } else {
                            let mut extra = crate::afxdp::frame::term_match_extra_from_frame(
                                packet_frame,
                                meta,
                            );
                            extra.ports_unknown = true;
                            // #14317: a fragment-association hit whose stored
                            // decision is LocalDelivery reinjects to the host
                            // and never takes a TX-selection leg, so meter
                            // inline here; a transit hit keeps deferring to
                            // that leg exactly once. The disposition lives on
                            // the association decision (`hit`), resolved below.
                            let hit_meter = if hit.resolution.disposition
                                == ForwardingDisposition::LocalDelivery
                            {
                                crate::filter::InputPolicerMeter::Inline
                            } else {
                                crate::filter::InputPolicerMeter::DeferToTxSelection
                            };
                            evaluate_non_pbr_input_filter(
                                worker_ctx.forwarding,
                                extra,
                                Some(l3_flow),
                                meta,
                                ingress_zone_override,
                                // #2620 counter ownership: the routing evaluator
                                // below owns the Accept/defer exit count.
                                true,
                                hit_meter,
                                now_ns,
                            )
                        };
                        if let Some(cached_log) = input_eval.cached_log {
                            emit_input_filter_log_match(
                                worker_ctx.forwarding,
                                worker_ctx.event_stream,
                                l3_flow,
                                meta,
                                cached_log,
                                FilterLogSource::Input,
                                // A flowless deny is always a SILENT drop (no L4
                                // to synthesize a reject from), so a `then reject`
                                // term logs the truthful DENY — same contract as
                                // the miss branch (#3615).
                                false,
                                now_ns,
                            );
                        }
                        if input_eval.action != crate::filter::FilterAction::Accept
                            || input_eval.policer_drop
                        {
                            binding.scratch.scratch_recycle.push(desc.addr);
                            continue;
                        }
                        // #6835: and the PBR half of the same filter. A matching
                        // term with a non-empty `routing-instance` makes
                        // `evaluate_non_pbr_input_filter` return
                        // `FilterResult::default()` — BEFORE recording its
                        // counter and BEFORE applying its action — and that
                        // default action is `Accept`. So a configured
                        // `from { is-fragment; } then { routing-instance scrub;
                        // discard; count X; }` was silently ACCEPTED on an
                        // association hit, and `X` stayed at zero: a reachable
                        // configured drop guard that could not fire, and no
                        // counter to notice it by. The PBR verdict lives in the
                        // routing-instance evaluator, which only
                        // `ingress_route_table_override` runs.
                        //
                        // Same call shape as the miss arm below, including the
                        // sink-less flowless contract: a non-first fragment has
                        // no L4 header to reflect, so `reject` degrades to the
                        // same silent drop as `discard`.
                        let route_override = match tunnel_outer_pbr_route_override.take() {
                            Some(route_override) => route_override,
                            None if tunnel_outer_filter_accepted => {
                                crate::afxdp::forwarding::ingress_route_table_override_uncounted(
                                    worker_ctx.forwarding,
                                    packet_frame,
                                    meta,
                                    l3_flow,
                                    ingress_zone_override,
                                    now_ns,
                                    None,
                                )
                            }
                            None => ingress_route_table_override(
                                worker_ctx.forwarding,
                                packet_frame,
                                meta,
                                l3_flow,
                                ingress_zone_override,
                                worker_ctx.event_stream,
                                now_ns,
                                None,
                            ),
                        };
                        match route_override {
                            RouteOverride::Drop => {
                                // #11061: count ambiguous-quarantine drops.
                                // The flowless l3_flow is never 9b-stamped
                                // (domain 0): resolve the effective domain
                                // through the ingress/zone fallback, exactly
                                // as the resolver that produced this Drop did.
                                if crate::afxdp::forwarding::effective_routing_domain_for_flow(
                                    worker_ctx.forwarding,
                                    l3_flow.forward_key.routing_domain,
                                    meta.ingress_ifindex as i32,
                                    meta.ingress_vlan_id,
                                    ingress_zone_override,
                                ) >= crate::session::AMBIGUOUS_FABRIC_DOMAIN_BASE
                                {
                                    telemetry.counters.record_ambiguous_fabric_zone_drop();
                                }
                                binding.scratch.scratch_recycle.push(desc.addr);
                                continue;
                            }
                            // A non-drop PBR steer is DELIBERATELY not applied
                            // here. An association hit exists to inherit the
                            // first fragment's forwarding decision — egress,
                            // neighbor and NAT translation — for the rest of the
                            // datagram; re-steering only the non-first fragments
                            // into an override table would split one datagram
                            // across two egresses and defeat reassembly. What
                            // does NOT get inherited is per-packet ENFORCEMENT,
                            // which is why the drop above applies and why the
                            // term's counter/log were recorded by the call.
                            RouteOverride::Table { .. } | RouteOverride::None => {}
                        }
                    }
                    // #6835: an association hit inherits the STATEFUL decision,
                    // never the per-packet authorization behind it. Owner-RG
                    // activity is per-packet: after an RG transition the old
                    // owner still hits a same-generation association, and
                    // because every hit re-stamps the entry's deadline the stale
                    // ownership was indefinitely renewable. The guard that
                    // demotes an inactive owner to `HAInactive` sat only on the
                    // miss path's resolution, so it could never fire here. Run
                    // it on the cached resolution too; the shared HAInactive
                    // safety net below then fabric-redirects to the peer that
                    // now owns the egress RG, exactly as it does for a demoted
                    // session.
                    let mut hit = hit;
                    // #13926: a live session-bound fragment association for a
                    // LocalDelivery decision proves that its first fragment
                    // passed host-inbound admission and host policy. The tail
                    // inherits that stateful authority without rerunning port-
                    // based gates against its absent L4 header. Per-packet lo0
                    // filtering still applies to the actual fragment.
                    if fragment_association_hit
                        && hit.resolution.disposition == ForwardingDisposition::LocalDelivery
                    {
                        if let Some(l3_flow) = hit_l3_ctx.as_ref() {
                            let ingress_logical = resolve_ingress_logical_ifindex(
                                worker_ctx.forwarding,
                                meta.ingress_ifindex as i32,
                                meta.ingress_vlan_id,
                            )
                            .unwrap_or(meta.ingress_ifindex as i32);
                            let (action, pending_log) = lo0_action_for_solicited_reply(
                                worker_ctx.forwarding,
                                ingress_logical,
                                crate::afxdp::frame::term_match_extra_from_frame(
                                    packet_frame,
                                    meta,
                                ),
                                l3_flow,
                                meta,
                                ingress_zone_override,
                                now_ns,
                            );
                            if let Some(pending_log) = pending_log {
                                filter::emit_pending_filter_log(
                                    worker_ctx.event_stream,
                                    l3_flow,
                                    meta,
                                    pending_log,
                                    false,
                                    now_ns,
                                );
                            }
                            if !matches!(action, crate::filter::FilterAction::Accept) {
                                binding.scratch.scratch_recycle.push(desc.addr);
                                continue;
                            }
                        }
                        // #19322: Stage-11 sessionless IKE/NAT-T passthrough
                        // heads reinject via SlowPathOutlet::Delegated
                        // (xpf-usp1) so Stage 11 never mints the armed xpf-usp0
                        // Trusted token (#9637). Keep their tails on Delegated
                        // too by leaving host_inbound_gate_proof = false;
                        // session-bound #13926 LocalDelivery hits continue to
                        // carry Trusted proof.
                        host_inbound_gate_proof = !sessionless_local_passthrough;
                    }
                    // #13744: a first fragment admitted while its neighbor was
                    // cold stores a MissingNeighbor resolution in the fragment
                    // association. Its later sibling can arrive after the same
                    // neighbor is installed; refresh that L2 resolution before
                    // inheriting it, or the tail parks despite a live neighbor.
                    if hit.resolution.disposition == ForwardingDisposition::MissingNeighbor
                        && hit.resolution.tunnel_endpoint_id == 0
                        && let Some(next_hop) = hit.resolution.next_hop
                        && let Some(neighbor) = lookup_neighbor_entry(
                            worker_ctx.forwarding,
                            Some(worker_ctx.dynamic_neighbors),
                            hit.resolution.egress_ifindex,
                            next_hop,
                        )
                    {
                        hit.resolution.neighbor_mac = Some(neighbor.mac);
                        hit.resolution.disposition = ForwardingDisposition::ForwardCandidate;
                    }
                    hit.resolution = enforce_ha_resolution_snapshot(
                        worker_ctx.forwarding,
                        worker_ctx.ha_state,
                        now_secs,
                        hit.resolution,
                    );
                    // #10597 G5: an injected record inheriting a fragment
                    // association must still resolve local under the
                    // authoritative FIB. The association may have been
                    // installed by a native first fragment with matching L3
                    // identity; inheriting its transit decision would bypass
                    // the flow-backed gates above.
                    if is_injected
                        && hit.resolution.disposition != ForwardingDisposition::LocalDelivery
                    {
                        crate::afxdp::wg_uncovered_forward::WG_UNCOVERED_NONLOCAL_TOTAL
                            .fetch_add(1, Ordering::Relaxed);
                        binding.scratch.scratch_recycle.push(desc.addr);
                        continue;
                    }
                    hit
                } else {
                    // #7359: build the L3 identity and run the INTERFACE INPUT
                    // FILTER here, BEFORE both ICMP-error arms below (#6472
                    // NAT64 translation and #5690 same-family reversal),
                    // because each `continue`s with the descriptor consumed and
                    // used to skip this entirely. #7359 hoisted it above the
                    // #5690 arm only; #9528 lifted it above the #6472 arm too. An operator who
                    // attaches `filter input` to an interface expects it to see
                    // every packet arriving there; a reverse-translated ICMP
                    // error was a hole in that — a discard term did not drop it,
                    // a count term did not advance, and a policer did not meter.
                    //
                    // HOISTED rather than duplicated into the reversal arm. Two
                    // call sites would double-count every counter and re-fire
                    // every log term on the flowless path, which is a worse bug
                    // than the one being fixed and one that no single-path test
                    // would notice.
                    //
                    // A deny here is SILENT for both consumers, and for the same
                    // reason in each: the flowless path has no L4 header to
                    // synthesize a reject from, and an ICMP error must never be
                    // answered with an ICMP error.
                    let l3_ctx =
                        crate::afxdp::frame::l3_enforcement_flow_from_frame(packet_frame, meta);

                    // (1) Interface input filter (pre-routing), mirroring the
                    //     session-miss site above. The frame-derived `extra`
                    //     carries `is_fragment` + `l4_present = false`, so a
                    //     `from is-fragment then discard` term matches while
                    //     tcp-flags / icmp-type / flex predicates fail closed. No
                    //     filter configured => Accept (no behavior change).
                    if let Some(l3_flow) = l3_ctx.as_ref() {
                        // #9894 (GPT-2): this evaluation runs on an L3-only
                        // enforcement context whose ports are 0-substituted by
                        // construction (#3291) — mark them unknown so
                        // port-constrained terms fail closed instead of
                        // matching the synthetic value.
                        let input_eval = if tunnel_outer_filter_accepted {
                            NonPbrInputFilterEval {
                                action: crate::filter::FilterAction::Accept,
                                cached_log: None,
                                policer_drop: false,
                            }
                        } else {
                            let mut extra = crate::afxdp::frame::term_match_extra_from_frame(
                                packet_frame,
                                meta,
                            );
                            extra.ports_unknown = true;
                            evaluate_non_pbr_input_filter(
                                worker_ctx.forwarding,
                                extra,
                                Some(l3_flow),
                                meta,
                                ingress_zone_override,
                                true,
                                crate::filter::InputPolicerMeter::DeferToTxSelection,
                                now_ns,
                            )
                        };
                        if let Some(cached_log) = input_eval.cached_log {
                            emit_input_filter_log_match(
                                worker_ctx.forwarding,
                                worker_ctx.event_stream,
                                l3_flow,
                                meta,
                                cached_log,
                                FilterLogSource::Input,
                                // #3615: a flowless (non-first fragment / no-L4)
                                // deny is ALWAYS a silent drop — no reply can be
                                // synthesized — so a `then reject` term logs the
                                // truthful DENY (reject_reply_enqueued = false).
                                false,
                                now_ns,
                            );
                        }
                        if input_eval.action != crate::filter::FilterAction::Accept
                            || input_eval.policer_drop
                        {
                            // A flowless deny is SILENT: a non-first fragment has
                            // no L4 header to synthesize a TCP RST / reject from,
                            // so both `discard` and `reject` drop quietly. A
                            // policer-red Accept (#14317, metered inline for a
                            // LocalDelivery resolution below) drops the same way.
                            binding.scratch.scratch_recycle.push(desc.addr);
                            continue;
                        }
                    }

                    // #9528: the PBR half of the same filter runs HERE too, before
                    // both ICMP-error arms, for the reason #6835 gave for the
                    // association hit: a matching term with a non-empty
                    // `routing-instance` makes `evaluate_non_pbr_input_filter`
                    // return Accept before recording its counter or applying its
                    // action, so its verdict lives only in
                    // `ingress_route_table_override`, which both arms used to
                    // skip. A `then { routing-instance X; discard; }` therefore
                    // could not drop a translated or reversed ICMP error, and its
                    // `count` never advanced. The override is EVALUATED once, here,
                    // and CONSUMED below by the flowless base resolution; a
                    // non-drop steer is not applied to an error an arm queues,
                    // which goes to the quoted session's owner (the association
                    // hit's reasoning). Hoisted, not duplicated: a second call
                    // would count every PBR term twice.
                    // #4392: on the flowless path a PBR `then { routing-instance
                    // X; reject | discard; }` term is still a DENY. Pass no
                    // reject sink — a flowless deny is a silent drop (a non-first
                    // fragment / L3-only packet has no L4 header to reflect),
                    // identical to the flowless non-PBR input-filter deny above.
                    // On `RouteOverride::Drop` recycle the frame and skip the
                    // override/route-lookup/forward.
                    // #11061: domain for the ambiguous-drop counter below.
                    let l3_drop_domain = l3_ctx
                        .as_ref()
                        .map(|l3_flow| l3_flow.forward_key.routing_domain)
                        .unwrap_or(0);
                    let miss_route_override = l3_ctx
                        .as_ref()
                        .map(|l3_flow| match tunnel_outer_pbr_route_override.take() {
                            Some(route_override) => route_override,
                            None if tunnel_outer_filter_accepted => {
                                crate::afxdp::forwarding::ingress_route_table_override_uncounted(
                                    worker_ctx.forwarding,
                                    packet_frame,
                                    meta,
                                    l3_flow,
                                    ingress_zone_override,
                                    now_ns,
                                    None,
                                )
                            }
                            None => ingress_route_table_override(
                                worker_ctx.forwarding,
                                packet_frame,
                                meta,
                                l3_flow,
                                ingress_zone_override,
                                worker_ctx.event_stream,
                                now_ns,
                                None,
                            ),
                        })
                        .unwrap_or(RouteOverride::None);
                    let miss_route_override = crate::afxdp::mpls_stage::apply_mpls_vrf_fallback(
                        miss_route_override,
                        &mut mpls_vrf_disposition,
                        worker_ctx.forwarding,
                    );
                    let (route_table_override, pbr_install_table) = match miss_route_override {
                        RouteOverride::Drop => {
                            // #11061: count ambiguous-quarantine drops (same
                            // effective-domain rule as the sibling arms).
                            if crate::afxdp::forwarding::effective_routing_domain_for_flow(
                                worker_ctx.forwarding,
                                l3_drop_domain,
                                meta.ingress_ifindex as i32,
                                meta.ingress_vlan_id,
                                ingress_zone_override,
                            ) >= crate::session::AMBIGUOUS_FABRIC_DOMAIN_BASE
                            {
                                telemetry.counters.record_ambiguous_fabric_zone_drop();
                            }
                            binding.scratch.scratch_recycle.push(desc.addr);
                            continue;
                        }
                        RouteOverride::Table {
                            table,
                            domain,
                            check,
                        } => (Some(table), Some((domain, check))),
                        RouteOverride::None => (None, None),
                    };
                    // #6472: NAT64 (cross-family) ICMP error translation
                    // (RFC 7915 §4.2/§5.2), wired HERE on the flowless arm —
                    // the path an ICMP error actually takes (#3290 below).
                    // Tried BEFORE the same-family #5690 reversal and NOT
                    // gated on `allow_embedded_icmp`: translating errors for
                    // the translator's OWN admitted sessions is core NAT64
                    // behavior, and the same-family arm's NAT64 matches
                    // decline anyway (its single-family builders reject a
                    // cross-family `original_src`), so nothing it serves is
                    // stolen. A non-NAT64 deployment exits on the
                    // empty-prefix gate before any parse; a match queues the
                    // translated error as a prebuilt forward and consumes
                    // the descriptor; a miss falls through to the #5690
                    // reversal and normal flowless enforcement, unchanged.
                    let is_nat64_icmp_error = !worker_ctx.forwarding.nat64.prefixes.is_empty()
                        && matches!(meta.protocol, PROTO_ICMP | PROTO_ICMPV6)
                        && packet_frame
                            .get(meta.l4_offset as usize)
                            .copied()
                            .map(|icmp_type| is_icmp_error(meta.protocol, icmp_type))
                            .unwrap_or(false);
                    if is_nat64_icmp_error {
                        match try_translate_nat64_icmp_error(
                            desc,
                            // #8271: the frame to PARSE is the decapped inner
                            // one, which is what `meta` describes. `raw_frame`
                            // here is still the encapsulated outer frame.
                            packet_frame,
                            meta,
                            binding_index,
                            sessions,
                            worker_ctx,
                            &mut binding.scratch.scratch_forwards,
                            now_ns,
                            now_secs,
                            ingress_zone_override,
                            ambiguous_zone,
                        ) {
                            EmbeddedIcmpReversal::Queued {
                                related_admit,
                                budget_key,
                                policy_src_ip,
                                policy_icmp,
                            } => {
                                if is_injected {
                                    crate::afxdp::wg_uncovered_forward::WG_UNCOVERED_NONLOCAL_TOTAL
                                        .fetch_add(1, Ordering::Relaxed);
                                    binding.scratch.scratch_forwards.pop();
                                    sessions.refund_icmp_error_not_delivered(&budget_key, now_ns);
                                    binding.scratch.scratch_recycle.push(desc.addr);
                                    continue;
                                }
                                let policy_verdict = binding
                                    .scratch
                                    .scratch_forwards
                                    .last()
                                    .and_then(|forward| match &forward.frame {
                                        PendingForwardFrame::Prebuilt(frame)
                                        | PendingForwardFrame::PrebuiltTransit { frame, .. } => {
                                            Some(enforce_queued_embedded_icmp_policy_verdict(
                                                frame,
                                                meta,
                                                ingress_zone_override,
                                                ambiguous_zone,
                                                forward.decision.resolution,
                                                worker_ctx,
                                                now_ns,
                                                now_secs,
                                                related_admit,
                                                policy_src_ip,
                                                policy_icmp,
                                            ))
                                        }
                                        _ => None,
                                    })
                                    .unwrap_or(QueuedEmbeddedIcmpPolicyVerdict::RefusedNonPolicy);
                                if policy_verdict != QueuedEmbeddedIcmpPolicyVerdict::Allowed {
                                    let mut refused_resolution = binding
                                        .scratch
                                        .scratch_forwards
                                        .last()
                                        .map(|forward| forward.decision.resolution);
                                    if policy_verdict
                                        == QueuedEmbeddedIcmpPolicyVerdict::PolicyDenied
                                        && let Some(resolution) = refused_resolution.as_mut()
                                    {
                                        resolution.disposition =
                                            ForwardingDisposition::PolicyDenied;
                                    }
                                    // The queue helper transferred ownership to
                                    // this prebuilt; remove it before recycling
                                    // the original descriptor.
                                    // #10667: the matcher's token is refunded
                                    // for every post-match non-delivery.
                                    sessions.refund_icmp_error_not_delivered(&budget_key, now_ns);
                                    binding.scratch.scratch_forwards.pop();
                                    record_queued_embedded_icmp_refusal(
                                        refused_resolution,
                                        desc.len as u32,
                                        meta,
                                        worker_ctx,
                                        telemetry,
                                    );
                                    binding.scratch.scratch_recycle.push(desc.addr);
                                    continue;
                                }
                                if let Some(inner_frame) = owned_packet_frame.take() {
                                    let forward = binding
                                        .scratch
                                        .scratch_forwards
                                        .last_mut()
                                        .expect("queued embedded ICMP forward");
                                    let PendingForwardFrame::PrebuiltTransit {
                                        ingress_source,
                                        ..
                                    } = &mut forward.frame
                                    else {
                                        unreachable!("embedded ICMP must queue PrebuiltTransit");
                                    };
                                    *ingress_source = PrebuiltTransitIngress::Owned(inner_frame);
                                }
                                telemetry.counters.touched = true;
                                continue;
                            }
                            EmbeddedIcmpReversal::OutputFilterDropped => {
                                telemetry.counters.record_transit_output_filter_drop();
                                record_exception(
                                    worker_ctx.recent_exceptions,
                                    worker_ctx.ident,
                                    "transit_output_filter_drop",
                                    desc.len,
                                    Some(meta),
                                    None,
                                    worker_ctx.forwarding,
                                );
                                binding.scratch.scratch_recycle.push(desc.addr);
                                continue;
                            }
                            EmbeddedIcmpReversal::Dropped => {
                                telemetry.counters.touched = true;
                                binding.scratch.scratch_recycle.push(desc.addr);
                                continue;
                            }
                            EmbeddedIcmpReversal::TerminalDrop(resolution) => {
                                record_queued_embedded_icmp_refusal(
                                    Some(resolution),
                                    desc.len as u32,
                                    meta,
                                    worker_ctx,
                                    telemetry,
                                );
                                binding.scratch.scratch_recycle.push(desc.addr);
                                continue;
                            }
                            EmbeddedIcmpReversal::NotHandled => {}
                        }
                    }
                    // #5690: an inbound non-query ICMP error referencing a
                    // live session is FLOWLESS (#3290 discards its metadata
                    // pseudo-port so it never seeds a session). Attempt the
                    // generic embedded-ICMP admission HERE, on the path these
                    // errors actually take: NAT'd quotes are reverse-translated
                    // back to the pre-NAT tuple, while un-NAT'd quotes are
                    // forwarded unchanged as RELATED. A match rebuilds + queues
                    // the error and consumes the descriptor; a miss / unbuildable
                    // frame falls through to the normal flowless L3 enforcement
                    // below. The reversal was previously wired only into the
                    // flow-backed session-miss arm and could never run in
                    // production (an ICMP error never has a flow), so the
                    // capability was helper-tested but dead; wiring it here makes
                    // it live. #5140-safe classification: read the INNER ICMP type
                    // from `packet_frame` (decapped post native-GRE, else
                    // `raw_frame`) at the inner-relative `meta.l4_offset`.
                    // Session-matched errors are core NAT behavior and must
                    // not depend on the optional unmatched embedded-ICMP
                    // setting. A miss still falls through to ordinary
                    // flowless enforcement below.
                    let is_embedded_icmp_error = matches!(meta.protocol, PROTO_ICMP | PROTO_ICMPV6)
                        && packet_frame
                            .get(meta.l4_offset as usize)
                            .copied()
                            .map(|icmp_type| is_icmp_error(meta.protocol, icmp_type))
                            .unwrap_or(false);
                    if is_embedded_icmp_error {
                        match try_reverse_embedded_icmp_error(
                            desc,
                            // #8271: as above — the classification directly
                            // overhead already reads `packet_frame` at
                            // `meta.l4_offset`, and the helper must read the
                            // same bytes. It previously received `raw_frame`,
                            // so a GRE-decapped ICMP error was parsed at inner
                            // offsets against outer bytes.
                            packet_frame,
                            meta,
                            binding_index,
                            sessions,
                            worker_ctx,
                            &mut binding.scratch.scratch_forwards,
                            now_ns,
                            now_secs,
                            ingress_zone_override,
                            ambiguous_zone,
                            // #19164 v3 (D1): the arrival a reply would carry.
                            EmbeddedIcmpArrival {
                                fabric_ingress: fabric_ingress_for_session,
                                fabric_link_ingress,
                                ha_startup_grace_until_secs,
                            },
                        ) {
                            EmbeddedIcmpReversal::Queued {
                                related_admit,
                                budget_key,
                                policy_src_ip,
                                policy_icmp,
                            } => {
                                if is_injected {
                                    crate::afxdp::wg_uncovered_forward::WG_UNCOVERED_NONLOCAL_TOTAL
                                        .fetch_add(1, Ordering::Relaxed);
                                    binding.scratch.scratch_forwards.pop();
                                    sessions.refund_icmp_error_not_delivered(&budget_key, now_ns);
                                    binding.scratch.scratch_recycle.push(desc.addr);
                                    continue;
                                }
                                // Reversed error queued as a prebuilt forward;
                                // authorize the actual rewritten wire identity
                                // before allowing the request to own the desc.
                                let policy_verdict = binding
                                    .scratch
                                    .scratch_forwards
                                    .last()
                                    .and_then(|forward| match &forward.frame {
                                        PendingForwardFrame::Prebuilt(frame)
                                        | PendingForwardFrame::PrebuiltTransit { frame, .. } => {
                                            Some(enforce_queued_embedded_icmp_policy_verdict(
                                                frame,
                                                meta,
                                                ingress_zone_override,
                                                ambiguous_zone,
                                                forward.decision.resolution,
                                                worker_ctx,
                                                now_ns,
                                                now_secs,
                                                related_admit,
                                                policy_src_ip,
                                                policy_icmp,
                                            ))
                                        }
                                        _ => None,
                                    })
                                    .unwrap_or(QueuedEmbeddedIcmpPolicyVerdict::RefusedNonPolicy);
                                if policy_verdict != QueuedEmbeddedIcmpPolicyVerdict::Allowed {
                                    let mut refused_resolution = binding
                                        .scratch
                                        .scratch_forwards
                                        .last()
                                        .map(|forward| forward.decision.resolution);
                                    if policy_verdict
                                        == QueuedEmbeddedIcmpPolicyVerdict::PolicyDenied
                                        && let Some(resolution) = refused_resolution.as_mut()
                                    {
                                        resolution.disposition =
                                            ForwardingDisposition::PolicyDenied;
                                    }
                                    // The queue helper transferred ownership to
                                    // this prebuilt; remove it before recycling
                                    // the original descriptor.
                                    // #10667: the matcher's token is refunded
                                    // for every post-match non-delivery.
                                    sessions.refund_icmp_error_not_delivered(&budget_key, now_ns);
                                    binding.scratch.scratch_forwards.pop();
                                    record_queued_embedded_icmp_refusal(
                                        refused_resolution,
                                        desc.len as u32,
                                        meta,
                                        worker_ctx,
                                        telemetry,
                                    );
                                    binding.scratch.scratch_recycle.push(desc.addr);
                                    continue;
                                }
                                if let Some(inner_frame) = owned_packet_frame.take() {
                                    let forward = binding
                                        .scratch
                                        .scratch_forwards
                                        .last_mut()
                                        .expect("queued embedded ICMP forward");
                                    let PendingForwardFrame::PrebuiltTransit {
                                        ingress_source,
                                        ..
                                    } = &mut forward.frame
                                    else {
                                        unreachable!("embedded ICMP must queue PrebuiltTransit");
                                    };
                                    *ingress_source = PrebuiltTransitIngress::Owned(inner_frame);
                                }
                                telemetry.counters.touched = true;
                                continue;
                            }
                            EmbeddedIcmpReversal::OutputFilterDropped => {
                                telemetry.counters.record_transit_output_filter_drop();
                                record_exception(
                                    worker_ctx.recent_exceptions,
                                    worker_ctx.ident,
                                    "transit_output_filter_drop",
                                    desc.len,
                                    Some(meta),
                                    None,
                                    worker_ctx.forwarding,
                                );
                                binding.scratch.scratch_recycle.push(desc.addr);
                                continue;
                            }
                            EmbeddedIcmpReversal::Dropped => {
                                // Matched but not delivered for a non-output-
                                // filter reason (budget/identity/TTL) —
                                // fail-closed drop (never answer an ICMP
                                // error with an ICMP error). The output-
                                // filter verdict is OutputFilterDropped above.
                                telemetry.counters.touched = true;
                                binding.scratch.scratch_recycle.push(desc.addr);
                                continue;
                            }
                            EmbeddedIcmpReversal::TerminalDrop(resolution) => {
                                record_queued_embedded_icmp_refusal(
                                    Some(resolution),
                                    desc.len as u32,
                                    meta,
                                    worker_ctx,
                                    telemetry,
                                );
                                binding.scratch.scratch_recycle.push(desc.addr);
                                continue;
                            }
                            // No NAT match / no source rewrite / unbuildable frame:
                            // fall through to the normal flowless enforcement below.
                            EmbeddedIcmpReversal::NotHandled => {}
                        }
                    }
                    // #19234: WG outer PMTU learning moved into the flowless
                    // LocalDelivery Deliver arm below so decapped/injected
                    // frames and host-inbound/lo0/junos-host-denied arrivals
                    // can never poison peer PMTU before policy admission.
                    // #3291: flowless transit enforcement. A non-first fragment
                    // / no-L4 transit packet (#2344 makes it flowless so payload
                    // bytes are never read as L4 ports) STILL carries L3 identity
                    // — src/dst/protocol/zones/ingress interface — so it must be
                    // subject to the interface input filter, firewall-filter PBR
                    // (`then routing-instance`), and zone security policy exactly
                    // like the flow-backed session-miss arm above. Without this a
                    // `deny-all` zone pair fails OPEN for fragments (it resolves a
                    // route and forwards). The synthetic L3 flow below carries
                    // ports = 0 and drives `l4_present = false`, so port-bearing
                    // application / filter terms FAIL CLOSED; it is used ONLY for
                    // enforcement + logging and is NEVER inserted into a session
                    // index (#3290 invariant). Permitted address/protocol/`any`
                    // policy still forwards the fragment — legitimate flowless
                    // forwarding is preserved. (L4-specific-PERMITTED fragmented
                    // flows are the deferred fragment-association-cache stage of
                    // the #3291 plan; until then their non-first fragments fall to
                    // the default policy, the documented fail-closed limitation.)
                    // (2) PBR `then routing-instance` override + base resolution.
                    //     When a PBR term matches a flowless predicate
                    //     (is-fragment / address / protocol) the route lookup is
                    //     steered to the override table; otherwise fall back to
                    //     the existing default-table resolve.
                    //
                    //     #3292 / #3600 review Note 2: ingress-interface
                    //     LocalDelivery remains ahead of the PBR override.
                    //     Interface-NAT local resolution also precedes lookup,
                    //     but is gated by the selected table (#12086), so only
                    //     a claim owned by that table can take LocalDelivery;
                    //     otherwise the override governs the transit fallback.
                    let (base_resolution, flowless_nat) = match l3_ctx.as_ref() {
                        Some(l3_flow) => {
                            let nat_wire_info = if !worker_ctx.forwarding.static_nat.is_empty()
                                || !worker_ctx.forwarding.dnat_table.is_empty()
                                || !worker_ctx.forwarding.nptv6.is_empty()
                            {
                                flowless_nat_wire_info(packet_frame, meta)
                            } else {
                                Default::default()
                            };
                            let Some(base) = flowless_base_resolution(
                                worker_ctx.forwarding,
                                worker_ctx.dynamic_neighbors,
                                worker_ctx.ha_state,
                                now_secs,
                                l3_flow,
                                meta,
                                policy_packet_icmp(packet_frame, meta),
                                nat_wire_info,
                                ingress_zone_override,
                                ingress_nat_scope_ifindex,
                                route_table_override.as_deref(),
                                ambiguous_zone.is_some(),
                            ) else {
                                if crate::afxdp::frame::frame_is_non_first_fragment(
                                    packet_frame,
                                    meta,
                                ) {
                                    telemetry.counters.record_nat_frag_untranslated_dropped();
                                } else {
                                    telemetry
                                        .counters
                                        .record_nat_flowless_untranslated_dropped();
                                }
                                binding.scratch.scratch_recycle.push(desc.addr);
                                continue;
                            };
                            pre_routing_dnat_counter = base.dnat_counter;
                            (base.resolution, base.nat)
                        }
                        None => (
                            enforce_ha_resolution_snapshot(
                                worker_ctx.forwarding,
                                worker_ctx.ha_state,
                                now_secs,
                                resolve_forwarding(
                                    area.area(),
                                    desc,
                                    meta,
                                    worker_ctx.forwarding,
                                    worker_ctx.dynamic_neighbors,
                                )
                                .resolution,
                            ),
                            NatDecision::default(),
                        ),
                    };
                    let post_nat_l3_flow = flowless_nat.rewrite_dst.and_then(|dst| {
                        l3_ctx.as_ref().map(|flow| {
                            let mut translated = flow.clone();
                            translated.dst_ip = dst;
                            translated.forward_key.dst_ip = dst;
                            translated
                        })
                    });
                    let policy_l3_ctx = post_nat_l3_flow.as_ref().or(l3_ctx.as_ref());
                    let final_resolution = if matches!(
                        base_resolution.disposition,
                        ForwardingDisposition::HAInactive
                            | ForwardingDisposition::ClusterTerminalHAInactive
                    ) && !fabric_link_ingress
                    {
                        let arrival_logical = resolve_ingress_logical_ifindex(
                            worker_ctx.forwarding,
                            meta.ingress_ifindex as i32,
                            meta.ingress_vlan_id,
                        )
                        .unwrap_or(meta.ingress_ifindex as i32);
                        let ingress_zone_id = ingress_zone_override.or_else(|| {
                            worker_ctx
                                .forwarding
                                .ifindex_to_zone_id
                                .get(&arrival_logical)
                                .copied()
                        });
                        // #12865: the adjudicated egress zone survives
                        // only in base_resolution; capture it before the
                        // redirect swaps in the fabric transport parent.
                        // #15742h: a cluster-terminal base zeroes its
                        // egress; the would-be egress zone lives on
                        // source_ifindex (as in the tail safety net).
                        let flowless_intended_to_zone = if base_resolution.disposition
                            == ForwardingDisposition::ClusterTerminalHAInactive
                            && base_resolution.source_ifindex > 0
                        {
                            worker_ctx
                                .forwarding
                                .egress_zone_id(base_resolution.source_ifindex)
                        } else {
                            worker_ctx
                                .forwarding
                                .egress_zone_id(base_resolution.egress_ifindex)
                        };
                        let flowless_peer_dst = policy_l3_ctx.map(|f| f.dst_ip);
                        let redirected = resolve_fabric_redirect_for_ingress_identity(
                            worker_ctx.forwarding,
                            ingress_zone_id,
                            fabric_nat_scope_ifindex_for_redirect,
                        )
                        .map(|redirect| {
                            stamp_fabric_redirect_peer_mtu(
                                redirect,
                                worker_ctx.forwarding,
                                base_resolution,
                                flowless_peer_dst,
                                Some(worker_ctx.dynamic_neighbors),
                                false,
                            )
                        })
                        .unwrap_or(base_resolution);
                        if redirected.disposition == ForwardingDisposition::FabricRedirect
                            && flowless_intended_to_zone != 0
                        {
                            admission_to_zone = flowless_intended_to_zone;
                        }
                        redirected
                    } else {
                        base_resolution
                    };
                    // #11413: classify the packet's original destination and
                    // any post-DNAT target before injected-frame or policy gates.
                    let flowless_destination =
                        l3_ctx.as_ref().map(|flow| flow.dst_ip).or_else(|| {
                            ForwardPacketMeta::from(meta)
                                .l3_addrs_unfiltered()
                                .map(|(_, destination)| destination)
                        });
                    if flowless_destination.is_some_and(|destination| {
                        transit_destination_class_drop(
                            worker_ctx.forwarding,
                            final_resolution.disposition,
                            destination,
                            flowless_nat.rewrite_dst,
                            l3_ctx.as_ref().map_or(0, |f| f.forward_key.routing_domain),
                            ForwardPacketMeta::from(meta),
                            fabric_arrival_zone,
                        )
                    }) {
                        telemetry.counters.record_martian_drop();
                        binding.scratch.scratch_recycle.push(desc.addr);
                        continue;
                    }
                    // #10597 G5: flowless injected records (non-first
                    // fragments, ICMP errors) fence on the same final
                    // resolution as the flow-backed arms. Placed before
                    // policy so a non-local record drops as nonlocal
                    // without adjudication it can never use.
                    if is_injected
                        && final_resolution.disposition != ForwardingDisposition::LocalDelivery
                    {
                        crate::afxdp::wg_uncovered_forward::WG_UNCOVERED_NONLOCAL_TOTAL
                            .fetch_add(1, Ordering::Relaxed);
                        binding.scratch.scratch_recycle.push(desc.addr);
                        continue;
                    }

                    // #10689: flowless packets (including non-first fragments)
                    // take the same transit source-class gate as flow-backed
                    // misses. l3_ctx preserves unspecified addresses, unlike
                    // session identity parsing, so `::` / `0.0.0.0` cannot fall
                    // through merely because they cannot key a session.
                    if let Some(l3_flow) = l3_ctx.as_ref()
                        && transit_source_class_drop(
                            worker_ctx.forwarding,
                            final_resolution.disposition,
                            l3_flow.src_ip,
                            l3_flow.forward_key.routing_domain,
                            ForwardPacketMeta::from(meta),
                            ingress_zone_override,
                        )
                    {
                        telemetry.counters.record_transit_source_martian_drop();
                        binding.scratch.scratch_recycle.push(desc.addr);
                        continue;
                    }

                    // #6458 V2: honor the zone-encoded fabric stamp for this
                    // flowless enforcement only when the resolution's owner RG
                    // is forwarding-active locally (mirrors the flow-backed
                    // session-miss gate above); otherwise the stamp is ignored
                    // and the fabric interface's own zone governs the transit
                    // policy (3) and host-inbound local-delivery (4) checks.
                    let ingress_zone_override = admission_zone_override(
                        worker_ctx.forwarding,
                        worker_ctx.ha_state,
                        now_secs,
                        ingress_zone_override,
                        ambiguous_zone,
                        final_resolution,
                    );
                    // #14663 leg 3b: rejected fabric stamp must not steer BA.
                    if ingress_zone_override.is_none() {
                        meta.fabric_ingress_ifindex = 0;
                    }
                    let ingress_nat_scope_ifindex = ingress_nat_scope_ifindex
                        .or(ambiguous_scope_ifindex)
                        .filter(|_| ingress_zone_override.is_some());

                    // (3) Zone security policy — only for TRANSIT
                    //     (ForwardCandidate). Local delivery (host-inbound) is
                    //     #3292; NoRoute is adjudicated in its OWN arm as of
                    //     #7480, not here — see `ForwardingDisposition::NoRoute`
                    //     below, which evaluates the computable zone pair and
                    //     downgrades a denied frame to PolicyDenied so the
                    //     trailing #1913 chokepoint refuses it. Until #7480 it
                    //     was reinjected to the kernel FIB unadjudicated, which
                    //     forwards with no zone policy, session, NAT or screen.
                    //     This comment claimed "NoRoute drops anyway" until
                    //     #7409; that was false, and being false in the SAFE
                    //     direction is why the gap went unexamined for so long.
                    //     #7409 narrowed the exposure by importing
                    //     kernel-learned routes into the helper FIB, but does
                    //     NOT close it: the FIB is refreshed only on commit and
                    //     ip-monitoring actuation, so a route learned between
                    //     pushes still resolves NoRoute. That surviving window
                    //     is why #7480 ADJUDICATES rather than drops — dropping
                    //     NoRoute outright black-holes every learned
                    //     destination for the width of that window;
                    //     MissingNeighbor keeps its
                    //     own cold-path arm, which now enforces this SAME zone
                    //     policy on its flowless (flow == None) branch (#4024 —
                    //     before which a flowless MissingNeighbor fragment was
                    //     FIB-reinjected past a deny-all); FabricRedirect is HA
                    //     peer-owned and enforced on the peer. A non-Permit
                    //     verdict is a SILENT
                    //     drop (no L4 header to reject), with a PolicyDeny event
                    //     for observability — same record the flow-backed deny
                    //     emits, with ports = 0.
                    if final_resolution.disposition == ForwardingDisposition::ForwardCandidate
                        && let Some(l3_flow) = policy_l3_ctx.as_ref()
                    {
                        let ingress_logical = resolve_ingress_logical_ifindex(
                            worker_ctx.forwarding,
                            meta.ingress_ifindex as i32,
                            meta.ingress_vlan_id,
                        )
                        .unwrap_or(meta.ingress_ifindex as i32);
                        let (from_zone_id, to_zone_id) = zone_pair_ids_for_flow_with_override(
                            worker_ctx.forwarding,
                            ingress_logical,
                            ingress_zone_override,
                            final_resolution.egress_ifindex,
                        );
                        // #12865: for FabricRedirect, final_resolution's
                        // egress is the transport parent; the pre-redirect
                        // capture above is the adjudicated zone.
                        if !(final_resolution.disposition == ForwardingDisposition::FabricRedirect
                            && admission_to_zone != 0)
                        {
                            admission_to_zone = to_zone_id;
                        }
                        // #3020: an icmp-type-constrained application term fails
                        // closed for a non-first fragment (no readable L4 → None).
                        let policy_icmp = policy_packet_icmp(packet_frame, meta);
                        // #10729 X2-F6: v6+AH evaluates as proto 51 (not the
                        // stamped inner protocol), symmetric with v4+AH.
                        let policy_proto =
                            crate::afxdp::frame::flowless_effective_protocol(packet_frame, meta);
                        let policy_result = crate::policy::evaluate_policy_result_l3_aware_at(
                            &worker_ctx.forwarding.policy,
                            from_zone_id,
                            to_zone_id,
                            l3_flow.src_ip,
                            l3_flow.dst_ip,
                            policy_proto,
                            0,
                            0,
                            policy_icmp,
                            meta.pkt_len as u64,
                            // #3291: L4 header ABSENT — port-bearing app terms
                            // fail closed; address/protocol/`any` still match.
                            false,
                            now_ns,
                        );
                        if !matches!(policy_result.action, PolicyAction::Permit) {
                            let owner_rg_id =
                                owner_rg_for_resolution(worker_ctx.forwarding, final_resolution);
                            emit_policy_deny_event(
                                worker_ctx.event_stream,
                                l3_flow,
                                &flowless_nat,
                                meta,
                                from_zone_id,
                                to_zone_id,
                                owner_rg_id,
                                policy_result.policy_id,
                                policy_result.action,
                                // No L4 port for a flowless packet → no AppID.
                                0,
                                // #3615: a flowless (non-first fragment / no-L4)
                                // deny is ALWAYS a silent drop — there is no L4
                                // header to synthesize a RST/ICMP reject from —
                                // so no reply is ever enqueued and a `reject`
                                // must log the truthful DENY.
                                false,
                                now_ns,
                            );
                            dbg_count!(telemetry.dbg.policy_deny += 1);
                            binding.scratch.scratch_recycle.push(desc.addr);
                            continue;
                        }
                        // #8670: Pref64 belongs to the NAT64 gate below, which
                        // owns protocol/extension/fragment drop attribution.
                        // Do not let a matching same-family source-NAT rule
                        // steal that verdict.
                        let is_pref64_destination = flowless_nat.rewrite_dst.is_none()
                            && matches!(
                                crate::afxdp::frame::parse_packet_destination_from_frame(
                                    packet_frame,
                                    meta,
                                ),
                                Some(IpAddr::V6(dst_v6))
                                    if worker_ctx.forwarding.nat64.match_ipv6_dest(dst_v6).is_some()
                            );
                        let is_non_first =
                            crate::afxdp::frame::frame_is_non_first_fragment(packet_frame, meta);
                        // #6122/#10679: an untranslated flowless NAT match must
                        // not leave with the default no-NAT decision. Once a
                        // safe address-only destination rewrite is applied,
                        // route/policy use that tuple and only source NAT remains
                        // to be fenced here.
                        let requires_nat_translation = if flowless_nat.rewrite_dst.is_some() {
                            flowless_source_nat_requires_translation(
                                worker_ctx.forwarding,
                                l3_flow,
                                meta,
                                policy_icmp,
                                ingress_nat_scope_ifindex,
                                from_zone_id,
                                to_zone_id,
                                final_resolution.egress_ifindex,
                                now_ns,
                            )
                        } else {
                            flowless_requires_nat_translation(
                                worker_ctx.forwarding,
                                l3_flow,
                                meta,
                                policy_icmp,
                                ingress_zone_override,
                                ingress_nat_scope_ifindex,
                                from_zone_id,
                                to_zone_id,
                                final_resolution.egress_ifindex,
                                now_ns,
                            )
                        };
                        if !is_pref64_destination && requires_nat_translation {
                            if is_non_first {
                                // #6122: a real fragment miss keeps its own
                                // fragmentation-specific attribution.
                                telemetry.counters.record_nat_frag_untranslated_dropped();
                            } else {
                                // #10679: a whole flowless packet is not a
                                // fragment; keep the tunnel/NAT fence visible
                                // without accusing PMTU or fragmentation.
                                telemetry
                                    .counters
                                    .record_nat_flowless_untranslated_dropped();
                            }
                            binding.scratch.scratch_recycle.push(desc.addr);
                            continue;
                        }
                        // #10130: session-gated reverse discriminator for the
                        // residual left by #9950. The #6122 check above sees
                        // FORWARD-direction rules only. The live forward-session
                        // L3 reverse index closes a REPLY tail miss when its
                        // `(src,dst,protocol)` identity proves reverse NAT would
                        // apply; a plain outbound packet from the translated
                        // target has no matching session and keeps forwarding.
                        // SNAT-covered reply misses still drop through #6122.
                        // Distinct-pool misses still resolve next-hop == pool:
                        // MissingNeighbor buffers/retries (not a terminal drop)
                        // and a reachable pool may forward the untranslated dst
                        // (misdelivery, not topology disclosure).
                    }

                    // #6835: the CROSS-FAMILY sibling of the #6122 gate above,
                    // and the one #6122's comment assumed already existed ("its
                    // own consult already drops fail-closed on a miss"). It does
                    // not. `nat64_consult_forward_fragment_assoc` returns `None`
                    // on a miss, which only means "no association" — the packet
                    // then falls through to this arm and is resolved like any
                    // other IPv6 destination. With a default route present that
                    // FORWARDS it, still addressed to the synthetic Pref64
                    // destination and still carrying the client's real IPv6
                    // source. The fail-closed claim held only inside the test
                    // fixture, which deleted `::/0` to keep it holding.
                    //
                    // A Pref64 is a translation namespace, not a forwardable
                    // destination: nothing downstream can deliver
                    // `64:ff9b::8.8.8.8` as native IPv6. So when such a packet
                    // reaches this arm untranslated, refuse it rather than emit
                    // it. Observable through the existing #2562 fail-closed
                    // fragment counter.
                    //
                    // The destination comes from the FRAME, not from `l3_ctx`.
                    // The reason is that the frame is the packet's own header
                    // and does not depend on the flow-address stamp — NOT, as
                    // this comment previously claimed, that `l3_ctx` is `None`
                    // "for exactly the meta-less fragments this gate exists to
                    // stop". That claim was wrong, and wrong in a way that would
                    // have made the Element-2 guard ~500 lines above inert on
                    // most real fragments if it had been true (#7055).
                    //
                    // Measured. `l3_session_flow_from_meta` returns `None` on
                    // exactly two legs, and they differ:
                    //
                    //   - A non-v4/v6 `addr_family`: UNREACHABLE here. The shim
                    //     writes `addr_family: parsed.addr_family` and `parsed`
                    //     only ever comes from `parse_ipv4`/`parse_ipv6`, which
                    //     hard-code AF_INET/AF_INET6; a packet whose parse fails
                    //     never receives metadata at all.
                    //   - An unspecified source or destination: REACHABLE. The
                    //     shim stamps `flow_{src,dst}_addr` faithfully, so an
                    //     IP header carrying `0.0.0.0`/`::` yields `None` from a
                    //     fully-parsed packet. A dst-unspecified packet dies at
                    //     NoRoute. A source-unspecified packet can resolve to a
                    //     transit route, but #10689 rejects it after FIB and
                    //     before policy/session/neighbor/egress handling.
                    //
                    // A fragment with ordinary addresses is normally `Some`;
                    // `None` for an unspecified address means the stamped value
                    // is not usable as session identity, not that metadata was
                    // absent. This distinction is the reason the flowless path
                    // uses the separate address-level enforcement context.
                    // The destination guard stays after the transit policy block
                    // and applies only to ForwardCandidate; NoRoute,
                    // MissingNeighbor, HAInactive and LocalDelivery follow their
                    // own disposition handling.
                    if flowless_nat.rewrite_dst.is_none()
                        && final_resolution.disposition == ForwardingDisposition::ForwardCandidate
                        && let Some(IpAddr::V6(dst_v6)) =
                            crate::afxdp::frame::parse_packet_destination_from_frame(
                                packet_frame,
                                meta,
                            )
                        && worker_ctx
                            .forwarding
                            .nat64
                            .match_ipv6_dest(dst_v6)
                            .is_some()
                    {
                        // #8670: ATTRIBUTE BY REASON, in the same order the TX
                        // dispatcher uses (`tx/dispatch/mod.rs`) so one packet
                        // gets one answer regardless of which site refuses it.
                        //
                        // This gate unconditionally bumped `nat64_frag_dropped`.
                        // For a real fragment that is correct and stays. But the
                        // gate's OTHER population is not fragments at all: every
                        // IP protocol outside {TCP, UDP, ICMP, ICMPv6} has no L4
                        // identity the shim can resolve (`metadata_tuple_complete`,
                        // #6837), so it stays flowless and lands here — measured
                        // for GRE 47, ESP 50, AH 51, OSPF 89, SCTP 132, IPIP 4 and
                        // PIM 103, while TCP/UDP translate and forward normally.
                        //
                        // The drop is right — RFC 6146 specifies stateful NAT64
                        // for TCP, UDP and ICMP only, and a Pref64 destination is
                        // a translation namespace no downstream router can
                        // deliver. The ATTRIBUTION was wrong, and wrong in the
                        // direction that costs an operator the most: the counter
                        // is surfaced as `NAT64 fragment drops`, so a broken ESP
                        // or GRE tunnel across a NAT64 prefix reported a
                        // FRAGMENTATION fault and pointed at PMTU — a false
                        // accusation, not merely a missing number.
                        if crate::nat64::frame_is_nat64_exthdr_ineligible(
                            packet_frame,
                            meta.addr_family as i32,
                        ) {
                            telemetry.counters.record_nat64_exthdr_ineligible();
                        } else if crate::nat64::frame_is_nat64_fragment_drop(
                            packet_frame,
                            meta.addr_family as i32,
                        ) {
                            telemetry.counters.record_nat64_frag_dropped();
                        } else {
                            telemetry.counters.record_nat64_ineligible_protocol();
                        }
                        binding.scratch.scratch_recycle.push(desc.addr);
                        continue;
                    }

                    // (4) #3292: flowless LocalDelivery (host-bound) enforcement.
                    //     A host-bound flowless packet (a non-first fragment / no-
                    //     L4 packet addressed to a firewall interface IP) MUST pass
                    //     the same gates the flow-backed LocalDelivery arm applies:
                    //     host-inbound admission, the lo0 host-bound filter, and
                    //     `to-zone junos-host` policy. Before #3292 this arm
                    //     reinjected to the host ungated (fail-open). The synthetic
                    //     L3 flow is evaluated with l4_present = false (ports = 0),
                    //     so port-bearing terms fail closed while protocol/address/
                    //     `any` still admit — fail-closed without over-gating. A
                    //     flowless deny is SILENT (no L4 header to reject).
                    if final_resolution.disposition == ForwardingDisposition::LocalDelivery
                        && let Some(l3_flow) = policy_l3_ctx.as_ref()
                    {
                        let ingress_logical = resolve_ingress_logical_ifindex(
                            worker_ctx.forwarding,
                            meta.ingress_ifindex as i32,
                            meta.ingress_vlan_id,
                        )
                        .unwrap_or(meta.ingress_ifindex as i32);
                        let from_zone_id = zone_pair_ids_for_flow_with_override(
                            worker_ctx.forwarding,
                            ingress_logical,
                            ingress_zone_override,
                            final_resolution.egress_ifindex,
                        )
                        .0;
                        match flowless_local_delivery_verdict(
                            worker_ctx.forwarding,
                            worker_ctx.event_stream,
                            crate::afxdp::frame::term_match_extra_from_frame(packet_frame, meta),
                            // #15951 fold: wire flow for the deny record's tuple,
                            // post-translation flow + decision for judging/NAT.
                            l3_ctx.as_ref().unwrap_or(l3_flow),
                            l3_flow,
                            flowless_nat,
                            meta,
                            // #3609: the host-inbound override map is keyed by
                            // the LOGICAL unit ifindex; pass the resolved value,
                            // not the raw physical bind port.
                            ingress_logical,
                            from_zone_id,
                            ingress_zone_override,
                            meta.pkt_len as u64,
                            now_ns,
                            telemetry.counters,
                        ) {
                            FlowlessLocalVerdict::Deliver => {
                                // Flowless Deliver is the shared H2 pass result;
                                // carry its proof to the reinject chokepoint.
                                host_inbound_gate_proof = true;
                                // #16711 / #19234: learn per-peer outer WG PMTU
                                // ONLY after host-bound LocalDelivery + host-inbound
                                // + lo0 filter + junos-host policy admit the frame,
                                // and ONLY for non-injected, non-decapped, non-DNAT'd
                                // outer underlay frames.
                                if is_embedded_icmp_error
                                    && !is_injected
                                    && owned_packet_frame.is_none()
                                    && (meta.meta_flags
                                        & crate::afxdp::icmp::TUNNEL_DECAP_INGRESS_FLAG)
                                        == 0
                                    && flowless_nat.rewrite_dst.is_none()
                                    && !worker_ctx.forwarding.wg_engines.is_empty()
                                    && crate::afxdp::frame::frame_l3_offset(packet_frame)
                                        .is_some_and(|l3| {
                                            crate::afxdp::frame::consume_wg_outer_ptb(
                                                worker_ctx.forwarding,
                                                Some(worker_ctx.dynamic_neighbors),
                                                packet_frame,
                                                l3,
                                                ingress_nat_scope_ifindex
                                                    .unwrap_or(ingress_logical),
                                                now_ns,
                                            ) == crate::afxdp::frame::WgPtbOutcome::Learned
                                        })
                                {
                                    telemetry.counters.touched = true;
                                }
                            }
                            FlowlessLocalVerdict::HostInboundDeny => {
                                dbg_count!(telemetry.dbg.local += 1);
                                // #3610/M07: own debug counter, not policy_deny.
                                // The tuple-rich host-inbound deny event is emitted
                                // inside `flowless_local_delivery_verdict` (co-
                                // located with the decision, like the junos-host /
                                // lo0 emits there).
                                dbg_count!(telemetry.dbg.host_inbound_deny += 1);
                                telemetry.counters.touched = true;
                                // #3326: account the host-inbound deny so
                                // `GlobalCtrHostInboundDeny` reflects the drop.
                                telemetry.counters.cold().host_inbound_denied_packets += 1;
                                binding.scratch.scratch_recycle.push(desc.addr);
                                continue;
                            }
                            FlowlessLocalVerdict::Filtered => {
                                dbg_count!(telemetry.dbg.local += 1);
                                dbg_count!(telemetry.dbg.policy_deny += 1);
                                telemetry.counters.touched = true;
                                binding.scratch.scratch_recycle.push(desc.addr);
                                continue;
                            }
                        }
                    }
                    // #10130: a live forward NAT session is the discriminator
                    // for a reply tail after the association miss. Apply this
                    // after transit/host policy (so deny precedence is stable)
                    // but before any disposition-specific terminal arm. In
                    // particular, interface-SNAT replies addressed to a local
                    // public address must not reach host-inbound handling with
                    // their untranslated source.
                    let is_non_first =
                        crate::afxdp::frame::frame_is_non_first_fragment(packet_frame, meta);
                    if is_non_first
                        && let Some(l3_flow) = l3_ctx.as_ref()
                        && session_gated_reverse_fragment_requires_nat_translation(
                            worker_ctx.forwarding,
                            sessions,
                            worker_ctx.shared_owner_rg_indexes,
                            l3_flow,
                            meta,
                            now_ns,
                        )
                    {
                        telemetry.counters.record_nat_frag_untranslated_dropped();
                        binding.scratch.scratch_recycle.push(desc.addr);
                        continue;
                    }
                    // The flowless base resolver checks ingress-local and
                    // interface-NAT local delivery before consulting the
                    // override table. Transit outcomes carry the explicit
                    // table stamp; non-tunneled LocalDelivery also preserves a
                    // live PBR identity so a hit can detect a term retarget.
                    // Local outcomes without an override and redirects remain
                    // table-free.
                    let resolved_in_table = !matches!(
                        final_resolution.disposition,
                        ForwardingDisposition::LocalDelivery
                            | ForwardingDisposition::FabricRedirect
                    );
                    let (install_table_domain, install_table_check) =
                        crate::afxdp::forwarding::install_table_stamp_for_miss(
                            pbr_install_table,
                            resolved_in_table,
                            final_resolution,
                        );
                    SessionDecision {
                        resolution: final_resolution,
                        nat: flowless_nat,
                        install_table_domain,
                        install_table_check,
                    }
                };
                // Safety net: convert any remaining HAInactive to fabric
                // redirect. Session-hit and new-flow paths each attempt
                // fabric redirect internally, but demoted sessions that
                // arrive via DNAT/interface-NAT XDP shim paths can slip
                // through with HAInactive when the inner conversion found
                // no fabric link at the time. Anti-loop: never redirect
                // packets that arrived on the fabric interface itself.
                // Only redirect when the egress maps to a known RG.
                // HAInactive with unknown ownership (rg=0) means unresolved
                // — those should NOT be fabric-redirected.
                //
                // #19171 (raw-lookup census U1): a WireGuard transit packet is
                // judged on its SELECTED peer's outer egress, which the
                // session-level gate cannot see (it keys on the default
                // gateway). An inactive peer RG makes it HAInactive here, so
                // this net carries it to the owner over the fabric on a direct
                // arrival, and refuses it on a fabric-link arrival.
                let wg_selected_peer_inactive_rg =
                    crate::afxdp::frame::wg_transit_selected_peer_inactive_rg(
                        &decision,
                        worker_ctx.forwarding,
                        worker_ctx.ha_state,
                        now_secs,
                        packet_frame,
                        meta.addr_family,
                        meta.l3_offset,
                        session_nat64_reverse.as_ref(),
                    );
                if wg_selected_peer_inactive_rg.is_some() {
                    decision.resolution.disposition = ForwardingDisposition::HAInactive;
                }
                let egress_rg = if let Some(rg) = wg_selected_peer_inactive_rg {
                    rg
                } else if decision.resolution.disposition
                    == ForwardingDisposition::ClusterTerminalHAInactive
                {
                    // #15742: cluster-terminal resolutions zero their egress;
                    // the would-be egress RG lives on source_ifindex.
                    owner_rg_for_flow(worker_ctx.forwarding, decision.resolution.source_ifindex)
                } else {
                    owner_rg_for_resolution(worker_ctx.forwarding, decision.resolution)
                };
                // #12865: intended (pre-redirect) egress for zone counters.
                let intended_egress_ifindex = decision.resolution.egress_ifindex;
                if matches!(
                    decision.resolution.disposition,
                    ForwardingDisposition::HAInactive
                        | ForwardingDisposition::ClusterTerminalHAInactive
                ) && egress_rg > 0
                    && !fabric_link_ingress
                {
                    // #19171: when the selected WireGuard peer's outer egress RG
                    // is inactive, unconditionally stamp the flow-cache entry
                    // with that peer RG (even if the stored session carried the
                    // active default-gateway RG), so the seeded FabricRedirect
                    // stays cached while the peer RG is inactive and rehomes
                    // cleanly once it activates.
                    if let Some(peer_rg) = wg_selected_peer_inactive_rg {
                        flow_cache_owner_rg_id = peer_rg;
                    } else if flow_cache_owner_rg_id <= 0 {
                        flow_cache_owner_rg_id = egress_rg;
                    }
                    // #919: prefer the cached u32 zone ID; fall back to
                    // looking up the ifindex's zone name and translating
                    // to an ID. resolve_zone_encoded_fabric_redirect_by_id
                    // skips the name round-trip.
                    // #921: direct ifindex → u16 (was a two-hop
                    // name round-trip).
                    // #9383: resolve the LOGICAL (VLAN unit) arrival ifindex
                    // before reading `ifindex_to_zone_id`. That map deliberately
                    // PROPAGATES a zoned child unit's zone onto its parent's
                    // ifindex (#921/#3618), so on a trunk whose units sit in
                    // distinct zones the RAW PHYSICAL key answers with whichever
                    // unit won the propagation — a different ANSWER, not a
                    // different spelling of the same one. Every zone / filter /
                    // pre-routing-NAT admission site resolves the logical unit
                    // first (#3021/#5802); this one did not, and the id it
                    // produces is encoded into the fabric redirect and therefore
                    // selects the PEER NODE's ingress zone for the redirected
                    // packet. `.unwrap_or(physical)` keeps an untagged port and
                    // any arrival with no `(parent, vlan)` mapping byte-identical
                    // to pre-#9383, exactly as the other sites do.
                    let arrival_logical = resolve_ingress_logical_ifindex(
                        worker_ctx.forwarding,
                        meta.ingress_ifindex as i32,
                        meta.ingress_vlan_id,
                    )
                    .unwrap_or(meta.ingress_ifindex as i32);
                    let zone_id = session_ingress_zone.or_else(|| {
                        worker_ctx
                            .forwarding
                            .ifindex_to_zone_id
                            .get(&arrival_logical)
                            .copied()
                    });
                    if let Some(redirect) = resolve_fabric_redirect_for_ingress_identity(
                        worker_ctx.forwarding,
                        zone_id,
                        fabric_nat_scope_ifindex_for_redirect,
                    ) {
                        if admission_to_zone == 0 {
                            admission_to_zone = worker_ctx
                                .forwarding
                                .egress_zone_id(intended_egress_ifindex);
                        }
                        let tail_peer_dst = session_nat64_reverse
                            .as_ref()
                            .map(|r| IpAddr::V6(r.orig_src_v6))
                            .or(decision.nat.rewrite_dst)
                            .or_else(|| flow.as_ref().map(|f| f.dst_ip))
                            .or_else(|| {
                                ForwardPacketMeta::from(meta)
                                    .l3_addrs_unfiltered()
                                    .map(|(_, dst)| dst)
                            });
                        decision.resolution = stamp_fabric_redirect_peer_mtu(
                            redirect,
                            worker_ctx.forwarding,
                            decision.resolution,
                            tail_peer_dst,
                            Some(worker_ctx.dynamic_neighbors),
                            false,
                        );
                    }
                }
                // #16216: the DiscardRoute twin of the safety net above.
                // A cluster-terminal row demoted to DiscardRoute (its
                // peer-owned attribution missed at lookup time) still
                // belongs to the peer owner: convert it with the same
                // zone identity the net above computes, so the frame
                // crosses the fabric instead of taking the terminal
                // DiscardRoute arm and seeding a flow-cache deny that
                // would strand every retransmit. Operator discards carry
                // no provenance stamp and are untouched.
                if decision.resolution.disposition == ForwardingDisposition::DiscardRoute
                    && !fabric_link_ingress
                    && crate::afxdp::forwarding::discard_route_is_cluster_terminal_peer_owned(
                        worker_ctx.forwarding,
                        worker_ctx.ha_state,
                        now_secs,
                        &decision.resolution,
                    )
                {
                    let arrival_logical = resolve_ingress_logical_ifindex(
                        worker_ctx.forwarding,
                        meta.ingress_ifindex as i32,
                        meta.ingress_vlan_id,
                    )
                    .unwrap_or(meta.ingress_ifindex as i32);
                    let zone_id = session_ingress_zone.or_else(|| {
                        worker_ctx
                            .forwarding
                            .ifindex_to_zone_id
                            .get(&arrival_logical)
                            .copied()
                    });
                    if let Some(redirect) = resolve_fabric_redirect_for_ingress_identity(
                        worker_ctx.forwarding,
                        zone_id,
                        fabric_nat_scope_ifindex_for_redirect,
                    ) {
                        let tail_peer_dst = session_nat64_reverse
                            .as_ref()
                            .map(|r| IpAddr::V6(r.orig_src_v6))
                            .or(decision.nat.rewrite_dst)
                            .or_else(|| flow.as_ref().map(|f| f.dst_ip))
                            .or_else(|| {
                                ForwardPacketMeta::from(meta)
                                    .l3_addrs_unfiltered()
                                    .map(|(_, dst)| dst)
                            });
                        decision.resolution = stamp_fabric_redirect_peer_mtu(
                            redirect,
                            worker_ctx.forwarding,
                            decision.resolution,
                            tail_peer_dst,
                            Some(worker_ctx.dynamic_neighbors),
                            false,
                        );
                    }
                }
                let transit_destination = flow.as_ref().map(|flow| flow.dst_ip).or_else(|| {
                    ForwardPacketMeta::from(meta)
                        .l3_addrs_unfiltered()
                        .map(|(_, destination)| destination)
                });
                if transit_destination.is_some_and(|destination| {
                    transit_destination_class_drop(
                        worker_ctx.forwarding,
                        decision.resolution.disposition,
                        destination,
                        decision.nat.rewrite_dst,
                        flow.as_ref().map_or(0, |f| f.forward_key.routing_domain),
                        ForwardPacketMeta::from(meta),
                        fabric_arrival_zone,
                    )
                }) {
                    obs_batch.trace_martian_drop(&mut pkt_trace);
                    telemetry.counters.record_martian_drop();
                    binding.scratch.scratch_recycle.push(desc.addr);
                    continue;
                }
                // #10689: enforce the same source-class invariant for cached
                // session hits and deferred dispositions after HA redirect
                // resolution. The earlier miss/flowless gates run before any
                // new session or pending-neighbor state can be installed.
                let transit_source = flow.as_ref().map(|flow| flow.src_ip).or_else(|| {
                    ForwardPacketMeta::from(meta)
                        .l3_addrs_unfiltered()
                        .map(|(source, _)| source)
                });
                if transit_source.is_some_and(|source| {
                    transit_source_class_drop(
                        worker_ctx.forwarding,
                        decision.resolution.disposition,
                        source,
                        flow.as_ref()
                            .map_or(0, |flow| flow.forward_key.routing_domain),
                        ForwardPacketMeta::from(meta),
                        fabric_arrival_zone,
                    )
                }) {
                    obs_batch.trace_martian_drop(&mut pkt_trace);
                    telemetry.counters.record_transit_source_martian_drop();
                    binding.scratch.scratch_recycle.push(desc.addr);
                    continue;
                }
                // #10691/#10966: after final HA resolution, refuse native
                // L2-group unicast-IP transit before accounting,
                // pending-neighbor buffering/replay, or TX.
                if matches!(
                    decision.resolution.disposition,
                    ForwardingDisposition::ForwardCandidate
                        | ForwardingDisposition::MissingNeighbor
                        | ForwardingDisposition::FabricRedirect
                ) && l2_group_unicast_ip
                    && owned_packet_frame.is_none()
                {
                    obs_batch.trace_martian_drop(&mut pkt_trace);
                    telemetry.counters.record_transit_l2_group_drop();
                    binding.scratch.scratch_recycle.push(desc.addr);
                    continue;
                }
                obs_batch.trace_decision(&mut pkt_trace, &decision, flow.as_ref(), sessions);
                // #10683: apply the immutable selector fence only to transit
                // candidates, before overlap/session/egress accounting. It is
                // intentionally independent of the kernel SA monitor.
                // #12904: for the flow-backed ForwardCandidate miss this is
                // now a BACKSTOP — the pre-publication gates above (before
                // NAT allocation and again after it) already refused fenced
                // traffic. This tail site remains the gate for FabricRedirect,
                // flowless, and fragment-consult paths that never pass
                // through the install-time gates.
                let bindless_selector_match = matches!(
                    decision.resolution.disposition,
                    ForwardingDisposition::ForwardCandidate | ForwardingDisposition::FabricRedirect
                ) && ForwardPacketMeta::from(meta)
                    .l3_addrs_unfiltered()
                    .is_some_and(|(source, destination)| {
                        worker_ctx
                            .forwarding
                            .bindless_ipsec_selector_fence
                            .matches_with_nat(source, destination, decision.nat)
                    });
                if bindless_selector_match {
                    dbg_count!(telemetry.dbg.policy_deny += 1);
                    telemetry.counters.record_transit_ipsec_fence_drop();
                    binding.scratch.scratch_recycle.push(desc.addr);
                    continue;
                }
                // #18174: a transit packet this node hands to the fabric peer
                // (split RGs: the egress RG is peer-owned) is still routed by
                // THIS node — the redirecting node is the hop. The fabric
                // build decrements TTL / hop limit and refuses a packet that
                // would expire (`fabric_redirect_build_failed`), and the peer
                // skips the decrement on fabric ingress, so before this check
                // nobody answered an expiring probe: traceroute/mtr hop 1 read
                // `???` whenever the LAN RG and the WAN RG sat on different
                // nodes (live on tcp, fw1 `fabric_redirect_unsendable_drops`
                // = every TTL-1 probe). The session-hit and session-miss TE
                // sites above only cover `ForwardCandidate`; the flow-cache
                // hit path already covers `FabricRedirect` (#3779). Answer
                // here, from the ingress unit this node owns, exactly as a
                // local forward would; a suppressed reply drops the packet.
                // A fabric arrival is never re-redirected and never decrements
                // here, and an injected record keeps its TX-pool ownership.
                if decision.resolution.disposition == ForwardingDisposition::FabricRedirect
                    && !is_injected
                    && (meta.meta_flags & FABRIC_INGRESS_FLAG) == 0
                    && let Some(flow) = flow.as_ref()
                    && matches!(packet_ttl_would_expire(packet_frame, meta), Some(true))
                {
                    if let Some(request) = build_local_time_exceeded_request(
                        packet_frame,
                        desc,
                        meta,
                        &worker_ctx.ident,
                        flow,
                        worker_ctx.forwarding,
                        worker_ctx.event_stream,
                        worker_ctx.dynamic_neighbors,
                        worker_ctx.ha_state,
                        now_secs,
                        telemetry.counters,
                    ) {
                        binding.scratch.scratch_forwards.push(request);
                        continue;
                    }
                    binding.scratch.scratch_recycle.push(desc.addr);
                    continue;
                }
                // #9950 post-commit overlap record + translated re-check. Keep
                // this before forward/session/zone accounting so shard-full and
                // overlap drops are not counted as forwarded candidates.
                if decision.resolution.disposition == ForwardingDisposition::ForwardCandidate
                    && let Some((pre_key, fragment_next_header, start, end, is_last)) =
                        overlap_pre_9950
                {
                    let mut pre_overlap = worker_ctx
                        .forwarding
                        .nat64
                        .frag_overlap
                        .check_and_record_fragment_detailed(
                            pre_key,
                            start,
                            end,
                            is_last,
                            now_ns,
                            &crate::fragment_overlap::FRAG_OVERLAP_DROPPED,
                        );
                    let pre_admission = pre_overlap.admission.take();
                    let pre_overlap_dropped = pre_overlap.dropped;
                    telemetry
                        .counters
                        .record_frag_overlap_result(pre_overlap, false);
                    if pre_overlap_dropped {
                        binding.scratch.scratch_recycle.push(desc.addr);
                        continue;
                    }
                    let egress_domain = if worker_ctx.forwarding.has_routing_domains {
                        worker_ctx
                            .forwarding
                            .ifindex_to_routing_domain
                            .get(&decision.resolution.egress_ifindex)
                            .copied()
                            .unwrap_or(0)
                    } else {
                        0
                    };
                    let frag_overlap = worker_ctx.forwarding.nat64.frag_overlap.clone();
                    let mut admissions = crate::fragment_overlap::OverlapAdmissionTokens::new(
                        frag_overlap.clone(),
                        pre_admission,
                        None,
                    );
                    match crate::fragment_overlap::translated_overlap_key(
                        &pre_key,
                        fragment_next_header,
                        &decision.nat,
                        egress_domain,
                    ) {
                        crate::fragment_overlap::TranslatedOverlapKey::Key(post_key)
                            if !crate::fragment_overlap::overlap_same_datagram(
                                &post_key, &pre_key,
                            ) =>
                        {
                            let mut post_overlap = worker_ctx
                                .forwarding
                                .nat64
                                .frag_overlap
                                .check_and_record_fragment_detailed(
                                    post_key,
                                    start,
                                    end,
                                    is_last,
                                    now_ns,
                                    &crate::fragment_overlap::FRAG_OVERLAP_POST_NAT_DROPPED,
                                );
                            admissions.post = post_overlap.admission.take();
                            let post_overlap_dropped = post_overlap.dropped;
                            telemetry
                                .counters
                                .record_frag_overlap_result(post_overlap, true);
                            if post_overlap_dropped {
                                binding.scratch.scratch_recycle.push(desc.addr);
                                continue;
                            }
                        }
                        crate::fragment_overlap::TranslatedOverlapKey::DropMissingNat64Rewrite => {
                            binding.scratch.scratch_recycle.push(desc.addr);
                            continue;
                        }
                        _ => {}
                    }
                    overlap_admission_9950 = Some(Box::new(admissions));
                }
                if matches!(
                    decision.resolution.disposition,
                    ForwardingDisposition::ForwardCandidate | ForwardingDisposition::FabricRedirect
                ) {
                    dbg_count!(telemetry.dbg.forward += 1);
                    // NAT decision tracking
                    dbg_count! {
                        if decision.nat.rewrite_src.is_some() && decision.nat.rewrite_dst.is_some()
                        {
                            telemetry.dbg.nat_applied_snat += 1;
                            telemetry.dbg.nat_applied_dnat += 1;
                        } else if decision.nat.rewrite_src.is_some() {
                            telemetry.dbg.nat_applied_snat += 1;
                        } else if decision.nat.rewrite_dst.is_some() {
                            telemetry.dbg.nat_applied_dnat += 1;
                        } else {
                            telemetry.dbg.nat_applied_none += 1;
                        }
                    }
                    // Log NAT details for first few forward-candidate packets
                    #[cfg(feature = "debug-log")]
                    {
                        if telemetry.dbg.forward <= 10 {
                            let flow_str = flow
                                .as_ref()
                                .map(|f| {
                                    format!(
                                        "{}:{} -> {}:{}",
                                        f.src_ip,
                                        f.forward_key.src_port,
                                        f.dst_ip,
                                        f.forward_key.dst_port
                                    )
                                })
                                .unwrap_or_else(|| "no-flow".into());
                            let nat_str = format!(
                                "snat={:?} dnat={:?}",
                                decision.nat.rewrite_src, decision.nat.rewrite_dst,
                            );
                            eprintln!(
                                "DBG FWD_DECISION[{}]: ingress_if={} egress_if={} {} {} proto={}",
                                telemetry.dbg.forward,
                                meta.ingress_ifindex as i32,
                                decision.resolution.egress_ifindex,
                                flow_str,
                                nat_str,
                                meta.protocol,
                            );
                        }
                    }
                    // TCP flag tracking on forwarded frames
                    #[cfg(feature = "debug-log")]
                    {
                        if meta.protocol == 6 {
                            // Compare meta.tcp_flags from BPF shim with raw frame TCP flags.
                            // #1145: reuse line-50 raw_frame bind instead of re-slicing.
                            let raw_tcp_info = extract_tcp_flags_and_window(raw_frame);
                            let raw_flags = raw_tcp_info.map(|(f, _)| f);
                            let raw_window = raw_tcp_info.map(|(_, w)| w);
                            // Log first 20 forwarded TCP packets: compare meta vs raw
                            if telemetry.dbg.forward <= 20 {
                                let flow_str = flow
                                    .as_ref()
                                    .map(|f| {
                                        format!(
                                            "{}:{} -> {}:{}",
                                            f.src_ip,
                                            f.forward_key.src_port,
                                            f.dst_ip,
                                            f.forward_key.dst_port
                                        )
                                    })
                                    .unwrap_or_else(|| "no-flow".into());
                                eprintln!(
                                    "FWD_TCP_CMP[{}]: meta_flags=0x{:02x} raw_flags={} raw_win={} len={} l4_off={} {}",
                                    telemetry.dbg.forward,
                                    meta.tcp_flags,
                                    raw_flags
                                        .map(|f| format!("0x{:02x}", f))
                                        .unwrap_or_else(|| "NONE".into()),
                                    raw_window
                                        .map(|w| format!("{}", w))
                                        .unwrap_or_else(|| "NONE".into()),
                                    desc.len,
                                    meta.l4_offset,
                                    flow_str,
                                );
                                // Hex dump bytes around TCP flags position in raw frame.
                                // #1145: reuse line-50 raw_frame bind (no Option wrapper).
                                let l4 = meta.l4_offset as usize;
                                if raw_frame.len() > l4 + 20 {
                                    let tcp_hdr: String = raw_frame[l4..l4 + 20]
                                        .iter()
                                        .map(|b| format!("{:02x}", b))
                                        .collect::<Vec<_>>()
                                        .join(" ");
                                    eprintln!(
                                        "FWD_TCP_HDR[{}]: offset={} {}",
                                        telemetry.dbg.forward, l4, tcp_hdr
                                    );
                                }
                            }
                            if crate::tcp_flags::has_rst(meta.tcp_flags) {
                                // RST
                                telemetry.dbg.fwd_tcp_rst += 1;
                                if telemetry.dbg.fwd_tcp_rst <= 5 {
                                    let flow_str = flow
                                        .as_ref()
                                        .map(|f| {
                                            format!(
                                                "{}:{} -> {}:{}",
                                                f.src_ip,
                                                f.forward_key.src_port,
                                                f.dst_ip,
                                                f.forward_key.dst_port
                                            )
                                        })
                                        .unwrap_or_else(|| "no-flow".into());
                                    eprintln!(
                                        "FWD_TCP_RST_DETECT[{}]: meta_flags=0x{:02x} raw_flags={} raw_win={} len={} fwd#={} {}",
                                        telemetry.dbg.fwd_tcp_rst,
                                        meta.tcp_flags,
                                        raw_flags
                                            .map(|f| format!("0x{:02x}", f))
                                            .unwrap_or_else(|| "NONE".into()),
                                        raw_window
                                            .map(|w| format!("{}", w))
                                            .unwrap_or_else(|| "NONE".into()),
                                        desc.len,
                                        telemetry.dbg.forward,
                                        flow_str,
                                    );
                                    // Hex dump TCP header when RST detected.
                                    // #1145: reuse line-50 raw_frame bind.
                                    let l4 = meta.l4_offset as usize;
                                    if raw_frame.len() > l4 + 20 {
                                        let tcp_hdr: String = raw_frame[l4..l4 + 20]
                                            .iter()
                                            .map(|b| format!("{:02x}", b))
                                            .collect::<Vec<_>>()
                                            .join(" ");
                                        eprintln!(
                                            "FWD_TCP_RST_HDR[{}]: meta_off={} raw_off={} {}",
                                            telemetry.dbg.fwd_tcp_rst,
                                            l4,
                                            frame_l3_offset(raw_frame).unwrap_or(0),
                                            tcp_hdr
                                        );
                                    }
                                }
                            }
                            if crate::tcp_flags::has_fin(meta.tcp_flags) {
                                // FIN
                                telemetry.dbg.fwd_tcp_fin += 1;
                                if telemetry.dbg.fwd_tcp_fin <= 5 {
                                    let flow_str = flow
                                        .as_ref()
                                        .map(|f| {
                                            format!(
                                                "{}:{} -> {}:{}",
                                                f.src_ip,
                                                f.forward_key.src_port,
                                                f.dst_ip,
                                                f.forward_key.dst_port
                                            )
                                        })
                                        .unwrap_or_else(|| "no-flow".into());
                                    eprintln!(
                                        "FWD_TCP_FIN[{}]: ingress_if={} {} tcp_flags=0x{:02x}",
                                        telemetry.dbg.fwd_tcp_fin,
                                        meta.ingress_ifindex,
                                        flow_str,
                                        meta.tcp_flags,
                                    );
                                }
                            }
                            // Detect zero-window in TCP frames by inspecting raw packet
                            if let Some(win) = raw_window {
                                if win == 0 {
                                    telemetry.dbg.fwd_tcp_zero_window += 1;
                                    if telemetry.dbg.fwd_tcp_zero_window <= 10 {
                                        let flow_str = flow
                                            .as_ref()
                                            .map(|f| {
                                                format!(
                                                    "{}:{} -> {}:{}",
                                                    f.src_ip,
                                                    f.forward_key.src_port,
                                                    f.dst_ip,
                                                    f.forward_key.dst_port
                                                )
                                            })
                                            .unwrap_or_else(|| "no-flow".into());
                                        eprintln!(
                                            "FWD_TCP_ZERO_WIN[{}]: ingress_if={} {} meta_flags=0x{:02x} raw_flags={}",
                                            telemetry.dbg.fwd_tcp_zero_window,
                                            meta.ingress_ifindex,
                                            flow_str,
                                            meta.tcp_flags,
                                            raw_flags
                                                .map(|f| format!("0x{:02x}", f))
                                                .unwrap_or_else(|| "NONE".into()),
                                        );
                                    }
                                }
                            }
                        }
                    }
                    telemetry.counters.forward_candidate_packets += 1;
                    // #9956 F-051: the session-uncharged share of the tally
                    // above. flow==None here ⟺ the packet forwarded with no
                    // flow — any flow None, whatever the parse refused
                    // (fragments, no-L4 protocols, non-query ICMP, truncated
                    // chains, unspecified IPs): the session-hit/fast paths
                    // always carry a flow, and the account site above only
                    // charges `Some(flow)`. Placed adjacent to the global tally
                    // (same block, same condition) rather than at the account
                    // site ~226 lines up, so no future `continue` between the
                    // two can silently break session+flowless==global.
                    if flow.is_none() {
                        telemetry.counters.flowless_forward_packets += 1;
                        telemetry.counters.flowless_forward_bytes += meta.pkt_len as u64;
                    }
                    // #3651: per-zone traffic volume for this slow-path (first-
                    // packet / non-cacheable) forwarded packet, mirroring the
                    // flow-cache-hit fast path. #12865: use the admission
                    // zone pair, not raw shim meta or the redirect
                    // transport's egress.
                    let counter_ingress_logical = resolve_ingress_logical_ifindex(
                        worker_ctx.forwarding,
                        meta.ingress_ifindex as i32,
                        meta.ingress_vlan_id,
                    )
                    .unwrap_or(meta.ingress_ifindex as i32);
                    // #17031: counters use the SAME admission rule as
                    // the policy sites (previously raw-only: a promoted
                    // flow was credited to the fabric zone).
                    let counter_override = admission_zone_override(
                        worker_ctx.forwarding,
                        worker_ctx.ha_state,
                        now_secs,
                        ingress_zone_override,
                        ambiguous_zone,
                        decision.resolution,
                    );
                    let (counter_from_zone, counter_to_zone) = zone_pair_ids_for_flow_with_override(
                        worker_ctx.forwarding,
                        counter_ingress_logical,
                        counter_override,
                        decision.resolution.egress_ifindex,
                    );
                    crate::afxdp::zone_counters::record_zone_traffic(
                        &worker_ctx.forwarding.zone_counter_slot_map,
                        counter_from_zone,
                        crate::afxdp::zone_counters::counter_egress_zone(
                            decision.resolution.disposition,
                            admission_to_zone,
                            counter_to_zone,
                            worker_ctx
                                .forwarding
                                .egress_zone_id(decision.resolution.egress_ifindex),
                        ),
                        meta.pkt_len as u64,
                    );
                    if decision.nat.rewrite_src.is_some() {
                        telemetry.counters.snat_packets += 1;
                    }
                    if decision.nat.rewrite_dst.is_some() {
                        telemetry.counters.dnat_packets += 1;
                    }
                    // #2161: count every NAT64-translated forwarded packet
                    // here, the single forward-candidate site reached by
                    // both directions of a NAT64 flow (v6->v4 forward and
                    // v4->v6 reverse — both carry `decision.nat.nat64`).
                    // NAT64 flows are non-cacheable (FlowCacheEntry::
                    // should_cache excludes nat64), so the flow-cache-hit
                    // fast path never serves them and this is the only site
                    // that needs to count. Forward NAT64 also sets
                    // rewrite_src/rewrite_dst, so it is additionally counted
                    // as SNAT+DNAT above — the NAT64 counter is a distinct,
                    // additive translation tally, not a replacement.
                    if decision.nat.nat64 {
                        telemetry.counters.cold().nat64_translations += 1;
                    }
                    let packet_source_mac: Option<[u8; 6]> = packet_frame
                        .get(6..12)
                        .and_then(|bytes| bytes.try_into().ok());
                    if let Some(mut request) = build_live_forward_request_from_frame_with_dynamic(
                        worker_ctx.binding_lookup,
                        binding_index,
                        &worker_ctx.ident,
                        desc,
                        packet_frame,
                        meta,
                        &decision,
                        worker_ctx.forwarding,
                        flow.as_ref(),
                        session_ingress_zone,
                        apply_nat_on_fabric,
                        now_ns,
                        worker_ctx.event_stream,
                        None,
                        None,
                        // #3608: give the transit forward path the ingress TX
                        // pipeline so an output-filter `then reject` emits the
                        // active reply instead of a silent drop.
                        Some(ForwardRejectReply {
                            tx_pipeline: &mut binding.tx_pipeline,
                            counters: telemetry.counters,
                        }),
                        // #5606: thread the matched session's NAT64 reverse info
                        // (original v6 src/dst) — captured from `resolved.metadata`
                        // in the session-hit resolve above — onto the request. The
                        // reverse (v4->v6) reply of a NAT64 flow hits the
                        // pre-installed reverse companion whose metadata carries
                        // this; the TX dispatcher's `build_nat64_forwarded_frame`
                        // AF_INET branch requires it to translate the reply back to
                        // IPv6 (with `None` it returns `None` and drops the reply).
                        // `None` for every non-NAT64 flow.
                        session_nat64_reverse,
                        Some(worker_ctx.dynamic_neighbors),
                    ) {
                        // #19226: the packet passed every ingress, policy, TTL,
                        // and egress output-filter / CoS policer gate and is
                        // now committed to TX. Replay the deferred Owner hit
                        // (close stamp, handshake completion, HA Update, shared
                        // close publication, BPF conntrack timeout restamp) and
                        // TCP sequence note BEFORE session packet accounting so
                        // #16489 closing baselines and #16223 handshake proofs
                        // observe the post-replay state.
                        commit_deferred_owner_hit(
                            &mut deferred_owner_replay,
                            &mut deferred_owner_tcp_seq_note,
                            sessions,
                            binding.bpf_maps.session_map.handle(),
                            worker_ctx,
                            decision,
                            worker_id,
                            conntrack_v4_fd,
                            conntrack_v6_fd,
                            flow.as_ref(),
                            packet_frame,
                            meta,
                            now_ns,
                            &mut flow_cache_owner_rg_id,
                            &mut flow_cache_install_failed,
                        );
                        // #2501 / #15947 / #19226: account this slow-path
                        // forwarded packet only after the output-filter / CoS
                        // policer verdict admitted it (mirroring flow_cache_hit
                        // rollback semantics).
                        if let Some(flow) = flow.as_ref() {
                            // #2749: observe TCP control bits + DSCP alongside
                            // the volume (see flow_cache_hit.rs).
                            // #19372: edge-trigger `NEW -> ESTABLISHED` once on
                            // the first non-TCP reply (`rev_packets` 0 -> 1).
                            if let Some(replied_fwd_key) = sessions.account_packet_at(
                                &flow.forward_key,
                                meta.pkt_len as u64,
                                meta.tcp_flags,
                                meta.dscp,
                                now_ns,
                            ) {
                                crate::afxdp::bpf_map::restamp_bpf_conntrack_state(
                                    conntrack_v4_fd,
                                    conntrack_v6_fd,
                                    &replied_fwd_key,
                                    crate::afxdp::bpf_map::SESS_STATE_ESTABLISHED,
                                );
                            }
                        }
                        // #19476: gate transit rst-invalidate-session teardown on
                        // session-hit revocation authority (`session_hit_may_revoke`),
                        // matching the #15947 LocalDelivery/lladdrless tail. A
                        // policy-permitted foreign-zone RST still forwards per its
                        // own zone policy without deleting the owner's session pair.
                        if session_hit_may_revoke
                            && should_teardown_tcp_rst_with(
                                meta,
                                worker_ctx.forwarding.tcp_rst_invalidate_session,
                            )
                            && let Some(flow) = flow.as_ref()
                        {
                            binding.scratch.scratch_rst_teardowns.push((
                                flow.forward_key.clone(),
                                decision.nat,
                                // #15947 (H29-01): the triggering RST's own
                                // forward is queued below from this same desc;
                                // record it so the teardown drain exempts it
                                // from the pending-forward cancel.
                                Some((flow.forward_key.clone(), desc.addr)),
                            ));
                        }
                        if flow.is_none()
                            && decision.resolution.disposition
                                == ForwardingDisposition::ForwardCandidate
                            && let Some(counter) = pre_routing_dnat_counter.as_ref()
                        {
                            counter.add(meta.pkt_len as u64);
                        }
                        // #11053: only an admitted control segment may teach
                        // a PPTP call association. A control close removes all
                        // calls learned through this channel on every worker.
                        // #15655: `security alg pptp disable` stops control
                        // learning entirely; a close still tears down any
                        // previously learned calls.
                        if let Some(flow) = flow.as_ref()
                            && crate::afxdp::poll_stages::is_pptp_control_flow(flow)
                            && (worker_ctx.forwarding.pptp_enabled()
                                || crate::tcp_flags::is_closing(meta.tcp_flags))
                        {
                            if crate::tcp_flags::is_closing(meta.tcp_flags) {
                                forget_pptp_control_channel_with_liveness(
                                    sessions,
                                    worker_ctx.pptp_control,
                                    worker_ctx
                                        .worker_commands_by_id
                                        .get(&worker_ctx.ident.worker_id),
                                    worker_ctx.peer_worker_commands,
                                    Some(worker_ctx.worker_commands_by_id),
                                    &flow.forward_key,
                                    now_ns,
                                );
                            } else if worker_ctx.forwarding.tcp_no_sequence_check
                                || pending_pptp_data_seq_verdict
                                    == Some(crate::session::SeqVerdict::Valid)
                            {
                                // #16037: teach only from an in-window
                                // data segment, judged against the
                                // PRE-NOTE snapshot taken before this
                                // segment was noted. Invalid and Unknown
                                // (HA-synced, no seq state) learn
                                // nothing; the packet still forwards.
                                crate::afxdp::poll_stages::capture_pptp_control_segment_at_epoch(
                                    packet_frame,
                                    flow,
                                    worker_ctx.pptp_control,
                                    now_ns,
                                    worker_ctx.forwarding.pptp_epoch,
                                );
                            }
                        }
                        // #2362: capture the per-packet L4 match inputs from the
                        // frame BEFORE `owned_packet_frame.take()` below moves the
                        // backing buffer out — the flow-cache log-only evaluation
                        // further down would otherwise borrow `packet_frame`
                        // after the take. TermMatchExtra is a small Copy value
                        // holding no borrow.
                        // #3077: to_static() drops the borrowed frame slice so this
                        // value holds no borrow (as the comment above requires) and
                        // survives the frame take below. The flex byte-offset term
                        // is not re-evaluated on this log-only path (under-matches,
                        // harmless — it only affects flow-cache log metadata).
                        let filter_match_extra =
                            crate::afxdp::frame::term_match_extra_from_frame(packet_frame, meta)
                                .to_static();
                        // The request exists only after the admitted flow passed
                        // policy and output-filter checks. Learn from the live
                        // source frame here, before an owned tunnel frame can
                        // replace it in the pending request.
                        if !is_injected
                            && owned_packet_frame.is_none()
                            && let Some(flow) = flow.as_ref()
                            && let Some(src_mac) = packet_source_mac
                        {
                            learn_dynamic_neighbor_after_admission(
                                meta,
                                flow.src_ip,
                                src_mac,
                                now_ns,
                                &mut binding.last_learned_neighbor,
                                worker_ctx.forwarding,
                                worker_ctx.dynamic_neighbors,
                            );
                        }
                        request.frame = owned_packet_frame
                            .take()
                            .map(PendingForwardFrame::Owned)
                            .unwrap_or(PendingForwardFrame::Live);
                        dbg_count!(telemetry.dbg.tx += 1); // track forward requests queued
                        #[cfg(feature = "debug-log")]
                        {
                            if telemetry.dbg.tx <= 5 {
                                let dst_mac_str = decision
                                    .resolution
                                    .neighbor_mac
                                    .map(|m| {
                                        format!(
                                            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                                            m[0], m[1], m[2], m[3], m[4], m[5]
                                        )
                                    })
                                    .unwrap_or_else(|| "NONE".into());
                                let src_mac_str = decision
                                    .resolution
                                    .src_mac
                                    .map(|m| {
                                        format!(
                                            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                                            m[0], m[1], m[2], m[3], m[4], m[5]
                                        )
                                    })
                                    .unwrap_or_else(|| "NONE".into());
                                let flow_str = flow
                                    .as_ref()
                                    .map(|f| {
                                        format!(
                                            "{}:{} -> {}:{}",
                                            f.src_ip,
                                            f.forward_key.src_port,
                                            f.dst_ip,
                                            f.forward_key.dst_port
                                        )
                                    })
                                    .unwrap_or_else(|| "no-flow".into());
                                eprintln!(
                                    "DBG FWD_REQ: target_if={} egress_if={} tx_if={} len={} proto={} vlan={} dst_mac={} src_mac={} flow={}",
                                    request.target_ifindex,
                                    decision.resolution.egress_ifindex,
                                    decision.resolution.tx_ifindex,
                                    desc.len,
                                    meta.protocol,
                                    decision.resolution.tx_vlan_id,
                                    dst_mac_str,
                                    src_mac_str,
                                    flow_str,
                                );
                            }
                        }
                        let request_target_binding_index = request.target_binding_index;
                        if let Some(q) = dpi_cos_override.0 {
                            request.cos_queue_id = Some(q);
                        }
                        if let Some(d) = dpi_cos_override.1 {
                            request.dscp_rewrite = Some(d);
                        }
                        request.overlap_admissions = overlap_admission_9950.take();
                        binding.scratch.scratch_forwards.push(request);
                        recycle_now = false;
                        // ── Flow cache population ────────────────────
                        // #6433: the seed/write half of the flow-cache contract
                        // (the #1861 §5.4 refused-install gate, the
                        // #3048/#3918/#5147 pre-resolve shard-epoch stamp, the
                        // #3073/#3322 policy-counter stamps) is extracted to the
                        // `flow_cache_seed` sibling — colocated with the read half
                        // (`flow_cache_hit`) so the eviction invariants review as
                        // one contract. Pure code-motion; `#[inline]` keeps the
                        // body in this CGU.
                        // #9950: fragments never seed the cache (same ident-less-key reason
                        // as the lookup gate above — a seeded 5-tuple would serve later
                        // datagrams' first fragments and bypass overlap + assoc installs).
                        if !overlap_skip_cache_9950 {
                            stage_flow_cache_seed(
                                &mut binding.flow.flow_cache,
                                &flow,
                                meta,
                                validation,
                                decision,
                                request_target_binding_index,
                                flow_cache_owner_rg_id,
                                session_ingress_zone,
                                flow_cache_install_failed,
                                seed_packet_already_counted,
                                flow_cache_policy_counter_idx,
                                &flow_cache_policy_counter,
                                filter_match_extra,
                                ingress_zone_override,
                                ambiguous_zone,
                                now_secs,
                                admission_to_zone,
                                apply_nat_on_fabric,
                                // #16217: adopted/serving flows seed the
                                // cache with the fabric-established mark so
                                // hit revalidation keeps serving them.
                                session_hit_fabric_adopted,
                                &neighbor_epoch_snapshot,
                                sessions,
                                now_ns,
                                worker_ctx,
                            );
                        }
                        // ── End flow cache population ────────────────
                    } else {
                        drop(overlap_admission_9950.take());
                        dbg_count!(telemetry.dbg.build_fail += 1);
                        // #15941: the builder's sole None return is the
                        // cos.drop verdict, already counted in
                        // apply_cos_drop_side_effects via the reject-reply
                        // counters threaded above. This else also covers it
                        // as a build failure so the exported build_fail
                        // mirror never undercounts a build-None exit.
                        telemetry.counters.record_forward_build_failure();
                        record_exception(
                            worker_ctx.recent_exceptions,
                            &worker_ctx.ident,
                            "transit_output_filter_drop",
                            desc.len,
                            Some(meta),
                            None,
                            worker_ctx.forwarding,
                        );
                        #[cfg(feature = "debug-log")]
                        {
                            if telemetry.dbg.build_fail <= 3 {
                                eprintln!(
                                    "DBG FWD_BUILD_NONE: egress_if={} tx_if={} neigh={:?} src_mac={:?} len={} proto={}",
                                    decision.resolution.egress_ifindex,
                                    decision.resolution.tx_ifindex,
                                    decision.resolution.neighbor_mac.map(|m| format!(
                                        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                                        m[0], m[1], m[2], m[3], m[4], m[5]
                                    )),
                                    decision.resolution.src_mac.map(|m| format!(
                                        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                                        m[0], m[1], m[2], m[3], m[4], m[5]
                                    )),
                                    desc.len,
                                    meta.protocol,
                                );
                            }
                        }
                    }
                } else {
                    // Debug: count non-forward dispositions
                    let mut suppress_slow_path_reinject = false;
                    let mut lladdrless_te_forwarded = false;
                    let mut lladdrless_session_hit_admitted = false;
                    let mut missing_neighbor_slow_path_decision: Option<SessionDecision> = None;
                    match decision.resolution.disposition {
                        ForwardingDisposition::LocalDelivery => {
                            dbg_count!(telemetry.dbg.local += 1);
                            // Host-bound traffic (NDP, ICMP echo, BGP,
                            // GRE-to-self inner packets, etc.) is
                            // delivered by the SINGLE decap-aware
                            // reinject chokepoint at the end of this
                            // leg (`maybe_reinject_slow_path_from_frame`
                            // over `packet_frame`). #1885: this arm used
                            // to ALSO call the desc-based
                            // `maybe_reinject_slow_path` here, pairing
                            // the ORIGINAL UMEM frame (the VLAN-tagged
                            // GRE OUTER frame on a tagged underlay) with
                            // the post-decap INNER meta
                            // (`stage_native_gre_decap` rebinds `meta`
                            // but `desc` still points at the un-decapped
                            // frame) — the slice landed 4 bytes early on
                            // tagged ingress (TUN write EINVAL: payload
                            // started with the dot1q TCI tail instead of
                            // the IP version nibble) and delivered the
                            // still-encapsulated OUTER packet on
                            // untagged ingress. It was ALSO a duplicate
                            // enqueue for non-decapped local packets
                            // (both calls pass the same disposition
                            // filter). The first delivered packet
                            // creates a BPF session map entry so
                            // subsequent packets bypass userspace
                            // entirely.
                            recycle_now = true;
                        }
                        ForwardingDisposition::RejectRoute => {
                            dbg_count!(telemetry.dbg.disposition_other += 1);
                            // #14237: seam in reject_reply so the physical
                            // binding-ifindex wiring is unit-testable.
                            let _ = reject_reply::handle_route_reject_disposition(
                                decision.resolution.disposition,
                                &mut binding.tx_pipeline,
                                worker_ctx.forwarding,
                                worker_ctx.event_stream,
                                binding.ifindex,
                                packet_frame,
                                meta,
                                flow.as_ref(),
                                telemetry.counters,
                            );
                        }
                        ForwardingDisposition::DiscardRoute => {
                            dbg_count!(telemetry.dbg.disposition_other += 1);
                            if !demotion_window_non_forwarding_drop
                                && let Some(flow) = flow.as_ref()
                            {
                                let ingress_logical = resolve_ingress_logical_ifindex(
                                    worker_ctx.forwarding,
                                    meta.ingress_ifindex as i32,
                                    meta.ingress_vlan_id,
                                )
                                .unwrap_or(meta.ingress_ifindex as i32);
                                let (from_zone_id, to_zone_id) =
                                    zone_pair_ids_for_flow_with_override(
                                        worker_ctx.forwarding,
                                        ingress_logical,
                                        ingress_zone_override,
                                        decision.resolution.egress_ifindex,
                                    );
                                stage_flow_cache_deny_seed(
                                    &mut binding.flow.flow_cache,
                                    Some(flow),
                                    meta,
                                    validation,
                                    decision,
                                    flow_cache_owner_rg_id,
                                    from_zone_id,
                                    to_zone_id,
                                    0,
                                    None,
                                    None,
                                    crate::afxdp::frame::term_match_extra_from_frame(
                                        packet_frame,
                                        meta,
                                    )
                                    .to_static(),
                                    ingress_zone_override,
                                    now_ns,
                                    now_secs,
                                    worker_ctx,
                                );
                            }
                        }
                        ForwardingDisposition::NoRoute => {
                            dbg_count!(telemetry.dbg.no_route += 1);
                            #[cfg(feature = "debug-log")]
                            {
                                if telemetry.dbg.no_route <= 3 {
                                    if let Some(flow) = flow.as_ref() {
                                        eprintln!(
                                            "DBG NO_ROUTE: {}:{} -> {}:{} proto={} ingress_if={}",
                                            flow.src_ip,
                                            flow.forward_key.src_port,
                                            flow.dst_ip,
                                            flow.forward_key.dst_port,
                                            meta.protocol,
                                            meta.ingress_ifindex,
                                        );
                                    }
                                }
                            }
                            if demotion_window_non_forwarding_drop {
                                // #18637: a FIB-stale forward hit whose
                                // NoRoute came from a proven demotion-window
                                // FIB/HA skew has already been judged on its
                                // stored forward pair (SNAT + zone policy).
                                // Drop cleanly locally without zone-0
                                // transit_policy_adjudication (which would
                                // emit spurious POLICY_DENY and seed a
                                // deny-cache entry under default-deny) and
                                // without kernel TUN reinjection (which would
                                // fail-open under default-permit).
                                suppress_slow_path_reinject = true;
                            } else {
                            // #7480: adjudicate the zone pair BEFORE the trailing
                            // #1913 chokepoint hands this frame to the kernel FIB.
                            //
                            // A NoRoute frame is slow-path eligible, so without this
                            // it is reinjected to xpf-usp0 and the kernel forwards it
                            // with no zone policy, session, NAT or screen — and
                            // nothing downstream catches it: there is no nftables
                            // `hook forward` chain at all, ip_forward is force-enabled
                            // while armed, and rp_filter is deliberately 0 on the TUN.
                            // The destination is attacker-chosen, so this is the
                            // steerable half of #6664.
                            //
                            // NOT a drop of NoRoute. #7409's importer BOUNDS the
                            // divergence but does not close it, and #7437 has
                            // narrowed that bound WITHOUT closing it either.
                            //
                            // This note used to say the snapshot is pushed "on
                            // commit and ip-monitoring actuation only, with no
                            // netlink route subscription". That premise is no
                            // longer true: #7437 added the rtnetlink route
                            // listener (pkg/daemon/daemon_route_listener.go), so
                            // a kernel route change now drives a republish on its
                            // own. The CONCLUSION is unchanged, and the premise is
                            // corrected here rather than left to be read as still
                            // describing the tree.
                            //
                            // The window survives because the listener MARKS and
                            // the republish is coalesced (debounce 1s / throttle
                            // 3s) — a per-event full snapshot replace would starve
                            // session installs on the shared control socket. So a
                            // route learned between pushes must still reach the
                            // kernel. Dropping NoRoute outright would black-hole
                            // every learned destination for the width of that
                            // (now smaller) window, and on a fresh boot until the
                            // first push. Adjudicating instead keeps the
                            // delegation for PERMITTED flows and removes it only for
                            // flows the operator's policy already denies.
                            //
                            // Shape follows the #4024 MissingNeighbor arm rather than
                            // inventing a second convention: evaluate, then downgrade
                            // the disposition to PolicyDenied and let the existing
                            // chokepoint refuse it fail-closed with the accounting that
                            // already exists. That keeps ONE authority for "may this
                            // reach the kernel" (#6664) instead of two that agree today.
                            //
                            // The NoRoute disposition does not always mean the
                            // logical egress identity is absent: a tunnel can
                            // retain its logical ifindex when its outer lookup
                            // has no route. Such a flow is adjudicated against
                            // the logical zone (including #11067's zone-0 deny).
                            // Only an egress ifindex of 0 has no identity and
                            // preserves the existing default-policy decision.
                            //
                            // #9522 supersedes #9054's capped-import exception:
                            // `noroute_policy_denial_gated` no longer returns
                            // None merely because the daemon WITHHELD the
                            // kernel route table. The cap flag is diagnostic
                            // state only; capped and uncapped NoRoute frames
                            // take the same policy path.
                            //
                            // Above the #8355 cap the daemon declines the
                            // ENTIRE learned-route import, so `NoRoute` can
                            // mean "the daemon did not tell you". #9522 owns
                            // that availability tradeoff in the fail-closed
                            // direction: a denied result is downgraded to
                            // PolicyDenied and never reaches the kernel. Only
                            // a policy Permit result keeps slow-path delegation.
                            //
                            // Flow-backed vs flowless mirrors #3291/#4024: a real flow
                            // is evaluated with its ports and `l4_present = true`, so a
                            // port-bearing permit term still matches and a permitted
                            // flow is not over-gated; a flowless packet (non-first
                            // fragment / no L4) is rebuilt from meta and evaluated with
                            // ports = 0 and `l4_present = false`, so port-bearing terms
                            // fail closed while address/protocol/`any` still match.
                            //
                            // #12906: the adjudication tuple and the zone-pair
                            // binding now match the sibling policy sites instead
                            // of diverging on this arm. The gate judges the #2345
                            // POST-translation destination (DNAT/static-DNAT/
                            // NPTv6 from `decision.nat`, NAT64 from a dest-only
                            // re-classify) — the ForwardCandidate and
                            // MissingNeighbor views — so a NAT-dependent deny
                            // lands identically whether or not the translated
                            // destination resolved a route, and the deny event /
                            // cached `CachedPolicyDeny` attribute to the rule the
                            // operator wrote for the translated tuple. The
                            // zone-encoded fabric stamp takes the #6458 V2
                            // owner-RG gate first, exactly like the session-miss
                            // zone-pair site and the MissingNeighbor arm; the
                            // gated value shadows the raw stamp for the NAT
                            // fences and the deny seed below.
                            let ingress_logical = resolve_ingress_logical_ifindex(
                                worker_ctx.forwarding,
                                meta.ingress_ifindex as i32,
                                meta.ingress_vlan_id,
                            )
                            .unwrap_or(meta.ingress_ifindex as i32);
                            // A frame with NO derivable L3 identity falls through
                            // UNADJUDICATED, matching the three sibling sites (the
                            // association-HIT arm, the session-MISS arm and the
                            // MissingNeighbor policy arm). That is deliberate: those
                            // sites carry an explicit invariant that they must not
                            // diverge on what the filter sees, and the disposition
                            // on #7890 NoRoute policy adjudication; #10689's source
                            // gate rejects martians on transit dispositions before
                            // their policy sites. See the `L3_CTX_NONE_UNKNOWN_FAMILY`
                            // doc block in frame/inspect.rs, which this arm is now
                            // enumerated in. The reachable case is a dst-unspecified
                            // packet, which that doc notes "dies at NoRoute".
                            let synthetic_l3;
                            let adjudicated = match flow.as_ref() {
                                Some(f) => Some((f, true)),
                                None => {
                                    synthetic_l3 =
                                        crate::afxdp::frame::l3_enforcement_flow_from_frame(
                                            packet_frame,
                                            meta,
                                        )
                                        .map(|mut f| {
                                            // #12905: adjudicate the FLOWLESS
                                            // half on the post-translation
                                            // destination, the SAME tuple the
                                            // ForwardCandidate flowless gate
                                            // matches (#2345 doctrine: the
                                            // verdict must not depend on
                                            // whether the route resolved).
                                            if let Some(translated_dst) = decision.nat.rewrite_dst {
                                                f.dst_ip = translated_dst;
                                                f.forward_key.dst_ip = translated_dst;
                                            }
                                            f
                                        });
                                    synthetic_l3.as_ref().map(|f| (f, false))
                                }
                            };
                            if let Some((adj_flow, l4_present)) = adjudicated {
                                let policy_icmp = policy_packet_icmp(packet_frame, meta);
                                // #12906: adjudicate on the #6458 owner-RG-gated
                                // zone pair and the #2345 POST-translation
                                // destination tuple (DNAT/static-DNAT/NPTv6 from
                                // `decision.nat`, NAT64 from a dest-only
                                // re-classify) — the same view the ForwardCandidate
                                // and MissingNeighbor paths match, so a NAT-dependent
                                // deny lands identically whether or not the
                                // translated destination resolved a route. The
                                // gated stamp shadows the raw one so the NAT fences
                                // and the deny seed below see the same zone the
                                // policy judged. Pure function; see
                                // `transit_policy` and its cells.
                                let adjudication = transit_policy_adjudication(
                                    worker_ctx.forwarding,
                                    worker_ctx.ha_state,
                                    now_secs,
                                    ingress_logical,
                                    ingress_zone_override,
                                    ambiguous_zone,
                                    decision.resolution,
                                    decision.nat,
                                    flow.is_some(),
                                    adj_flow,
                                    noroute_policy_protocol(packet_frame, meta, flow.is_some()),
                                    l4_present,
                                    policy_icmp,
                                    meta.pkt_len as u64,
                                    now_ns,
                                );
                                let ingress_zone_override =
                                    adjudication.gated_ingress_zone_override;
                                let from_zone_id = adjudication.from_zone_id;
                                let to_zone_id = adjudication.to_zone_id;
                                let ports = adjudication.ports;
                                if let Some(policy_result) = adjudication.denial {
                                    let app_id = ports
                                        .map(|(_, policy_dst_port)| {
                                            resolve_policy_deny_app_id(
                                                &worker_ctx.forwarding.app_catalog,
                                                adj_flow,
                                                policy_dst_port,
                                            )
                                        })
                                        .unwrap_or(0);
                                    let owner_rg_id = owner_rg_for_resolution(
                                        worker_ctx.forwarding,
                                        decision.resolution,
                                    );
                                    emit_policy_deny_event(
                                        worker_ctx.event_stream,
                                        adj_flow,
                                        &decision.nat,
                                        meta,
                                        from_zone_id,
                                        to_zone_id,
                                        owner_rg_id,
                                        policy_result.policy_id,
                                        policy_result.action,
                                        app_id,
                                        // SILENT drop. There is no route to the
                                        // destination, so a `reject` term cannot be
                                        // honoured by sending anything onward; #3615's
                                        // rule is that such a deny logs the truthful
                                        // DENY rather than claiming a reject occurred.
                                        false,
                                        now_ns,
                                    );
                                    dbg_count!(telemetry.dbg.policy_deny += 1);
                                    decision.resolution.disposition =
                                        ForwardingDisposition::PolicyDenied;
                                    if let Some(flow) = flow.as_ref() {
                                        stage_flow_cache_deny_seed(
                                            &mut binding.flow.flow_cache,
                                            Some(flow),
                                            meta,
                                            validation,
                                            decision,
                                            owner_rg_id,
                                            from_zone_id,
                                            to_zone_id,
                                            policy_result.policy_counter_idx,
                                            worker_ctx
                                                .forwarding
                                                .policy
                                                .hit_counter_by_idx(
                                                    policy_result.policy_counter_idx,
                                                )
                                                .cloned(),
                                            Some(CachedPolicyDeny {
                                                action: policy_result.action,
                                                policy_id: policy_result.policy_id,
                                                application_id: app_id,
                                                reply_allowed: false,
                                            }),
                                            crate::afxdp::frame::term_match_extra_from_frame(
                                                packet_frame,
                                                meta,
                                            )
                                            .to_static(),
                                            ingress_zone_override,
                                            now_ns,
                                            now_secs,
                                            worker_ctx,
                                        );
                                    }
                                }
                                // #12904: a bind-less selector match must not
                                // reach the kernel FIB through the NoRoute
                                // slow-path delegation either — the reinjected
                                // copy is forwarded by the kernel with no
                                // zone policy, session, NAT or screen and,
                                // for a bind-less policy-based VPN, no XFRM
                                // template to encrypt it. Downgrade to
                                // PolicyDenied so the trailing #1913
                                // chokepoint refuses the frame fail-closed
                                // (#7480 downgrade shape). Only a still-NoRoute
                                // (policy-permitted) disposition needs this;
                                // a policy deny above already refused it.
                                if decision.resolution.disposition == ForwardingDisposition::NoRoute
                                    && worker_ctx
                                        .forwarding
                                        .bindless_ipsec_selector_fence
                                        .matches_with_nat(
                                            adj_flow.src_ip,
                                            adj_flow.dst_ip,
                                            decision.nat,
                                        )
                                {
                                    dbg_count!(telemetry.dbg.policy_deny += 1);
                                    telemetry.counters.record_transit_ipsec_fence_drop();
                                    decision.resolution.disposition =
                                        ForwardingDisposition::PolicyDenied;
                                }
                                // #10679/#11066: permitted NoRoute packets may
                                // reach the kernel FIB only when no missing
                                // NAT direction would need to translate them.
                                // Attribute untranslated Pref64 failures first;
                                // an already-applied NAT64 decision is safe to
                                // reinject because the shared slow-path builder
                                // applies that recorded translation.
                                if decision.resolution.disposition == ForwardingDisposition::NoRoute
                                {
                                    if !decision.nat.nat64
                                        && record_untranslated_pref64_drop(
                                            packet_frame,
                                            meta,
                                            worker_ctx.forwarding,
                                            telemetry.counters,
                                        )
                                    {
                                        suppress_slow_path_reinject = true;
                                    } else {
                                        let nat_translation_required = if l4_present {
                                            flowbacked_no_route_requires_nat_translation(
                                                worker_ctx.forwarding,
                                                adj_flow,
                                                meta,
                                                policy_packet_icmp(packet_frame, meta),
                                                ingress_zone_override,
                                                ingress_nat_scope_ifindex,
                                                from_zone_id,
                                                decision.nat,
                                            )
                                        } else {
                                            // #12905: the recorded decision
                                            // tells the fence which sides are
                                            // already applied; a translated
                                            // destination reinjects through
                                            // extract_l3_packet_with_nat.
                                            flowless_no_route_requires_nat_translation(
                                                worker_ctx.forwarding,
                                                adj_flow,
                                                meta,
                                                policy_packet_icmp(packet_frame, meta),
                                                ingress_zone_override,
                                                ingress_nat_scope_ifindex,
                                                from_zone_id,
                                                now_ns,
                                                decision.nat,
                                            )
                                        };
                                        if nat_translation_required {
                                            if !l4_present {
                                                let is_non_first =
                                                    crate::afxdp::frame::frame_is_non_first_fragment(
                                                        packet_frame,
                                                        meta,
                                                    );
                                                if is_non_first {
                                                    telemetry
                                                        .counters
                                                        .record_nat_frag_untranslated_dropped();
                                                } else {
                                                    telemetry
                                                        .counters
                                                        .record_nat_flowless_untranslated_dropped();
                                                }
                                            } else {
                                                telemetry.counters
                                                    .record_nat_flowbacked_no_route_untranslated_dropped();
                                            }
                                            suppress_slow_path_reinject = true;
                                        }
                                    }
                                }
                            }
                            }
                        }
                        ForwardingDisposition::MissingNeighbor => {
                            // #6432: the arm's recycle-exactly-once invariant is
                            // encoded in the proven poll_stages::StageOutcome
                            // ownership enum instead of five hand-maintained
                            // `scratch_recycle.push + continue` pairs. Every
                            // terminal path of the arm produces the outcome and
                            // the SINGLE push + continue lives at the consumer
                            // below, so a future exit added to the arm cannot
                            // forget (or duplicate) the recycle. `Continue(())`
                            // falls through to the shared epilogue with
                            // `recycle_now` still owned by the caller (the
                            // pending_neigh buffer branch sets it false when it
                            // takes the frame).
                            // #10311: a buffered MissingNeighbor frame is owned
                            // by `pending_neigh` for translated replay. Keep
                            // that ownership disposition distinct from the
                            // decap/tunnel cases that still fall through to the
                            // shared slow-path gate below.
                            let missing_neighbor_outcome: StageOutcome<()> = 'missing_neighbor: {
                                // #10683: unresolved-neighbor traffic must be
                                // fenced before probing, seeding a session, or
                                // entering the deferred retry queue.
                                if ForwardPacketMeta::from(meta)
                                    .l3_addrs_unfiltered()
                                    .is_some_and(|(source, destination)| {
                                        worker_ctx
                                            .forwarding
                                            .bindless_ipsec_selector_fence
                                            .matches_with_nat(source, destination, decision.nat)
                                    })
                                {
                                    dbg_count!(telemetry.dbg.policy_deny += 1);
                                    telemetry.counters.record_transit_ipsec_fence_drop();
                                    break 'missing_neighbor StageOutcome::RecycleAndContinue;
                                }
                                dbg_count!(telemetry.dbg.missing_neigh += 1);
                                // #19213: an IPsec xfrmi (`secure_tunnel == true`,
                                // `ARPHRD_NONE`) is recorded in `lladdrless_egress`,
                                // carries `tunnel_endpoint_id == 0`, has no L2
                                // address, and has no AF_XDP binding, so slow-path
                                // `Adjudicated` q0 reinject to the kernel XFRM
                                // stack is its sole egress path.
                                let egress_is_lladdrless = decision.resolution.tunnel_endpoint_id
                                    == 0
                                    && worker_ctx
                                        .forwarding
                                        .lladdrless_egress
                                        .contains(&decision.resolution.egress_ifindex);
                                let lladdrless_main_admitted = egress_is_lladdrless
                                    && decision.install_table_domain == 0
                                    && decision
                                        .nat
                                        .rewrite_dst
                                        .or_else(|| flow.as_ref().map(|f| f.dst_ip))
                                        .or_else(|| {
                                            crate::afxdp::tx::dispatch::slow_path_l3_dst_ip(
                                                packet_frame,
                                                meta,
                                            )
                                        })
                                        .is_some_and(|dst| {
                                            crate::afxdp::forwarding::direct_main_table_resolves_lladdrless_egress(
                                                worker_ctx.forwarding,
                                                dst,
                                                decision.resolution.egress_ifindex,
                                            )
                                        });
                                if egress_is_lladdrless && session_ingress_zone.is_some() {
                                    // #19213: an established session hit whose egress
                                    // is an ARPHRD_NONE xfrmi already passed session-
                                    // hit policy/NAT revalidation and TTL=1 checks,
                                    // and carries its committed NAT decision.
                                    if !lladdrless_main_admitted {
                                        // Non-MAIN / VRF / next-table: fail closed at
                                        // the shared slow-path identity boundary.
                                        missing_neighbor_slow_path_decision = Some(decision);
                                        break 'missing_neighbor StageOutcome::Continue(());
                                    }
                                    if !evaluate_lladdrless_egress_output_filter(
                                        &worker_ctx.ident,
                                        packet_frame,
                                        meta,
                                        &decision,
                                        worker_ctx.forwarding,
                                        flow.as_ref(),
                                        session_ingress_zone,
                                        now_ns,
                                        worker_ctx.event_stream,
                                        Some(ForwardRejectReply {
                                            tx_pipeline: &mut binding.tx_pipeline,
                                            counters: telemetry.counters,
                                        }),
                                    ) {
                                        record_exception(
                                            worker_ctx.recent_exceptions,
                                            &worker_ctx.ident,
                                            "transit_output_filter_drop",
                                            desc.len,
                                            Some(meta),
                                            None,
                                            worker_ctx.forwarding,
                                        );
                                        break 'missing_neighbor StageOutcome::RecycleAndContinue;
                                    }
                                    match check_and_record_lladdrless_overlap_9950(
                                        worker_ctx.forwarding,
                                        decision,
                                        overlap_pre_9950,
                                        now_ns,
                                        telemetry.counters,
                                    ) {
                                        Ok(admissions) => {
                                            overlap_admission_9950 = admissions;
                                        }
                                        Err(()) => {
                                            break 'missing_neighbor StageOutcome::RecycleAndContinue;
                                        }
                                    }
                                    lladdrless_session_hit_admitted = true;
                                    missing_neighbor_slow_path_decision = Some(decision);
                                    break 'missing_neighbor StageOutcome::Continue(());
                                }
                                // #919/#922: zero-allocation ID-native zone
                                // resolution. Computed at the TOP of the arm so
                                // the #1913 policy gate below can run BEFORE the
                                // negative-cache fast-fail / resolver enqueue.
                                //
                                // #3021: resolve the LOGICAL ingress ifindex first
                                // (see the ForwardCandidate arm above) so a VLAN
                                // subinterface evaluates its OWN ingress zone, not
                                // the parent's first-subinterface zone.
                                let ingress_logical = resolve_ingress_logical_ifindex(
                                    worker_ctx.forwarding,
                                    meta.ingress_ifindex as i32,
                                    meta.ingress_vlan_id,
                                )
                                .unwrap_or(meta.ingress_ifindex as i32);
                                // #6458 V2: same owner-RG binding as the
                                // ForwardCandidate session-miss gate above —
                                // a zone-encoded fabric stamp is honored here
                                // only when the decision's owner RG is
                                // forwarding-active locally.
                                // Preserve the un-gated arrival stamp for the
                                // fragment-cache key, matching the ordinary
                                // session-install path.
                                let frag_authority_zone_override =
                                    ingress_zone_override.or(ambiguous_zone);
                                let frag_authority_nat_scope_ifindex =
                                    ingress_nat_scope_ifindex.or(ambiguous_scope_ifindex);
                                let ingress_zone_override = admission_zone_override(
                                    worker_ctx.forwarding,
                                    worker_ctx.ha_state,
                                    now_secs,
                                    ingress_zone_override,
                                    ambiguous_zone,
                                    decision.resolution,
                                );
                                // #14663 leg 3b: rejected fabric stamp must not steer BA.
                                if ingress_zone_override.is_none() {
                                    meta.fabric_ingress_ifindex = 0;
                                }
                                let (from_zone_id, to_zone_id) =
                                    zone_pair_ids_for_flow_with_override(
                                        worker_ctx.forwarding,
                                        ingress_logical,
                                        ingress_zone_override,
                                        decision.resolution.egress_ifindex,
                                    );
                                // Borrow zone names as &str (no clone) for the
                                // string-typed downstream NAT helpers.
                                let from_zone: &str = worker_ctx
                                    .forwarding
                                    .zone_id_to_name
                                    .get(&from_zone_id)
                                    .map(|s| s.as_str())
                                    .unwrap_or("");
                                let to_zone: &str = worker_ctx
                                    .forwarding
                                    .zone_id_to_name
                                    .get(&to_zone_id)
                                    .map(|s| s.as_str())
                                    .unwrap_or("");
                                // #5174: the MissingNeighbor arm never ran NAT64
                                // classification — that lives in the ForwardCandidate
                                // session-miss branch (`nat64.allocate_source` ->
                                // `decision.nat = Nat64State::forward_decision`), gated
                                // on disposition==ForwardCandidate + Permit. So a NAT64
                                // flow whose extracted-IPv4 next-hop is UNRESOLVED
                                // reaches here with `decision.nat` still default
                                // (rewrite_dst == None, nat64 == false): without this
                                // its policy would evaluate on the SYNTHETIC IPv6 dst
                                // and its seed/replay would forward the UNTRANSLATED
                                // IPv6 frame to the IPv4 gateway. Re-classify the
                                // destination (a cheap, pure dest-only lookup;
                                // source-eligibility / RFC 6146 §3.5 hairpin was already
                                // enforced by the pre-routing classify in the
                                // session-miss block — which is exactly why the route
                                // resolved to the IPv4 next-hop). `Some(dst_v4)` marks a
                                // NAT64 MissingNeighbor flow: policy is matched on the
                                // extracted IPv4 dst below (the #2358 cross-family
                                // tuple), and a PERMITTED such flow is handled
                                // fail-closed (probe + drop, NO seed/buffer) so it
                                // recovers via the ForwardCandidate path once the
                                // neighbor resolves. Full buffer-and-translate parity
                                // (zero cold-start loss) is deferred to a follow-up —
                                // the cross-family v6->v4 replay the cold-path lacks is
                                // why this is fail-closed, not buffered.
                                // #17031: dest-only re-classify via the
                                // shared transit_policy helper (was a
                                // line-for-line copy of the NoRoute one).
                                let nat64_dst_v4 = flow.as_ref().and_then(|f| {
                                    nat64_dest_only_v4(
                                        worker_ctx.forwarding,
                                        &decision.nat,
                                        f.dst_ip,
                                    )
                                });
                                // #10267/#13974: preserve the complete admitted
                                // policy result until the MissingNeighbor seed
                                // is installed; retry never re-installs it.
                                let mut seed_policy_result = None;
                                // #1913 (Codex r2/r3): evaluate policy for the
                                // MissingNeighbor cold path BEFORE any forwarding
                                // OR neighbor-resolution side-effect. The
                                // MissingNeighbor arm has its OWN policy
                                // evaluation (the main deny→PolicyDenied
                                // conversion lives only in the ForwardCandidate
                                // branch). A DENY must exit here so a denied flow
                                // never enqueues the shared resolver / fires a
                                // kernel ARP/NDP probe (network traffic for a
                                // flow policy says to drop, repeated per packet
                                // since denied frames are not buffered), never
                                // runs the negative-cache fast-fail, never seeds
                                // a session, never buffers in pending_neigh, and
                                // never reaches the slow-path reinject gate.
                                // `MissingNeighbor` is slow-path-eligible, so
                                // without this conversion a denied unresolved-
                                // neighbor cold-path packet was forwarded by the
                                // kernel FIB (a zone-policy bypass). The cold-path
                                // histogram samples this eval (session-install
                                // slow path).
                                // #19226: established session hits already passed
                                // `revalidate_existing_session` (policy + SNAT
                                // revalidation) and TTL=1 checks on the
                                // session-hit arm; skip cold-path miss policy
                                // evaluation (which otherwise wrongly drops
                                // reverse session hits under default-deny).
                                if session_ingress_zone.is_some() {
                                } else if let Some(flow) = flow.as_ref() {
                                    let (cp_sample_tag, cp_t_in) = {
                                        let cp = &mut binding.cold_path;
                                        cp.sample_phase = cp.sample_phase.wrapping_add(1);
                                        let tag = (cp.sample_phase
                                            & worker_ctx.cold_path_sample_mask)
                                            == 0;
                                        let t = if tag {
                                            crate::afxdp::cold_path_hist::sample_tsc_start()
                                        } else {
                                            0
                                        };
                                        (tag, t)
                                    };
                                    // #2345: MissingNeighbor cold path must match
                                    // the SAME post-translation destination tuple as
                                    // the ForwardCandidate path above so a denied
                                    // (or permitted) verdict is identical whether or
                                    // not the next-hop neighbor is already resolved.
                                    // The session-miss block's `effective_resolution_target`
                                    // is out of scope here, so reconstruct the
                                    // post-translation dst tuple from the merged
                                    // `decision.nat`:
                                    //   - DNAT / static-DNAT / inbound NPTv6 each
                                    //     populate `decision.nat.rewrite_dst` (set at
                                    //     the decision build as `nptv6_nat.or(
                                    //     pre_routing_dnat)`), so the translated
                                    //     internal dst is used; only port-based DNAT
                                    //     also sets `rewrite_dst_port`.
                                    //   - NAT64 (#5174): `nat64_dst_v4` (computed at
                                    //     the top of this arm via `classify_ipv6_dest`)
                                    //     carries the extracted IPv4 destination when
                                    //     the flow is a NAT64 MissingNeighbor flow, so
                                    //     policy matches the SAME post-translation
                                    //     (V6 src, V4 dst) tuple the ForwardCandidate
                                    //     path matches (#2358) instead of the synthetic
                                    //     IPv6 dst. `decision.nat.rewrite_dst` is still
                                    //     None in this arm (the NAT64 forward decision
                                    //     is built only in the ForwardCandidate branch),
                                    //     which is why the extracted dst is recovered
                                    //     from a fresh classify rather than the merged
                                    //     `decision.nat`.
                                    // Both halves fall back to the original dst/port
                                    // when no inbound destination translation applies.
                                    let (policy_dst_ip, policy_dst_port) =
                                        post_translation_policy_dst(
                                            nat64_dst_v4,
                                            &decision.nat,
                                            flow.dst_ip,
                                            flow.forward_key.dst_port,
                                        );
                                    // #3020: same ICMP type/code extraction as the
                                    // ForwardCandidate path so a denied/permitted
                                    // verdict for an icmp-type-constrained term
                                    // (`junos-icmp-ping`) is identical whether or not the
                                    // next-hop neighbor is already resolved.
                                    let policy_icmp = policy_packet_icmp(packet_frame, meta);
                                    let policy_result = evaluate_policy_result_with_icmp_at(
                                        &worker_ctx.forwarding.policy,
                                        from_zone_id,
                                        to_zone_id,
                                        flow.src_ip,
                                        policy_dst_ip,
                                        flow.forward_key.protocol,
                                        flow.forward_key.src_port,
                                        policy_dst_port,
                                        policy_icmp,
                                        meta.pkt_len as u64,
                                        now_ns,
                                    );
                                    seed_policy_result = Some(policy_result);
                                    if cp_sample_tag {
                                        let t_out = crate::afxdp::cold_path_hist::sample_tsc_end();
                                        let q32 = binding.cold_path.ns_per_tsc_q32;
                                        if q32 != 0 {
                                            let delta_tsc = t_out.saturating_sub(cp_t_in);
                                            let raw_ns =
                                                ((delta_tsc as u128 * q32 as u128) >> 32) as u64;
                                            let baseline = binding.cold_path.wrapper_ns_baseline;
                                            let delta_ns = if raw_ns < baseline {
                                                binding.cold_path.wrapper_underflow_count = binding
                                                    .cold_path
                                                    .wrapper_underflow_count
                                                    .saturating_add(1);
                                                0
                                            } else {
                                                raw_ns - baseline
                                            };
                                            binding.cold_path.record_policy_sample_for_pass(
                                                &worker_ctx.forwarding.cold_path_slot_map,
                                                pass.held_pass,
                                                from_zone_id,
                                                to_zone_id,
                                                delta_ns,
                                            );
                                        }
                                    }
                                    if !matches!(policy_result.action, PolicyAction::Permit) {
                                        let owner_rg_id = owner_rg_for_resolution(
                                            worker_ctx.forwarding,
                                            decision.resolution,
                                        );
                                        // #2089/#11304/#3615: enqueue an explicit
                                        // reject reply FIRST, then emit truthful
                                        // policy-deny RT_FLOW. Plain `deny` stays
                                        // silent; a suppressed reject logs DENY,
                                        // not REJECT. `decision.nat` carries the
                                        // inbound dst translation (#2345/#3058); the
                                        // AppID is resolved from the POST-translation
                                        // dst port (#2520/#3058).
                                        let policy_app_id = resolve_policy_deny_app_id(
                                            &worker_ctx.forwarding.app_catalog,
                                            flow,
                                            policy_dst_port,
                                        );
                                        deny_reply_and_emit(
                                            &mut binding.tx_pipeline,
                                            worker_ctx.forwarding,
                                            worker_ctx.event_stream,
                                            binding.ifindex,
                                            packet_frame,
                                            meta,
                                            flow,
                                            telemetry.counters,
                                            &decision.nat,
                                            from_zone_id,
                                            to_zone_id,
                                            owner_rg_id,
                                            policy_result.policy_id,
                                            policy_result.action,
                                            policy_app_id,
                                            now_ns,
                                        );
                                        dbg_count!(telemetry.dbg.policy_deny += 1);
                                        decision.resolution.disposition =
                                            ForwardingDisposition::PolicyDenied;
                                        stage_flow_cache_deny_seed(
                                            &mut binding.flow.flow_cache,
                                            Some(flow),
                                            meta,
                                            validation,
                                            decision,
                                            owner_rg_id,
                                            from_zone_id,
                                            to_zone_id,
                                            policy_result.policy_counter_idx,
                                            worker_ctx
                                                .forwarding
                                                .policy
                                                .hit_counter_by_idx(
                                                    policy_result.policy_counter_idx,
                                                )
                                                .cloned(),
                                            Some(CachedPolicyDeny {
                                                action: policy_result.action,
                                                policy_id: policy_result.policy_id,
                                                application_id: policy_app_id,
                                                reply_allowed: true,
                                            }),
                                            crate::afxdp::frame::term_match_extra_from_frame(
                                                packet_frame,
                                                meta,
                                            )
                                            .to_static(),
                                            ingress_zone_override,
                                            now_ns,
                                            now_secs,
                                            worker_ctx,
                                        );
                                        record_forwarding_disposition(
                                            &worker_ctx.ident,
                                            DispositionCounters::Hot(telemetry.counters),
                                            decision.resolution,
                                            desc.len as u32,
                                            Some(meta),
                                            debug.as_ref(),
                                            worker_ctx.recent_exceptions,
                                            worker_ctx.last_resolution,
                                            worker_ctx.forwarding,
                                        );
                                        break 'missing_neighbor StageOutcome::RecycleAndContinue;
                                    }
                                    // #14668: Junos-default QR check on the
                                    // MissingNeighbor permit leg — drop
                                    // before any neighbor-resolution side
                                    // effect or seed, counted as illegal.
                                    if dns_illegal_reply_drop(
                                        worker_ctx.forwarding,
                                        flow,
                                        packet_frame,
                                        meta,
                                    ) {
                                        telemetry.counters.record_dns_illegal_reply_drop();
                                        break 'missing_neighbor StageOutcome::RecycleAndContinue;
                                    }
                                } else {
                                    // #4024: a FLOWLESS packet (non-first fragment /
                                    // no-L4) that resolves to MissingNeighbor still
                                    // carries FULL L3 identity — src/dst/protocol/
                                    // ingress+egress zones — so it MUST pass the zone
                                    // security policy BEFORE any neighbor-resolution
                                    // side-effect (neg-cache probe, #1769 resolver
                                    // enqueue, kernel ARP/NDP probe, pending_neigh
                                    // buffer) OR the trailing slow-path reinject.
                                    //
                                    // Before #4024 the flowless case fell through
                                    // here to the reinject path (documented as
                                    // "preserving the pre-#1913 behavior — a flowless
                                    // MissingNeighbor packet was always slow-path-
                                    // eligible"). That FAILED OPEN: under a `deny-all`
                                    // zone pair, a flowless fragment whose next-hop
                                    // neighbor was unresolved was FIB-reinjected and
                                    // the kernel forwarded it — a zone-policy bypass.
                                    // #3291 enforces zone policy on the flowless
                                    // ForwardCandidate arm but deferred MissingNeighbor
                                    // to "its own cold-path arm" (this one), whose
                                    // #1913 gate is `if let Some(flow)` and so never
                                    // fired for a flowless (flow == None) packet.
                                    //
                                    // `l3_session_flow_from_meta` rebuilds the L3
                                    // tuple the shim stamped even for a fragment; the
                                    // synthetic flow is evaluated with ports = 0 /
                                    // l4_present = false, so port-bearing application
                                    // terms fail closed while address/protocol/`any`
                                    // still match — parity with the #3291 flowless
                                    // ForwardCandidate gate and the #1913 flow-backed
                                    // gate above, with no over-gating of a permitted
                                    // flowless flow. `from_zone_id`/`to_zone_id` were
                                    // resolved at the top of this arm (MissingNeighbor
                                    // has a valid egress_ifindex). A deny is a SILENT
                                    // drop — a fragment has no L4 header to synthesize
                                    // a reject from — with a PolicyDeny event for
                                    // observability, then PolicyDenied so the trailing
                                    // #1913 reinject chokepoint drops it fail-closed.
                                    if let Some(mut l3_flow) =
                                        crate::afxdp::frame::l3_enforcement_flow_from_frame(
                                            packet_frame,
                                            meta,
                                        )
                                    {
                                        // #12905: a flowless packet carrying the
                                        // pre-routing destination rewrite must be
                                        // adjudicated on the POST-translation
                                        // destination — the SAME tuple the
                                        // ForwardCandidate flowless gate matches
                                        // (#2345 doctrine: the verdict must not
                                        // depend on whether the next-hop neighbor
                                        // happens to be resolved). The parked
                                        // decision replays this rewrite at TX.
                                        if let Some(translated_dst) = decision.nat.rewrite_dst {
                                            l3_flow.dst_ip = translated_dst;
                                            l3_flow.forward_key.dst_ip = translated_dst;
                                        }
                                        let policy_icmp = policy_packet_icmp(packet_frame, meta);
                                        // #10729 X2-F6: v6+AH evaluates as proto 51 (see the
                                        // ForwardCandidate flowless arm above).
                                        let policy_proto =
                                            crate::afxdp::frame::flowless_effective_protocol(
                                                packet_frame,
                                                meta,
                                            );
                                        let policy_result =
                                            crate::policy::evaluate_policy_result_l3_aware_at(
                                                &worker_ctx.forwarding.policy,
                                                from_zone_id,
                                                to_zone_id,
                                                l3_flow.src_ip,
                                                l3_flow.dst_ip,
                                                policy_proto,
                                                0,
                                                0,
                                                policy_icmp,
                                                meta.pkt_len as u64,
                                                // L4 header ABSENT — port-bearing app
                                                // terms fail closed.
                                                false,
                                                now_ns,
                                            );
                                        if !matches!(policy_result.action, PolicyAction::Permit) {
                                            let owner_rg_id = owner_rg_for_resolution(
                                                worker_ctx.forwarding,
                                                decision.resolution,
                                            );
                                            emit_policy_deny_event(
                                                worker_ctx.event_stream,
                                                &l3_flow,
                                                &decision.nat,
                                                meta,
                                                from_zone_id,
                                                to_zone_id,
                                                owner_rg_id,
                                                policy_result.policy_id,
                                                policy_result.action,
                                                // No L4 port for a flowless packet →
                                                // no AppID.
                                                0,
                                                // #3615: a flowless deny is ALWAYS a
                                                // silent drop — no reply can be
                                                // synthesized — so a `reject` term
                                                // logs the truthful DENY.
                                                false,
                                                now_ns,
                                            );
                                            dbg_count!(telemetry.dbg.policy_deny += 1);
                                            decision.resolution.disposition =
                                                ForwardingDisposition::PolicyDenied;
                                            record_forwarding_disposition(
                                                &worker_ctx.ident,
                                                DispositionCounters::Hot(telemetry.counters),
                                                decision.resolution,
                                                desc.len as u32,
                                                Some(meta),
                                                debug.as_ref(),
                                                worker_ctx.recent_exceptions,
                                                worker_ctx.last_resolution,
                                                worker_ctx.forwarding,
                                            );
                                            break 'missing_neighbor StageOutcome::RecycleAndContinue;
                                        }
                                        // #6122/#10679: an untranslated flowless
                                        // MissingNeighbor packet has no
                                        // translation decision for retry.
                                        // #12905: a packet whose decision already
                                        // carries the safe address-only
                                        // destination rewrite skips this fence's
                                        // destination half — the parked decision
                                        // replays the rewrite at retry TX, so
                                        // only the source side can leak. Keep
                                        // policy precedence, then preserve
                                        // Pref64 attribution before the
                                        // same-family fence.
                                        // A blanket-only masquerade is not proof
                                        // that this tail can be translated
                                        // without a session (#10957); preserve
                                        // its no-session reassembly park path.
                                        let is_non_first =
                                            crate::afxdp::frame::frame_is_non_first_fragment(
                                                packet_frame,
                                                meta,
                                            );
                                        if record_untranslated_pref64_drop(
                                            packet_frame,
                                            meta,
                                            worker_ctx.forwarding,
                                            telemetry.counters,
                                        ) {
                                            record_forwarding_disposition(
                                                &worker_ctx.ident,
                                                DispositionCounters::Hot(telemetry.counters),
                                                decision.resolution,
                                                desc.len as u32,
                                                Some(meta),
                                                debug.as_ref(),
                                                worker_ctx.recent_exceptions,
                                                worker_ctx.last_resolution,
                                                worker_ctx.forwarding,
                                            );
                                            break 'missing_neighbor
                                                StageOutcome::RecycleAndContinue;
                                        }
                                        let nat_translation_required = if fragment_association_hit {
                                            false
                                        } else if decision.nat.rewrite_dst.is_some() {
                                            // #12905: mirror the ForwardCandidate
                                            // translated fence — the destination
                                            // rewrite is applied and carried by
                                            // the decision the park buffers, so
                                            // only source-side translation can
                                            // still require the drop.
                                            flowless_source_nat_requires_translation(
                                                worker_ctx.forwarding,
                                                &l3_flow,
                                                meta,
                                                policy_icmp,
                                                ingress_nat_scope_ifindex,
                                                from_zone_id,
                                                to_zone_id,
                                                decision.resolution.egress_ifindex,
                                                now_ns,
                                            )
                                        } else if is_non_first {
                                            session_gated_reverse_fragment_requires_nat_translation(
                                                worker_ctx.forwarding,
                                                &*sessions,
                                                worker_ctx.shared_owner_rg_indexes,
                                                &l3_flow,
                                                meta,
                                                now_ns,
                                            ) || flowless_nat_rule_possible(
                                                worker_ctx.forwarding,
                                                &l3_flow,
                                                meta,
                                                policy_icmp,
                                                ingress_zone_override,
                                                ingress_nat_scope_ifindex,
                                                from_zone_id,
                                                to_zone_id,
                                                decision.resolution.egress_ifindex,
                                                true,
                                            )
                                        } else {
                                            flowless_requires_nat_translation(
                                                worker_ctx.forwarding,
                                                &l3_flow,
                                                meta,
                                                policy_icmp,
                                                ingress_zone_override,
                                                ingress_nat_scope_ifindex,
                                                from_zone_id,
                                                to_zone_id,
                                                decision.resolution.egress_ifindex,
                                                now_ns,
                                            )
                                        };
                                        if nat_translation_required {
                                            if is_non_first {
                                                telemetry
                                                    .counters
                                                    .record_nat_frag_untranslated_dropped();
                                            } else {
                                                telemetry
                                                    .counters
                                                    .record_nat_flowless_untranslated_dropped();
                                            }
                                            record_forwarding_disposition(
                                                &worker_ctx.ident,
                                                DispositionCounters::Hot(telemetry.counters),
                                                decision.resolution,
                                                desc.len as u32,
                                                Some(meta),
                                                debug.as_ref(),
                                                worker_ctx.recent_exceptions,
                                                worker_ctx.last_resolution,
                                                worker_ctx.forwarding,
                                            );
                                            break 'missing_neighbor
                                                StageOutcome::RecycleAndContinue;
                                        }
                                    }
                                    // Flowless permit with no matching NAT fence
                                    // (or no derivable L3 tuple) still falls
                                    // through to neighbor resolution / reinject;
                                    // ordinary no-NAT flowless traffic remains
                                    // forwardable.
                                }
                                // #1651 B3: dead-host fast-fail gate. Runs at
                                // the very top of the MissingNeighbor arm,
                                // BEFORE the kernel probe, session seed, and
                                // pending_neigh buffer, so a dead host never
                                // consumes a queue slot, fires a probe, or
                                // creates a MissingNeighborSeed session.
                                //
                                // Resolved-neighbor-wins (RTM_NEWNEIGH
                                // invalidation): check static then dynamic
                                // neighbors FIRST (same order as
                                // retry_pending_neigh / lookup_neighbor_entry).
                                // If the dst is now resolved, drop any stale
                                // negative entry and fall through to normal
                                // forwarding. Otherwise, if it is still
                                // negatively cached + un-expired, recycle the
                                // frame immediately.
                                // #1912: key the OUTER-hop neighbor
                                // resolution side-effects (ARP/NDP probe,
                                // #1769 resolver enqueue, neg-cache,
                                // resolved-wins, already-probing dedup) by the
                                // OUTER transport's L3 egress ifindex, not the
                                // tunnel logical ifindex. For a non-tunnel
                                // resolution this equals
                                // decision.resolution.egress_ifindex so the
                                // path is byte-identical; for a tunnel-marked
                                // decision (next_hop = outer hop) it is the
                                // outer transport egress where the outer
                                // neighbor is actually keyed (a VLAN outer
                                // transport keys on the L3 subif, not the VLAN
                                // parent / tx_ifindex). Computed once per cold
                                // packet on this arm.
                                // #19213 / #11326: a VRF/FBF-stamped or default-
                                // instance `next-table`-resolved packet targeting
                                // an ARPHRD_NONE xfrmi cannot resolve an L2 neighbor
                                // and cannot preserve its table/iif identity across
                                // the generic MAIN-table xpf-usp1 TUN. Skip session
                                // seeding, ARP probing, and pending_neigh buffering
                                // so the shared slow-path boundary drops it
                                // fail-closed with `slow_path_ingress_identity_lost`
                                // without leaking a session or NAT slot. Note:
                                // `persistent_inbound_lease_key` has NOT been
                                // acquired yet (acquisition happens only after
                                // `pending_installed`), so discard it without
                                // rolling back any lease hold.
                                if egress_is_lladdrless && !lladdrless_main_admitted {
                                    let _ = persistent_inbound_lease_key.take();
                                    missing_neighbor_slow_path_decision = Some(decision);
                                    break 'missing_neighbor StageOutcome::Continue(());
                                }
                                // #19213 / #14642: handle TTL=1 / Hop Limit=1 BEFORE
                                // SNAT allocation and session seeding on direct-MAIN
                                // lladdrless xfrmi traffic so ICMP Time Exceeded
                                // reaches the real pre-NAT client (and GRE-decapped
                                // inners are suppressed without reinjection).
                                if egress_is_lladdrless
                                    && matches!(
                                        packet_ttl_would_expire(packet_frame, meta),
                                        Some(true)
                                    )
                                {
                                    let _ = persistent_inbound_lease_key.take();
                                    if let Some(flow) = flow.as_ref()
                                        && let Some(request) = build_local_time_exceeded_request(
                                            packet_frame,
                                            desc,
                                            meta,
                                            &worker_ctx.ident,
                                            flow,
                                            worker_ctx.forwarding,
                                            worker_ctx.event_stream,
                                            worker_ctx.dynamic_neighbors,
                                            worker_ctx.ha_state,
                                            now_secs,
                                            telemetry.counters,
                                        )
                                    {
                                        binding.scratch.scratch_forwards.push(request);
                                        lladdrless_te_forwarded = true;
                                        break 'missing_neighbor StageOutcome::Continue(());
                                    }
                                    break 'missing_neighbor StageOutcome::RecycleAndContinue;
                                }
                                let neigh_if = outer_neighbor_ifindex(
                                    worker_ctx.forwarding,
                                    Some(worker_ctx.dynamic_neighbors),
                                    &decision.resolution,
                                );
                                if !egress_is_lladdrless
                                    && let Some(next_hop) = decision.resolution.next_hop
                                {
                                    let neg_key = (neigh_if, next_hop);
                                    // neg_neigh_gate runs the resolved-wins
                                    // probe (static neighbors THEN dynamic,
                                    // same order as retry_pending_neigh /
                                    // lookup_neighbor_entry) and the TTL check.
                                    // Returns true ⇒ fast-fail this packet.
                                    let fast_fail = neg_neigh_gate(
                                        &mut binding.neg_neigh_cache,
                                        &neg_key,
                                        now_ns,
                                        || {
                                            worker_ctx.forwarding.neighbors.contains_key(&neg_key)
                                                || worker_ctx
                                                    .dynamic_neighbors
                                                    .get(&neg_key)
                                                    .is_some()
                                        },
                                    );
                                    if fast_fail {
                                        dbg_count!(telemetry.dbg.neg_neigh_fast_fail += 1);
                                        // #1782: promote the debug counter to a
                                        // real per-binding atomic so the
                                        // cold-start capture can read it from
                                        // Prometheus. Single Relaxed fetch_add
                                        // on the existing discard path — no new
                                        // hot-path work, no behavior change.
                                        binding
                                            .live
                                            .neg_neigh_fast_fail
                                            .fetch_add(1, Ordering::Relaxed);
                                        // #1769: the negative gate suppresses
                                        // the probe + buffer below, so a dst
                                        // that lost its dynamic entry (transient
                                        // FAILED/DELNEIGH or a dropped good
                                        // RTM_NEWNEIGH) would blackhole for the
                                        // full 3s TTL with nothing nudging it
                                        // back. Route it through the shared
                                        // resolver: a single-key RTM_GETNEIGH
                                        // off the hot path caches a confirmed
                                        // REACHABLE/PERMANENT lladdr (epoch-
                                        // guarded) or probes to force kernel
                                        // revalidation on a DELAY/STALE one.
                                        // Per-key rate-limited in the resolver
                                        // thread, so a SYN storm fires at most
                                        // one GET/probe per key per window. The
                                        // hot path only pays a non-blocking
                                        // try_send here (not per-packet — this
                                        // arm fires only on the negative fast-
                                        // fail).
                                        // Per-key rate-limited (the resolver
                                        // coalesces per-key anyway) so a
                                        // dead-host SYN storm does NOT clone +
                                        // try_send per fast-failed packet. See
                                        // try_enqueue_resolver.
                                        if let Some(resolver) = worker_ctx.neighbor_resolver {
                                            let is_priority = worker_ctx
                                                .forwarding
                                                .is_priority_neighbor_key(&neg_key);
                                            try_enqueue_resolver_with_priority(
                                                resolver,
                                                &mut binding.resolver_enqueue_throttle,
                                                &worker_ctx.forwarding.ifindex_to_name,
                                                neg_key,
                                                is_priority,
                                                now_ns,
                                            );
                                        }
                                        // Fresh RX descriptor → recycle via
                                        // scratch_recycle + continue, matching
                                        // the source-NAT-failure discard
                                        // pattern. The continue skips the
                                        // recycle_now epilogue and the
                                        // session-seed/buffer below.
                                        break 'missing_neighbor StageOutcome::RecycleAndContinue;
                                    }
                                }
                                // #14661: NO packet in this arm probes here.
                                // NAT64-required flows are fail-closed dropped
                                // below; flowless packets never seed; and a
                                // flow-backed seed must first survive the
                                // NPTv6-Untranslatable, SNAT-allocation, and
                                // final composed-NAT fence gates below. The
                                // single admitted probe is deferred to the
                                // committed-seed site (probe_admitted_14661);
                                // only the throttle record is kept here, so a
                                // discarded packet emits no wire probe and a
                                // permitted seed probes exactly once.
                                let suppress_neighbor_probe_14661 =
                                    session_ingress_zone.is_none() || nat64_dst_v4.is_some();
                                // Send ARP/NDP solicitation via RAW socket (not XSK)
                                // so the reply goes through the kernel's normal RX
                                // path (cpumap_or_pass), bypassing XSK fill ring issues.
                                // Native frames are retained below for userspace
                                // retry after the kernel probe; GRE-decapped
                                // frames cannot use that buffer and their TUN
                                // copies are refused at the final identity gate.
                                // Trigger ARP/NDP resolution via kernel netlink.
                                // Adding an INCOMPLETE neighbor entry makes the
                                // kernel send its own ARP/NDP solicitation through
                                // the normal stack, which correctly handles VLAN
                                // tagging and TX offload. The netlink monitor then
                                // picks up the resolved entry instantly.
                                let mut probe_budget_refused_19232 = false;
                                if !egress_is_lladdrless
                                    && let Some(next_hop) = decision.resolution.next_hop
                                {
                                    // #1912: tunnel-marked decisions are NEVER
                                    // buffered in pending_neigh (R-E), and the
                                    // per-hop neg-cache arms only on a
                                    // pending_neigh timeout (neighbor_dispatch.rs
                                    // neg_neigh_record), so for an unresolved
                                    // OUTER hop the top-of-arm neg fast-fail can
                                    // never arm and suppress this block. The
                                    // outer-hop probe + resolver are therefore
                                    // gated by the per-(neigh_if, next_hop)
                                    // resolver_enqueue_throttle window below.
                                    //
                                    // outer_if_distinct: true only when this is a
                                    // tunnel decision whose outer transport
                                    // RESOLVED to a real L3 egress distinct from
                                    // the tunnel logical ifindex. If
                                    // outer_neighbor_ifindex fell back to
                                    // egress_ifindex (endpoint vanished / outer
                                    // egress <= 0 — unreachable within the
                                    // single-threaded worker loop, but explicit),
                                    // neigh_if == egress_ifindex == tunnel logical;
                                    // probing / RTM_GETNEIGH on the GRE logical
                                    // iface is the useless pre-#1912 behavior, so
                                    // skip it (Copilot #1912 r1 Low).
                                    let tunnel_marked = decision.resolution.tunnel_endpoint_id != 0;
                                    let outer_if_distinct = tunnel_marked
                                        && neigh_if > 0
                                        && neigh_if != decision.resolution.egress_ifindex;
                                    let throttle_key = (neigh_if, next_hop);
                                    // For a tunnel decision, gate BOTH the kernel
                                    // ARP probe AND the resolver enqueue behind
                                    // ONE throttle window so a SYN flood to a
                                    // flushed outer hop fires at most one
                                    // probe + enqueue per outer key per window
                                    // (else trigger_kernel_arp_probe — a raw
                                    // socket open/setsockopt/sendto/close — would
                                    // run per packet; AGY #1912 r1 High).
                                    // Apply the rate limit to every unresolved
                                    // neighbor, not only distinct tunnel outer
                                    // hops. Capacity and NAT64 misses are not
                                    // retained in pending_neigh, so key dedup
                                    // alone otherwise permits a syscall per RX.
                                    let is_probe_throttled = probe_throttled(
                                        &binding.resolver_enqueue_throttle,
                                        &throttle_key,
                                        now_ns,
                                    );
                                    // Only spawn ping if we don't already have a
                                    // pending probe for this (ifindex, hop).
                                    // #1771 §2.2: pending_neigh is keyed by
                                    // (egress_ifindex, next_hop), so the
                                    // "already probing this hop" dedup is a
                                    // direct contains_key (was an O(n) iter scan).
                                    // #1912: dedup + iface lookup on the OUTER
                                    // L3 egress (neigh_if), not the tunnel
                                    // logical ifindex. For a non-tunnel flow
                                    // neigh_if == egress_ifindex so the dedup is
                                    // byte-identical; for a tunnel flow
                                    // pending_neigh never holds the key (R-E), so
                                    // the per-window throttle is the probe-storm
                                    // bound instead.
                                    let already_probing =
                                        binding.pending_neigh.contains_key(&(neigh_if, next_hop));
                                    // Suppress the probe for a tunnel decision
                                    // with NO distinct outer egress: neigh_if
                                    // would be the tunnel logical ifindex and the
                                    // probe would bind to the GRE iface (no ARP —
                                    // the useless pre-#1912 behavior). For a
                                    // non-tunnel flow tunnel_marked is false so
                                    // this never suppresses (byte-identical).
                                    let tunnel_without_outer = tunnel_marked && !outer_if_distinct;
                                    let is_priority_hop = worker_ctx
                                        .forwarding
                                        .is_priority_neighbor_key(&throttle_key);
                                    let at_pending_cap = !tunnel_marked
                                        && owned_packet_frame.is_none()
                                        && !already_probing
                                        && binding.pending_neigh.len()
                                            >= binding.pending_neigh_cap;
                                    if !already_probing
                                        && !is_probe_throttled
                                        && !tunnel_without_outer
                                        && !suppress_neighbor_probe_14661
                                        && (!at_pending_cap || is_priority_hop)
                                    {
                                        if try_trigger_budgeted_kernel_probe(
                                            &mut binding.neigh_probe_budget,
                                            worker_ctx.forwarding,
                                            worker_ctx.dynamic_neighbors,
                                            throttle_key,
                                            false,
                                            now_ns,
                                        ) == ProbeAttemptOutcome::BudgetDenied
                                        {
                                            probe_budget_refused_19232 = true;
                                        }
                                    }
                                    // #1912: for a tunnel-marked MissingNeighbor
                                    // with a DISTINCT resolved outer egress (e.g.
                                    // GRE outer hop), ALSO drive the #1769
                                    // resolver on the OUTER L3 egress, not only on
                                    // the neg-cache fast-fail. A freshly-flushed
                                    // outer hop has no negative entry, so without
                                    // this only the one-shot kernel ARP probe
                                    // fires; the resolver hardens the STALE/DELAY
                                    // outer-entry case via RTM_GETNEIGH. The frame
                                    // is STILL NOT buffered (R-E), so no
                                    // plaintext-leak window opens. try_enqueue_-
                                    // resolver re-reads the SAME throttle entry
                                    // and bumps it once, so the probe above and
                                    // this enqueue share one window per key.
                                    if outer_if_distinct
                                        && !is_probe_throttled
                                        && !suppress_neighbor_probe_14661
                                        && !probe_budget_refused_19232
                                    {
                                        if let Some(resolver) = worker_ctx.neighbor_resolver {
                                            try_enqueue_resolver_with_priority(
                                                resolver,
                                                &mut binding.resolver_enqueue_throttle,
                                                &worker_ctx.forwarding.ifindex_to_name,
                                                throttle_key,
                                                is_priority_hop,
                                                now_ns,
                                            );
                                        } else {
                                            let _ = note_kernel_probe(
                                                &mut binding.resolver_enqueue_throttle,
                                                &worker_ctx.forwarding.ifindex_to_name,
                                                throttle_key,
                                                now_ns,
                                            );
                                        }
                                    } else if !tunnel_marked
                                        && !already_probing
                                        && !is_probe_throttled
                                        && !probe_budget_refused_19232
                                    {
                                        // Capacity/NAT64 misses aren't retained
                                        // in pending_neigh. Record the probe
                                        // attempt, including syscall failure, to
                                        // bound subsequent raw-socket work.
                                        let _ = note_kernel_probe(
                                            &mut binding.resolver_enqueue_throttle,
                                            &worker_ctx.forwarding.ifindex_to_name,
                                            throttle_key,
                                            now_ns,
                                        );
                                    }
                                }
                                // #5174: NAT64 MissingNeighbor fail-closed. #14661:
                                // no wire probe fires for this discarded packet
                                // (suppressed above); only the throttle record
                                // remains, bounding later admitted probes. The
                                // cold-path seed + pending_neigh replay is SAME-FAMILY
                                // only — the replay `rewrite_forwarded_frame_in_place`
                                // does MAC/VLAN/NAT, NOT the v6->v4 cross-family NAT64
                                // rebuild. Seeding a plain-forward decision + buffering
                                // the IPv6 frame here would therefore TX the UNTRANSLATED
                                // IPv6 frame to the IPv4 gateway AND persist a broken,
                                // HA-synced `MissingNeighborSeed` session that poisons
                                // every subsequent packet (session-hit → non-NAT64
                                // decision). Drop this cold-start packet instead; the
                                // flow forwards correctly via the ForwardCandidate path
                                // (which builds the real NAT64 translation) on a later
                                // packet once the neighbor is resolved. Only a PERMITTED
                                // flow reaches here — a NAT64 deny already exited above
                                // with the normal PolicyDenied disposition, so this
                                // never probe-loops a denied flow. Buffer-and-translate
                                // parity (zero cold-start loss) is a deferred follow-up.
                                if nat64_dst_v4.is_some() {
                                    // #15948 (H36-02, fold 2): the
                                    // fail-closed drop must still
                                    // trigger resolution of the v4
                                    // egress hop — exactly ONE attempt
                                    // per throttle window. The early
                                    // arm recorded (key, now_ns) via
                                    // note_kernel_probe without sending
                                    // anything; claim_window_attempt
                                    // converts that record into a
                                    // deadline marker (now_ns + window,
                                    // unequal to any packet timestamp)
                                    // so same-timestamp batch packets
                                    // cannot each fire.
                                    if !egress_is_lladdrless
                                        && let Some(next_hop) = decision.resolution.next_hop
                                    {
                                        let key = (neigh_if, next_hop);
                                        if !binding.pending_neigh.contains_key(&key) {
                                            let _ = claim_window_attempt(
                                                &mut binding.resolver_enqueue_throttle,
                                                key,
                                                now_ns,
                                                || {
                                                    let is_priority = worker_ctx
                                                        .forwarding
                                                        .is_priority_neighbor_key(&key);
                                                    let outcome = try_trigger_budgeted_kernel_probe(
                                                        &mut binding.neigh_probe_budget,
                                                        worker_ctx.forwarding,
                                                        worker_ctx.dynamic_neighbors,
                                                        key,
                                                        false,
                                                        now_ns,
                                                    );
                                                    if outcome != ProbeAttemptOutcome::BudgetDenied
                                                        && let Some(resolver) =
                                                            worker_ctx.neighbor_resolver
                                                        && let Some(name) = worker_ctx
                                                            .forwarding
                                                            .ifindex_to_name
                                                            .get(&neigh_if)
                                                    {
                                                        resolver.enqueue_with_priority(
                                                            neigh_if,
                                                            next_hop,
                                                            name.clone(),
                                                            is_priority,
                                                        );
                                                    }
                                                },
                                            );
                                        }
                                    }
                                    dbg_count!(telemetry.dbg.nat64_missing_neigh_drop += 1);
                                    break 'missing_neighbor StageOutcome::RecycleAndContinue;
                                }
                                // Create the session NOW so the SYN-ACK (reverse
                                // direction) finds the forward NAT match and creates
                                // a reverse session. Without this, the SYN-ACK hits
                                // session miss → policy deny (no rule for WAN→LAN).
                                let mut pending_decision = decision;
                                let source_nat_release_key;
                                let source_nat_static;
                                // #2218: matched SNAT/static-SNAT rule counter
                                // for the seeded translated flow; incremented at
                                // the committed seed install below.
                                let source_nat_counter: Option<
                                    std::sync::Arc<crate::nat::NatRuleCounter>,
                                >;
                                // #1861 §5.3: true when the seed install was
                                // ATTEMPTED and refused (max_sessions). Gates
                                // the pending-neighbor buffering below: a
                                // refused seed's SNAT allocation was rolled
                                // back, so replaying the buffered frame after
                                // neighbor resolution would forward it on an
                                // unreserved NAT tuple with no session. Flow-
                                // less packets (no install attempted) keep
                                // buffering as before.
                                let mut seed_install_refused = false;
                                // #14661: probe-suppression state captured
                                // BEFORE the seed NAT composition below can
                                // reserve a pool identity. The deferred probe
                                // (if any) fires only after every later gate
                                // admits, using this pre-composition snapshot.
                                let probe_admitted_14661;
                                // #19226: only session MISSES compose fresh
                                // SNAT and install `MissingNeighborSeed`; an
                                // established session hit already carries its
                                // committed `decision` and must NOT overwrite
                                // its session row with `MissingNeighborSeed`
                                // and packet `tcp_flags` before
                                // `PendingNeighAdmission::Buffer`.
                                if session_ingress_zone.is_none()
                                    && let Some(flow) = flow.as_ref()
                                {
                                    // #1913 (Codex r2): policy was already
                                    // evaluated (and any DENY dropped+recycled)
                                    // above, BEFORE the kernel ARP probe. Only a
                                    // permitted flow reaches here, so the SNAT
                                    // allocation runs unconditionally for the
                                    // permitted MissingNeighbor flow. The
                                    // cold-path histogram sample is taken at the
                                    // early eval site above.
                                    {
                                        // #9034: carry the translated PORT too.
                                        let nat_match_flow = flow.with_destination(
                                            pending_decision.nat.rewrite_dst.unwrap_or(flow.dst_ip),
                                            pending_decision
                                                .nat
                                                .rewrite_dst_port
                                                .unwrap_or(flow.forward_key.dst_port),
                                        );
                                        // #1852: gate pool-mode SNAT allocation
                                        // for a non-first fragment (no L4 ports).
                                        let snat_non_first_fragment = {
                                            // SPARK-m6: verify L3 (see above).
                                            let l3 = verified_l3_or_stamp(
                                                packet_frame,
                                                meta.l3_offset,
                                                meta.addr_family,
                                            );
                                            l3 <= packet_frame.len()
                                                && is_non_first_fragment(
                                                    &packet_frame[l3..],
                                                    meta.addr_family,
                                                )
                                        };
                                        // #17021: NPTv6-to-SNAT composition is the
                                        // one helper the transit arm also uses
                                        // (session_glue::compose_outbound_source_nat),
                                        // so the seed carries the SAME composed NAT
                                        // decision regardless of ARP-resolution timing.
                                        match crate::afxdp::session_glue::compose_outbound_source_nat(
                                            worker_ctx.forwarding,
                                            pending_decision,
                                            &nat_match_flow,
                                            meta.ingress_ifindex as i32,
                                            meta.ingress_vlan_id,
                                            ingress_nat_scope_ifindex,
                                            &from_zone,
                                            &to_zone,
                                            pending_decision.resolution.egress_ifindex,
                                            now_ns,
                                            snat_non_first_fragment,
                                            policy_packet_icmp(packet_frame, meta),
                                            worker_id,
                                        ) {
                                            Ok(composed) => {
                                                pending_decision = composed.decision;
                                                source_nat_release_key =
                                                    composed.source_nat_release_key;
                                                source_nat_counter = composed.source_nat_counter;
                                                source_nat_static = composed.source_nat_static;
                                            }
                                            Err(
                                                crate::afxdp::session_glue::NatFailure::Untranslatable,
                                            ) => {
                                                break 'missing_neighbor
                                                    StageOutcome::RecycleAndContinue;
                                            }
                                            Err(
                                                crate::afxdp::session_glue::NatFailure::SourceNat(
                                                    failure,
                                                ),
                                            ) => {
                                                record_source_nat_failure(
                                                    telemetry,
                                                    worker_ctx,
                                                    meta,
                                                    flow,
                                                    from_zone_id,
                                                    to_zone_id,
                                                    desc.len,
                                                    &failure,
                                                );
                                                break 'missing_neighbor
                                                    StageOutcome::RecycleAndContinue;
                                            }
                                        }
                                    }
                                    // #10683: include the final composed NAT
                                    // tuple before installing the retry seed.
                                    // Undo any just-reserved source translation
                                    // when the selector fence rejects it.
                                    if ForwardPacketMeta::from(meta)
                                        .l3_addrs_unfiltered()
                                        .is_some_and(|(source, destination)| {
                                            worker_ctx
                                                .forwarding
                                                .bindless_ipsec_selector_fence
                                                .matches_with_nat(
                                                    source,
                                                    destination,
                                                    pending_decision.nat,
                                                )
                                        })
                                    {
                                        if let Some(release_key) = source_nat_release_key.as_ref() {
                                            rollback_source_nat_allocation_for_worker(
                                                &worker_ctx.forwarding.iface_nat_allocators,
                                                &worker_ctx.forwarding.source_nat_rules,
                                                release_key,
                                                pending_decision.nat,
                                                false,
                                                now_ns,
                                                worker_id,
                                            );
                                        }
                                        // #19299: no persistent inbound hold
                                        // was acquired before the selector
                                        // fence; discard the candidate key.
                                        let _ = persistent_inbound_lease_key.take();
                                        dbg_count!(telemetry.dbg.policy_deny += 1);
                                        telemetry.counters.record_transit_ipsec_fence_drop();
                                        break 'missing_neighbor StageOutcome::RecycleAndContinue;
                                    }
                                    // #19213: evaluate egress output firewall filter
                                    // (`filter_output_v4` / `filter_output_v6`) and
                                    // #9950 fragment overlap on direct-MAIN lladdrless
                                    // xfrmi misses using the post-SNAT tuple BEFORE
                                    // seeding the session. Roll back SNAT on drop and
                                    // clear the unacquired persistent lease key.
                                    if egress_is_lladdrless {
                                        if !evaluate_lladdrless_egress_output_filter(
                                            &worker_ctx.ident,
                                            packet_frame,
                                            meta,
                                            &pending_decision,
                                            worker_ctx.forwarding,
                                            Some(flow),
                                            session_ingress_zone,
                                            now_ns,
                                            worker_ctx.event_stream,
                                            Some(ForwardRejectReply {
                                                tx_pipeline: &mut binding.tx_pipeline,
                                                counters: telemetry.counters,
                                            }),
                                        ) {
                                            if let Some(release_key) =
                                                source_nat_release_key.as_ref()
                                            {
                                                rollback_source_nat_allocation_for_worker(
                                                    &worker_ctx.forwarding.iface_nat_allocators,
                                                    &worker_ctx.forwarding.source_nat_rules,
                                                    release_key,
                                                    pending_decision.nat,
                                                    false,
                                                    now_ns,
                                                    worker_id,
                                                );
                                            }
                                            let _ = persistent_inbound_lease_key.take();
                                            record_exception(
                                                worker_ctx.recent_exceptions,
                                                &worker_ctx.ident,
                                                "transit_output_filter_drop",
                                                desc.len,
                                                Some(meta),
                                                None,
                                                worker_ctx.forwarding,
                                            );
                                            break 'missing_neighbor
                                                StageOutcome::RecycleAndContinue;
                                        }
                                        match check_and_record_lladdrless_overlap_9950(
                                            worker_ctx.forwarding,
                                            pending_decision,
                                            overlap_pre_9950,
                                            now_ns,
                                            telemetry.counters,
                                        ) {
                                            Ok(admissions) => {
                                                overlap_admission_9950 = admissions;
                                            }
                                            Err(()) => {
                                                if let Some(release_key) =
                                                    source_nat_release_key.as_ref()
                                                {
                                                    rollback_source_nat_allocation_for_worker(
                                                        &worker_ctx.forwarding.iface_nat_allocators,
                                                        &worker_ctx.forwarding.source_nat_rules,
                                                        release_key,
                                                        pending_decision.nat,
                                                        false,
                                                        now_ns,
                                                        worker_id,
                                                    );
                                                }
                                                let _ = persistent_inbound_lease_key.take();
                                                break 'missing_neighbor
                                                    StageOutcome::RecycleAndContinue;
                                            }
                                        }
                                    }
                                    // #14661: every later gate (NPTv6
                                    // Untranslatable, SNAT allocation, final
                                    // composed-NAT fence) has admitted. Arm
                                    // the deferred probe; it fires below only
                                    // if the seed install commits.
                                    probe_admitted_14661 = true;
                                    let pending_resolution_target =
                                        crate::afxdp::session_glue::resolution_target_for_session(
                                            flow,
                                            pending_decision,
                                        );
                                    let pending_leak_incarnation =
                                        crate::afxdp::forwarding::leak_incarnation_for_resolution(
                                            worker_ctx.forwarding,
                                            pending_resolution_target,
                                            crate::afxdp::session_glue::install_table_name_for_session(
                                                worker_ctx.forwarding,
                                                pending_decision,
                                                pending_resolution_target,
                                            ),
                                        );
                                    // #17021: the seed goes through the SAME
                                    // forward-session metadata builder as the
                                    // transit install, so its stamped ingress
                                    // identity (#4983/#7096) and nat_scope
                                    // (#15176/#15948) cannot diverge again.
                                    let sess_meta =
                                        crate::afxdp::session_glue::forward_session_metadata(
                                            crate::afxdp::session_glue::ForwardMetaInput {
                                                forwarding: worker_ctx.forwarding,
                                                ingress_zone: from_zone_id,
                                                egress_zone: to_zone_id,
                                                ingress_ifindex: meta.ingress_ifindex,
                                                ingress_vlan_id: meta.ingress_vlan_id,
                                                ingress_nat_scope_ifindex,
                                                fabric_ingress: packet_fabric_ingress,
                                                decision: pending_decision,
                                                policy_result: seed_policy_result,
                                                nat64_reverse: None,
                                                owner_rg_id: None,
                                            },
                                        );
                                    let reuse_fits =
                                        if let Some(reuse_key) = owner_syn_reuse_key.as_ref() {
                                            sessions.can_admit_after_closing_tcp_pair_for_syn(
                                                1,
                                                reuse_key,
                                                meta.tcp_flags,
                                            )
                                        } else {
                                            sessions.can_admit(1)
                                        };
                                    let (pending_capacity_available, pressure_shed_sessions) =
                                        if reuse_fits {
                                            (true, crate::session::PressureShedSessions::new())
                                        } else {
                                            sessions.can_admit_new_flow(
                                                1,
                                                meta.protocol,
                                                meta.tcp_flags,
                                            )
                                        };
                                    // #17012: use the same cold victim teardown
                                    // as ForwardCandidate and the deferred retry.
                                    let shed_teardown_allowed = if pressure_shed_sessions.is_empty()
                                    {
                                        true
                                    } else {
                                        let session_map = binding.bpf_maps.session_map.handle();
                                        let current_ifindex = binding.ifindex;
                                        let flow_cache = &mut binding.flow.flow_cache;
                                        session_admission::teardown_pressure_shed_victims(
                                            sessions,
                                            pressure_shed_sessions,
                                            session_admission::ShedTeardownCtx {
                                                forwarding: worker_ctx.forwarding,
                                                session_map,
                                                conntrack_v4_fd,
                                                conntrack_v6_fd,
                                                worker_id,
                                                peer_worker_commands: worker_ctx
                                                    .peer_worker_commands,
                                                worker_commands_by_id: worker_ctx
                                                    .worker_commands_by_id,
                                                shared_sessions: worker_ctx.shared_sessions,
                                                shared_nat_sessions: worker_ctx.shared_nat_sessions,
                                                shared_forward_wire_sessions: worker_ctx
                                                    .shared_forward_wire_sessions,
                                                shared_owner_rg_indexes: worker_ctx
                                                    .shared_owner_rg_indexes,
                                                now_ns,
                                            },
                                            &mut |key| {
                                                flow_cache.invalidate_slot(key, current_ifindex);
                                                for other in left.iter_mut().chain(right.iter_mut())
                                                {
                                                    other
                                                        .flow
                                                        .flow_cache
                                                        .invalidate_slot(key, other.ifindex);
                                                }
                                            },
                                        )
                                    };
                                    if owner_syn_reuse && reuse_fits && shed_teardown_allowed {
                                        crate::afxdp::shared_ops::evict_owner_closing_tcp_pair_for_syn(
                                            sessions,
                                            worker_ctx.shared_sessions,
                                            worker_ctx.shared_nat_sessions,
                                            worker_ctx.shared_forward_wire_sessions,
                                            &worker_ctx.shared_owner_rg_indexes,
                                            worker_ctx.forwarding,
                                            now_ns,
                                            owner_syn_reuse_key
                                                .as_ref()
                                                .expect("owner SYN reuse has a closing candidate"),
                                            meta.tcp_flags,
                                        );
                                    }
                                    // A failed shed lease leaves the victims'
                                    // external authority live; refuse the seed
                                    // instead of colliding with a victim tuple.
                                    let seed_gate_refused_14661 = !shed_teardown_allowed;
                                    let seed_install_permit_14661 =
                                        if pending_capacity_available && !seed_gate_refused_14661 {
                                            match crate::afxdp::bpf_map::global_tuple_gate()
                                                .try_acquire_installs([flow.forward_key.clone()])
                                            {
                                                Ok(mut permits) => permits.pop(),
                                                Err(_) => None,
                                            }
                                        } else {
                                            None
                                        };
                                    let seed_gate_admitted_14661 = pending_capacity_available
                                        && !seed_gate_refused_14661
                                        && seed_install_permit_14661.is_some();
                                    if pending_capacity_available && !seed_gate_admitted_14661 {
                                        sessions.note_admission_refused();
                                        // #14661: a lease/gate refusal is an
                                        // at-cap-class refusal: refuse the
                                        // buffer too (the else-arm SNAT
                                        // rollback runs below) instead of
                                        // parking this frame for a replay on
                                        // an unreserved NAT tuple (cf. the
                                        // seed_install_refused contract).
                                        seed_install_refused = true;
                                    }
                                    if !pending_capacity_available {
                                        sessions.note_admission_refused();
                                    }
                                    let pending_installed = seed_gate_admitted_14661
                                        && sessions
                                            .install_with_protocol_with_origin_and_source_nat(
                                                flow.forward_key.clone(),
                                                pending_decision,
                                                sess_meta.clone(),
                                                SessionOrigin::MissingNeighborSeed,
                                                now_ns,
                                                meta.protocol,
                                                meta.tcp_flags,
                                                source_nat_static,
                                            );
                                    if pending_installed {
                                        crate::afxdp::session_glue::seed_forward_tcp_epilogue(
                                            sessions,
                                            &flow.forward_key,
                                            packet_frame,
                                            tcp_payload_len(packet_frame, meta),
                                            meta.tcp_flags,
                                        );
                                    }
                                    // Permit held in seed_install_permit_14661
                                    // until after the shared/BPF publish below.
                                    // #15111: committed seed anchors the inbound hold (pending_decision carries the DNAT).
                                    if pending_installed
                                        && let Some(hold) = acquire_persistent_inbound_hold(
                                            worker_ctx.forwarding,
                                            persistent_inbound_lease_key.take(),
                                            pending_decision.nat,
                                            now_ns,
                                        )
                                    {
                                        sessions.set_persistent_lease_hold(
                                            &flow.forward_key,
                                            Some(hold),
                                        );
                                    }
                                    let pending_install_info = pending_installed.then(|| {
                                        sessions
                                            .installed_session_info(&flow.forward_key)
                                            .expect("successful neighbor seed has a table entry")
                                    });
                                    if let Some(install_info) = pending_install_info.as_ref()
                                        && let Some(l3_packet) = packet_frame.get(
                                            verified_l3_or_stamp(
                                                packet_frame,
                                                meta.l3_offset,
                                                meta.addr_family,
                                            )..,
                                        )
                                    {
                                        let frag_authority = frag_ingress_authority_with_nat_scope(
                                            worker_ctx.forwarding,
                                            meta,
                                            frag_authority_zone_override,
                                            frag_authority_nat_scope_ifindex,
                                        );
                                        if frag_assoc::missing_neighbor_install_fragment_assoc(
                                            worker_ctx.forwarding,
                                            l3_packet,
                                            meta.addr_family as i32,
                                            frag_authority,
                                            &pending_decision,
                                            &flow.forward_key,
                                            install_info.session_id,
                                            now_ns,
                                        ) {
                                            telemetry.counters.record_nat64_frag_assoc_evicted();
                                        }
                                    }
                                    if pending_installed {
                                        if let Some(incarnation) = pending_leak_incarnation {
                                            sessions.stamp_leak_incarnation(
                                                &flow.forward_key,
                                                incarnation,
                                            );
                                        }
                                    }
                                    if pending_installed {
                                        // #2218: the seed install is the
                                        // committed translation for this
                                        // missing-neighbor flow (a refused seed
                                        // takes the else-arm below and rolls the
                                        // SNAT allocation back, so it is never
                                        // counted). Count the DNAT and SNAT
                                        // per-rule hits once each.
                                        let nat_hit_len = meta.pkt_len as u64;
                                        if let Some(c) = pre_routing_dnat_counter.as_ref() {
                                            c.add(nat_hit_len);
                                        }
                                        if let Some(c) = source_nat_counter.as_ref() {
                                            c.add(nat_hit_len);
                                        }
                                        let entry =
                                            crate::afxdp::session_glue::forward_synced_entry(
                                                sessions,
                                                flow.forward_key.clone(),
                                                pending_decision,
                                                sess_meta,
                                                source_nat_static,
                                                pending_leak_incarnation,
                                                SessionOrigin::MissingNeighborSeed,
                                                meta.protocol,
                                                meta.tcp_flags,
                                                pending_install_info
                                                    .expect("installed neighbor seed info")
                                                    .session_id,
                                                pending_install_info
                                                    .expect("installed neighbor seed info")
                                                    .handshake_state_wire,
                                            );
                                        publish_shared_session(
                                            worker_ctx.shared_sessions,
                                            worker_ctx.shared_nat_sessions,
                                            worker_ctx.shared_forward_wire_sessions,
                                            &worker_ctx.shared_owner_rg_indexes,
                                            &entry,
                                        );
                                        // #1789: count a failed publish
                                        // (shim misses the key -> NO_SESSION
                                        // degraded path for the seeded flow).
                                        if publish_session_map_entry_for_session(
                                            binding.bpf_maps.session_map.handle(),
                                            &flow.forward_key,
                                            pending_decision,
                                            &entry.metadata,
                                            worker_ctx.forwarding.has_routing_domains,
                                            worker_ctx.forwarding.has_multiple_zones,
                                        )
                                        .is_err()
                                        {
                                            binding
                                                .live
                                                .session_publish_errors
                                                .fetch_add(1, Ordering::Relaxed);
                                        }
                                        // #2008 M5: stamp the resolved app id.
                                        // #3321: directional resolution (service =
                                        // dst forward / src reverse).
                                        // #3416: forward service port from the
                                        // post-translation (DNAT-rewritten)
                                        // destination so a port-forwarded
                                        // neighbor-seed row carries the admitting
                                        // application, not the public port.
                                        let app_id =
                                            worker_ctx.forwarding.app_catalog.lookup_admitted(
                                                flow.forward_key.protocol,
                                                flow.forward_key.src_port,
                                                flow.forward_key.dst_port,
                                                entry.metadata.is_reverse,
                                                pending_decision.nat.rewrite_dst_port,
                                            );
                                        // #5213: stable id from the just-installed
                                        // neighbor-seed entry so the mirror row
                                        // matches RT_FLOW.
                                        let install_info = pending_install_info
                                            .expect("installed neighbor seed info");
                                        let session_id = install_info.session_id;
                                        // #8125: see the sibling site.
                                        let timeout_secs = install_info.timeout_secs;
                                        publish_bpf_conntrack_entry_under_gate_with_source_nat(
                                            conntrack_v4_fd,
                                            conntrack_v6_fd,
                                            &flow.forward_key,
                                            pending_decision,
                                            &entry.metadata,
                                            worker_ctx.forwarding.alg_disable_flags,
                                            app_id,
                                            session_id,
                                            timeout_secs,
                                            SessionOrigin::MissingNeighborSeed,
                                            entry.source_nat_static,
                                            install_info.conntrack_state,
                                        );
                                        // #18792 Phase 2: committed seed is already
                                        // published to `ShardedSharedSessions` above;
                                        // sibling workers lazily materialize it on reply
                                        // without eager 6x `UpsertSynced` fan-out.
                                        drop(seed_install_permit_14661);
                                        telemetry.counters.session_creates += 1;
                                        if egress_is_lladdrless {
                                            record_lladdrless_admitted_accounting(
                                                sessions,
                                                Some(flow),
                                                pending_decision,
                                                meta,
                                                ingress_zone_override,
                                                ambiguous_zone,
                                                admission_to_zone,
                                                now_ns,
                                                now_secs,
                                                worker_ctx,
                                                telemetry,
                                            );
                                        }
                                        // #14661: deferred probe fires ONLY
                                        // now — post-fence, post-SNAT, and
                                        // after the seed committed. Recompute
                                        // the throttle/already-probing state
                                        // at fire time (the early snapshot may
                                        // be stale); the neg-cache gate above
                                        // already admitted this packet.
                                        if probe_admitted_14661 && !egress_is_lladdrless {
                                            if let Some(next_hop) =
                                                pending_decision.resolution.next_hop
                                            {
                                                let key = (neigh_if, next_hop);
                                                // #14661: the early block already
                                                // recorded this key in the throttle
                                                // map (note_kernel_probe), so the
                                                // deferred fire must NOT re-check
                                                // probe_throttled — it would always
                                                // suppress itself. The record IS
                                                // the window; this single fire is
                                                // the probe it was bounding.
                                                let already =
                                                    binding.pending_neigh.contains_key(&key);
                                                let tunnel_marked =
                                                    pending_decision.resolution.tunnel_endpoint_id
                                                        != 0;
                                                let outer_distinct = tunnel_marked
                                                    && neigh_if > 0
                                                    && neigh_if
                                                        != pending_decision
                                                            .resolution
                                                            .egress_ifindex;
                                                let tunnel_without_outer =
                                                    tunnel_marked && !outer_distinct;
                                                let is_priority_hop = worker_ctx
                                                    .forwarding
                                                    .is_priority_neighbor_key(&key);
                                                let at_pending_cap = !tunnel_marked
                                                    && owned_packet_frame.is_none()
                                                    && !already
                                                    && binding.pending_neigh.len()
                                                        >= binding.pending_neigh_cap;
                                                if !already
                                                    && !tunnel_without_outer
                                                    && (!at_pending_cap || is_priority_hop)
                                                {
                                                    if try_trigger_budgeted_kernel_probe(
                                                        &mut binding.neigh_probe_budget,
                                                        worker_ctx.forwarding,
                                                        worker_ctx.dynamic_neighbors,
                                                        key,
                                                        false,
                                                        now_ns,
                                                    ) == ProbeAttemptOutcome::BudgetDenied
                                                    {
                                                        probe_budget_refused_19232 = true;
                                                        // #19232: clear the early-arm
                                                        // throttle entry so a second
                                                        // packet to this same scan IP
                                                        // cannot see is_probe_throttled
                                                        // and bypass budget refusal.
                                                        binding
                                                            .resolver_enqueue_throttle
                                                            .remove(&key);
                                                    }
                                                }
                                                if outer_distinct && !probe_budget_refused_19232 {
                                                    if let Some(resolver) =
                                                        worker_ctx.neighbor_resolver
                                                    {
                                                        try_enqueue_resolver_with_priority(
                                                            resolver,
                                                            &mut binding.resolver_enqueue_throttle,
                                                            &worker_ctx.forwarding.ifindex_to_name,
                                                            key,
                                                            is_priority_hop,
                                                            now_ns,
                                                        );
                                                    }
                                                }
                                            }
                                        }
                                    } else {
                                        // #1861 §5.3: at-cap seed refusal. The
                                        // single-entry install IS the
                                        // transaction here (no pair); the
                                        // refusal is counted by the table's
                                        // create_drops (exported since #1861 —
                                        // admission_refused stays preflight-
                                        // only). Roll back the SNAT allocation
                                        // and drop the frame instead of
                                        // buffering it for replay.
                                        seed_install_refused = true;
                                        // #19299: seed install failed before
                                        // any persistent inbound hold was
                                        // acquired; discard the candidate key.
                                        let _ = persistent_inbound_lease_key.take();
                                        rollback_source_nat_allocation_for_worker(
                                            &worker_ctx.forwarding.iface_nat_allocators,
                                            &worker_ctx.forwarding.source_nat_rules,
                                            source_nat_release_key
                                                .as_ref()
                                                .unwrap_or(&flow.forward_key),
                                            pending_decision.nat,
                                            false,
                                            now_ns,
                                            worker_id,
                                        );
                                        drop(overlap_admission_9950.take());
                                    }
                                } else if egress_is_lladdrless {
                                    // #19213: flowless direct-MAIN lladdrless xfrmi
                                    // packet — enforce egress output filter, #9950
                                    // fragment overlap, and zone/NAT accounting.
                                    if !evaluate_lladdrless_egress_output_filter(
                                        &worker_ctx.ident,
                                        packet_frame,
                                        meta,
                                        &pending_decision,
                                        worker_ctx.forwarding,
                                        None,
                                        session_ingress_zone,
                                        now_ns,
                                        worker_ctx.event_stream,
                                        Some(ForwardRejectReply {
                                            tx_pipeline: &mut binding.tx_pipeline,
                                            counters: telemetry.counters,
                                        }),
                                    ) {
                                        record_exception(
                                            worker_ctx.recent_exceptions,
                                            &worker_ctx.ident,
                                            "transit_output_filter_drop",
                                            desc.len,
                                            Some(meta),
                                            None,
                                            worker_ctx.forwarding,
                                        );
                                        break 'missing_neighbor StageOutcome::RecycleAndContinue;
                                    }
                                    match check_and_record_lladdrless_overlap_9950(
                                        worker_ctx.forwarding,
                                        pending_decision,
                                        overlap_pre_9950,
                                        now_ns,
                                        telemetry.counters,
                                    ) {
                                        Ok(admissions) => {
                                            overlap_admission_9950 = admissions;
                                        }
                                        Err(()) => {
                                            break 'missing_neighbor
                                                StageOutcome::RecycleAndContinue;
                                        }
                                    }
                                    record_lladdrless_admitted_accounting(
                                        sessions,
                                        None,
                                        pending_decision,
                                        meta,
                                        ingress_zone_override,
                                        ambiguous_zone,
                                        admission_to_zone,
                                        now_ns,
                                        now_secs,
                                        worker_ctx,
                                        telemetry,
                                    );
                                }
                                // Buffer the packet. The ICMP probe resolves ARP
                                // in ~1ms. The retry loop below re-forwards the
                                // buffered packet once the neighbor resolves via the
                                // netlink monitor. The session was already created
                                // above so the SYN-ACK reverse path works too.
                                // Total latency: ~2ms (ARP + netlink + retry).
                                //
                                // NOTE: we do NOT reinject to slow-path here because
                                // kernel ARP resolution via XDP_PASS breaks VLAN demux
                                // in zero-copy mode (mlx5). The ICMP probe + netlink
                                // monitor + buffer-retry path bypasses this issue.
                                // #1771 §2.2: buffer one representative packet
                                // per (egress_ifindex, next_hop). Keep the
                                // OLDEST (it drives the probe/dwell clock):
                                // a duplicate for an already-buffered hop is
                                // dropped+recycled (recycle_now stays true),
                                // pinning ≤1 UMEM frame per unresolved hop.
                                // A packet with no next_hop cannot be keyed or
                                // resolved (the retry sweep needs next_hop to
                                // look up a MAC), so it is not buffered —
                                // recycled instead of held until timeout.
                                // #1861 §5.3: a refused seed is recycled, not
                                // buffered (see seed_install_refused above) —
                                // the kernel ARP probe already fired, and the
                                // next packet retries the install once the
                                // table has room, converging with the #1771
                                // duplicate-drop semantics.
                                // #1873 R-E: tunnel-marked decisions are
                                // NEVER admitted to pending_neigh. The retry
                                // path TXes buffered frames via in-place
                                // MAC/VLAN rewrite with no encapsulation, so
                                // a buffered tunnel inner packet would go out
                                // PLAINTEXT on the physical wire when the
                                // outer neighbor resolves (AGY plan r2,
                                // verified). The kernel ARP/ICMP probe above
                                // already fired, and the post-match
                                // maybe_reinject_slow_path_from_frame call
                                // routes this frame into the R-C tunnel gate
                                // (counted drop) — the #1769 resolver keeps
                                // driving the outer next-hop, and the flow
                                // recovers via retransmission once resolved.
                                // #1902 (sibling of #1885): a GRE-DECAPPED
                                // packet is NEVER admitted to pending_neigh.
                                // `desc` still references the un-decapped
                                // OUTER UMEM frame while `meta`/the decision
                                // describe the synthetic INNER frame in
                                // `owned_packet_frame`; the retry path's
                                // rewrite_forwarded_frame_in_place(pkt.desc,
                                // pkt.meta, ..) would MAC/NAT/TTL-rewrite the
                                // still-encapsulated outer packet at inner
                                // offsets and TX it toward the inner next-hop
                                // — a corrupt transmit, not a drop. The
                                // kernel ARP/ICMP probe above already fired,
                                // the trailing decap-aware
                                // maybe_reinject_slow_path_from_frame
                                // chokepoint (#1901) refuses the correctly-
                                // paired INNER packet before TUN because q0
                                // would route it without its original iif. The
                                // resolver still runs; the flow recovers by
                                // retransmission once the neighbor resolves.
                                // Counted per binding so the live gate is
                                // (xpf_userspace_pending_neigh_decap_drops_total).
                                // #10311: all non-buffered MISS fallthroughs
                                // must use the arm's composed decision. A
                                // refused seed has rolled back its source-NAT
                                // allocation, so it is recycled without any
                                // slow-path copy.
                                if seed_install_refused {
                                    suppress_slow_path_reinject = true;
                                } else {
                                    missing_neighbor_slow_path_decision = Some(pending_decision);
                                }
                                if !seed_install_refused
                                    && !egress_is_lladdrless
                                    && pending_decision.resolution.tunnel_endpoint_id == 0
                                    && pending_decision.resolution.next_hop.is_some()
                                    && owned_packet_frame.is_some()
                                {
                                    binding
                                        .live
                                        .pending_neigh_decap_drops
                                        .fetch_add(1, Ordering::Relaxed);
                                } else if !seed_install_refused
                                    && !egress_is_lladdrless
                                    && pending_decision.resolution.tunnel_endpoint_id == 0
                                    && let Some(hop) = pending_decision.resolution.next_hop
                                {
                                    let pending_key =
                                        (pending_decision.resolution.egress_ifindex, hop);
                                    let pending_budget_refused = !binding
                                        .pending_neigh
                                        .contains_key(&pending_key)
                                        && binding.pending_neigh.len() < binding.pending_neigh_cap
                                        && (probe_budget_refused_19232
                                            || (!worker_ctx
                                                .forwarding
                                                .is_priority_neighbor_key(&pending_key)
                                                && worker_ctx
                                                    .forwarding
                                                    .ifindex_to_name
                                                    .contains_key(&pending_key.0)
                                                && !binding
                                                    .neigh_probe_budget
                                                    .has_outstanding(pending_key, now_ns)));
                                    if pending_budget_refused {
                                        // #19232: aggregate neighbor-probe budget
                                        // refused this new non-priority destination;
                                        // recycle without parking an unprobed UMEM
                                        // frame in `pending_neigh`.
                                        suppress_slow_path_reinject = true;
                                    } else {
                                    // #1782: split the buffer-admission test so
                                    // the capture can tell WHY a sibling was not
                                    // buffered. The DuplicateDrop branch is the
                                    // H5 sibling drop (key already pending — the
                                    // first packet drove the kernel probe); the
                                    // CapacityDrop branch is a distinct
                                    // condition, counted SEPARATELY (#2375) in
                                    // pending_neigh_capacity_drops. #1771
                                    // §2.4: the decision is the pure
                                    // `pending_neigh_admission` helper so
                                    // invariant N1's "at most one buffered
                                    // packet per key" half is unit-tested;
                                    // behavior is unchanged — an insert happens
                                    // iff the key is absent AND there is room,
                                    // otherwise `recycle_now` stays true and
                                    // the frame is recycled.
                                    let admission = pending_neigh_admission(
                                        binding.pending_neigh.contains_key(&pending_key),
                                        binding.pending_neigh.len(),
                                        binding.pending_neigh_cap,
                                    );
                                    // #2375: record the drop counters via the
                                    // extracted helper so both the duplicate and
                                    // the capacity case are a unit-tested
                                    // side-effect (the test fails if either
                                    // increment is removed). Buffer is a no-op
                                    // here — the buffering insert stays inline
                                    // below.
                                    record_pending_neigh_admission_drop(&binding.live, admission);
                                    match admission {
                                        PendingNeighAdmission::DuplicateDrop => {
                                            // #10311: this sibling is dropped
                                            // and recycled; it is not parked,
                                            // so do not send an untranslated
                                            // copy through the kernel either.
                                            suppress_slow_path_reinject = true;
                                        }
                                        PendingNeighAdmission::Buffer => {
                                            // #19226: commit deferred Owner hit
                                            // only after all MissingNeighbor
                                            // drop gates (TTL=1, policy, DNS QR,
                                            // neg_neigh_gate, NAT64, SNAT,
                                            // selector fence, seed admission,
                                            // tunnel/decap, dup/cap) admitted
                                            // this frame into pending_neigh.
                                            commit_deferred_owner_hit(
                                                &mut deferred_owner_replay,
                                                &mut deferred_owner_tcp_seq_note,
                                                sessions,
                                                binding.bpf_maps.session_map.handle(),
                                                worker_ctx,
                                                pending_decision,
                                                worker_id,
                                                conntrack_v4_fd,
                                                conntrack_v6_fd,
                                                flow.as_ref(),
                                                packet_frame,
                                                meta,
                                                now_ns,
                                                &mut flow_cache_owner_rg_id,
                                                &mut flow_cache_install_failed,
                                            );
                                            // #2357: when this buffered packet is
                                            // later flushed by retry_pending_neigh,
                                            // its stored flow_key drives
                                            // resolve_cos_tx_selection_at (egress
                                            // queue / DSCP / output-filter). A
                                            // non-first IP fragment carries no L4
                                            // header, so refuse to synthesize a
                                            // ported tuple from metadata for it —
                                            // store `None` so the flush selects the
                                            // interface default queue with no
                                            // port-filter eval. `flow` is already
                                            // `None` for a fragment (#2344); the
                                            // gate only suppresses the meta
                                            // fallback, leaving legitimate flowless
                                            // TCP/UDP packets (real L4 header) their
                                            // meta-derived ports. `raw_frame` is the
                                            // UMEM slice for `desc`; this branch is
                                            // only reached when
                                            // `owned_packet_frame.is_none()`, so it
                                            // describes the packet `meta` refers to.
                                            // #2357/#3290: stored flow_key drives
                                            // CoS/output-filter selection AND the TX
                                            // request when retry_pending_neigh later
                                            // flushes this packet. The helper gates
                                            // the metadata fallback (non-first
                                            // fragment, and non-identifier-bearing
                                            // ICMP) so a fabricated pseudo-port is
                                            // never buffered — the SAME gate the
                                            // immediate forward path and the
                                            // conntrack path apply. `raw_frame` is
                                            // the UMEM slice for `desc` (this branch
                                            // is only reached when
                                            // `owned_packet_frame.is_none()`).
                                            let pending_flow_key = pending_neigh_flow_key(
                                                flow.as_ref(),
                                                raw_frame,
                                                meta,
                                            );
                                            binding.pending_neigh.insert(
                                                pending_key,
                                                PendingNeighPacket {
                                                    addr: desc.addr,
                                                    desc,
                                                    meta,
                                                    // Preserve the stage-9 raw validated stamp,
                                                    // before the later RG-gated policy copy.
                                                    fabric_ingress_zone: fabric_arrival_zone,
                                                    decision: pending_decision,
                                                    flow_key: pending_flow_key,
                                                    queued_ns: now_ns,
                                                    probe_attempts: 0,
                                                },
                                            );
                                            // #7156: arm the deadline queue in
                                            // the SAME branch that inserts. This
                                            // is the only production insert, and
                                            // an insert that skipped the arm
                                            // would strand the key: nothing else
                                            // ever visits it, so its UMEM frame
                                            // would never be recycled and its
                                            // packet never dispatched or timed
                                            // out.
                                            binding.pending_neigh_schedule.arm(
                                                pending_key,
                                                crate::afxdp::neigh_schedule::next_due_for_pending(
                                                    now_ns,
                                                    now_ns,
                                                    0,
                                                    crate::afxdp::neighbor_dispatch::effective_pending_neigh_timeout_ns(
                                                        worker_ctx.forwarding,
                                                    ),
                                                    crate::afxdp::neighbor_dispatch::PROBE_SCHEDULE_NS,
                                                ),
                                            );
                                            recycle_now = false;
                                            // #10311: the pending entry is the
                                            // sole delivery for this frame.
                                            // Suppress the trailing slow-path
                                            // copy so it cannot leave with the
                                            // original, untranslated decision
                                            // while the translated entry waits
                                            // for neighbor resolution.
                                            suppress_slow_path_reinject = true;
                                        }
                                        PendingNeighAdmission::CapacityDrop => {
                                            // #2375/#15096: a NEW distinct hop
                                            // refused because pending_neigh is
                                            // at the binding's effective cap
                                            // (min(MAX_PENDING_NEIGH,
                                            // rx_fill_frames/4) — distinct-hop
                                            // neighbor exhaustion — the
                                            // scan/upstream-outage failure mode).
                                            // The counter increment is the helper
                                            // call above; the frame is recycled
                                            // exactly like the duplicate branch
                                            // (recycle_now stays true).
                                            // #10311: a capacity-refused frame is
                                            // recycled, not handed to the kernel
                                            // with the original source.
                                            suppress_slow_path_reinject = true;
                                        }
                                    }
                                    }
                                }
                                #[cfg(feature = "debug-log")]
                                {
                                    if telemetry.dbg.missing_neigh <= 3 {
                                        if let Some(flow) = flow.as_ref() {
                                            eprintln!(
                                                "DBG MISS_NEIGH→{}: {}:{} -> {}:{} proto={} egress_if={} next_hop={:?}",
                                                "SOLICIT+DEFER",
                                                flow.src_ip,
                                                flow.forward_key.src_port,
                                                flow.dst_ip,
                                                flow.forward_key.dst_port,
                                                meta.protocol,
                                                pending_decision.resolution.egress_ifindex,
                                                pending_decision.resolution.next_hop,
                                            );
                                        }
                                    }
                                }
                                StageOutcome::Continue(())
                            };
                            if let StageOutcome::RecycleAndContinue = missing_neighbor_outcome {
                                // Fresh RX descriptor: the arm's recycle outcome is
                                // consumed by the SINGLE scratch_recycle push +
                                // continue here; the continue skips the recycle_now
                                // epilogue below.
                                binding.scratch.scratch_recycle.push(desc.addr);
                                continue;
                            }
                            if lladdrless_te_forwarded {
                                // #19213: ICMP Time Exceeded response owns `desc.addr`;
                                // skip disposition accounting, slow-path reinject, and
                                // `recycle_now`.
                                continue;
                            }
                        }
                        ForwardingDisposition::PolicyDenied => dbg_count!(telemetry.dbg.policy_deny += 1),
                        ForwardingDisposition::HAInactive => dbg_count!(telemetry.dbg.ha_inactive += 1),
                        _ => dbg_count!(telemetry.dbg.disposition_other += 1),
                    }
                    record_forwarding_disposition(
                        &worker_ctx.ident,
                        DispositionCounters::Hot(telemetry.counters),
                        decision.resolution,
                        desc.len as u32,
                        Some(meta),
                        debug.as_ref(),
                        worker_ctx.recent_exceptions,
                        worker_ctx.last_resolution,
                        worker_ctx.forwarding,
                    );
                    // #1913: gate the trailing reinjection with the
                    // shared allow-list. Without this, PolicyDenied /
                    // HAInactive / DiscardRoute frames were handed to
                    // the kernel FIB unfiltered (a zone-policy DENY
                    // silently bypassed on the cold path). When the
                    // predicate rejects the disposition the frame is
                    // already counted by record_forwarding_disposition
                    // above and recycled by the recycle_now epilogue
                    // below — no leak, no double-count.
                    // #10467/#11326/#19213: a generic kernel TUN packet loses
                    // the original ingress selectors. The shared
                    // maybe_reinject_slow_path_from_frame_with_outlet boundary
                    // terminally drops every non-tunnel MissingNeighbor copy
                    // on ordinary link-layer interfaces (including an unstamped
                    // MAIN-table decision admitted on q0) as well as VRF/FBF-
                    // stamped lladdrless_egress decisions; native packets remain
                    // in pending_neigh, and GRE-decapped packets use the existing
                    // probe/resolver and retransmission. Unstamped MAIN-table
                    // `lladdrless_egress` (IPsec xfrmi, ARPHRD_NONE) bypasses
                    // `pending_neigh` and is admitted on q0 so outbound plaintext
                    // reaches the kernel XFRM stack. Table-stamped NoRoute and
                    // ForwardCandidate build fallbacks remain dropped before any
                    // queue reaches the kernel.
                    let missing_neighbor_adjudicated =
                        missing_neighbor_slow_path_decision.is_some();
                    let slow_path_decision =
                        missing_neighbor_slow_path_decision.unwrap_or(decision);
                    if !suppress_slow_path_reinject {
                        if slow_path_admit(&binding.live, decision.resolution.disposition) {
                            let outlet = if missing_neighbor_adjudicated {
                                // The neighbor policy decision is the explicit
                                // userspace adjudication proof. It shares
                                // xpf-usp1 with delegation but selects queue
                                // zero, whose TC classifier adds the fence
                                // mark.
                                SlowPathOutlet::Adjudicated
                            } else if host_reply_delegated {
                                // #19214: dedicated reply-only TUN (`xpf-usp2`)
                                // isolated from `xpf-usp1` and guarded by `inet
                                // xpf_hostinbound` `chain host_reply_guard`
                                // (priority -5, ahead of `xpf_lo0` and `input`).
                                SlowPathOutlet::HostReply
                            } else if reinject_host_authorized(
                                decision.resolution.disposition,
                                host_inbound_gate_proof,
                            ) {
                                SlowPathOutlet::Trusted
                            } else {
                                SlowPathOutlet::Delegated
                            };
                            let accepted = maybe_reinject_slow_path_from_frame_with_outlet(
                                &worker_ctx.ident,
                                &binding.live,
                                worker_ctx.slow_path,
                                worker_ctx.local_tunnel_deliveries,
                                packet_frame,
                                meta,
                                slow_path_decision,
                                outlet,
                                session_nat64_reverse.as_ref(),
                                worker_ctx.recent_exceptions,
                                "slow_path",
                                worker_ctx.forwarding,
                            );
                            // #19226: commit LocalDelivery, lladdrless
                            // MissingNeighbor, and NoRoute deferred Owner hits
                            // (plus lladdrless accounting and LocalDelivery /
                            // lladdrless RST teardowns) only when the
                            // reinjector accepts the frame (or when no live
                            // reinjector is attached in hermetic unit tests
                            // for already-admitted LocalDelivery / lladdrless
                            // hits).
                            let slow_path_committed = accepted
                                || (worker_ctx.slow_path.is_none()
                                    && (decision.resolution.disposition
                                        == ForwardingDisposition::LocalDelivery
                                        || lladdrless_session_hit_admitted));
                            if slow_path_committed {
                                commit_deferred_owner_hit(
                                    &mut deferred_owner_replay,
                                    &mut deferred_owner_tcp_seq_note,
                                    sessions,
                                    binding.bpf_maps.session_map.handle(),
                                    worker_ctx,
                                    slow_path_decision,
                                    worker_id,
                                    conntrack_v4_fd,
                                    conntrack_v6_fd,
                                    flow.as_ref(),
                                    packet_frame,
                                    meta,
                                    now_ns,
                                    &mut flow_cache_owner_rg_id,
                                    &mut flow_cache_install_failed,
                                );
                                if lladdrless_session_hit_admitted
                                    && let Some(replied_fwd_key) =
                                        record_lladdrless_admitted_accounting(
                                            sessions,
                                            flow.as_ref(),
                                            decision,
                                            meta,
                                            ingress_zone_override,
                                            ambiguous_zone,
                                            admission_to_zone,
                                            now_ns,
                                            now_secs,
                                            worker_ctx,
                                            telemetry,
                                        )
                                {
                                    crate::afxdp::bpf_map::restamp_bpf_conntrack_state(
                                        conntrack_v4_fd,
                                        conntrack_v6_fd,
                                        &replied_fwd_key,
                                        crate::afxdp::bpf_map::SESS_STATE_ESTABLISHED,
                                    );
                                }
                                if (decision.resolution.disposition
                                    == ForwardingDisposition::LocalDelivery
                                    || lladdrless_session_hit_admitted)
                                    && session_hit_may_revoke
                                    && should_teardown_tcp_rst_with(
                                        meta,
                                        worker_ctx.forwarding.tcp_rst_invalidate_session,
                                    )
                                    && let Some(flow) = flow.as_ref()
                                {
                                    binding.scratch.scratch_rst_teardowns.push((
                                        flow.forward_key.clone(),
                                        decision.nat,
                                        None,
                                    ));
                                }
                            }
                            if accepted {
                                if let Some(mut admissions) = overlap_admission_9950.take() {
                                    admissions.commit();
                                }
                            } else {
                                drop(overlap_admission_9950.take());
                            }
                        }
                    }
                }
            } else if !is_injected
                && (!was_replay || pass.held_pass)
                && pass.parks_with(
                    eager_fib
                        .as_ref()
                        .map(|e| &*e.prev_views)
                        .or(pass.prev_views),
                    &meta,
                    disposition,
                    now_ns,
                )
            {
                // #18560: stamped with a forwarding view this worker has left.
                // Park it; the next poll of this binding processes it under
                // that view's tables and validation. Not recycled here.
                binding.view_held.push((desc, meta));
                parked_in_batch = true;
                recycle_now = false;
            } else {
                // #18560: split every generation-mismatch DROP by the stamp's
                // direction. AHEAD (the worker has not refreshed yet) is the
                // #6592 orientation and always drops; BEHIND drops only when
                // no retained view matches (never held, or expired).
                if let Some(ahead) = mismatch_stamp_ahead(disposition, meta, validation) {
                    if ahead {
                        binding
                            .live
                            .generation_mismatch_ahead
                            .fetch_add(1, Ordering::Relaxed);
                    } else {
                        binding
                            .live
                            .generation_mismatch_behind
                            .fetch_add(1, Ordering::Relaxed);
                    }
                }
                record_disposition(
                    &worker_ctx.ident,
                    &binding.live,
                    DispositionCounters::Hot(telemetry.counters),
                    disposition,
                    desc.len as u32,
                    Some(meta),
                    worker_ctx.recent_exceptions,
                    worker_ctx.forwarding,
                );
            }
        } else {
            dbg_count!(telemetry.dbg.metadata_err += 1);
            binding.live.metadata_errors.fetch_add(1, Ordering::Relaxed);
            record_exception(
                worker_ctx.recent_exceptions,
                &worker_ctx.ident,
                "metadata_parse",
                desc.len as u32,
                None,
                None,
                worker_ctx.forwarding,
            );
        }
        if recycle_now {
            binding.scratch.scratch_recycle.push(desc.addr);
        }
    }
    // #10597: the injected WG descriptor owns a TX-pipeline frame, not an RX
    // UMEM frame. If the loop above recycled it into the RX recycle list,
    // reroute it back to the TX free list so the lifecycle drain cannot hand
    // a TX address to the RX fill ring. Native path (`None`) is untouched.
    if let Some(addr) = injected_addr {
        if let Some(pos) = binding
            .scratch
            .scratch_recycle
            .iter()
            .position(|a| *a == addr)
        {
            binding.scratch.scratch_recycle.swap_remove(pos);
            binding.tx_pipeline.free_tx_frames.push_back(addr);
        }
    }
    while let Some(addr) = binding.scratch.pmech_injected_replay_addrs.pop() {
        if let Some(pos) = binding
            .scratch
            .scratch_recycle
            .iter()
            .position(|recycled| *recycled == addr)
        {
            binding.scratch.scratch_recycle.swap_remove(pos);
            binding.tx_pipeline.free_tx_frames.push_back(addr);
        }
    }
    if rx_batch_idx > 0 {
        received.consume(rx_batch_idx as u32);
    }
    received.release();
    drop(received);
    binding.flow.flow_cache.held_compare_only = false;
    if held_len > 0 {
        binding.view_held.drain(..held_len);
    }
    // Flush batch-coalesced zone traffic into TLS `ZONE_PENDING` BEFORE the
    // held-pass `#19536` flush folds TLS deltas into that pass's `ZoneSlotCaches`.
    zone_traffic_coalescer.flush();
    // #19536: fold any per-zone traffic or flood deltas recorded during a
    // held pass through THAT pass's own `ZoneSlotCaches` before returning to
    // ordinary passes (whose end-of-tick flush folds through the current
    // `ForwardingState`'s caches). Without this, a zone-slot renumbering
    // commit mis-attributes or drops held-pass counts.
    if pass.held_pass {
        crate::afxdp::worker::flush_pending_zone_and_flood_counters(worker_ctx.forwarding);
    }
    policy_hit_coalescer.flush();
    obs_batch.finish();
}
#[expect(
    clippy::too_many_arguments,
    reason = "#19213: mirrors ForwardCandidate accounting context"
)]
fn record_lladdrless_admitted_accounting(
    sessions: &mut SessionTable,
    flow: Option<&SessionFlow>,
    decision: SessionDecision,
    meta: UserspaceDpMeta,
    ingress_zone_override: Option<u32>,
    ambiguous_zone: Option<u32>,
    admission_to_zone: u32,
    now_ns: u64,
    now_secs: u64,
    worker_ctx: &WorkerContext,
    telemetry: &mut TelemetryContext,
) -> Option<SessionKey> {
    let first_non_tcp_reply = flow.and_then(|flow| {
        sessions.account_packet_at(
            &flow.forward_key,
            meta.pkt_len as u64,
            meta.tcp_flags,
            meta.dscp,
            now_ns,
        )
    });
    let counter_ingress_logical = resolve_ingress_logical_ifindex(
        worker_ctx.forwarding,
        meta.ingress_ifindex as i32,
        meta.ingress_vlan_id,
    )
    .unwrap_or(meta.ingress_ifindex as i32);
    let counter_override = admission_zone_override(
        worker_ctx.forwarding,
        worker_ctx.ha_state,
        now_secs,
        ingress_zone_override,
        ambiguous_zone,
        decision.resolution,
    );
    let (counter_from_zone, counter_to_zone) = zone_pair_ids_for_flow_with_override(
        worker_ctx.forwarding,
        counter_ingress_logical,
        counter_override,
        decision.resolution.egress_ifindex,
    );
    crate::afxdp::zone_counters::record_zone_traffic(
        &worker_ctx.forwarding.zone_counter_slot_map,
        counter_from_zone,
        crate::afxdp::zone_counters::counter_egress_zone(
            decision.resolution.disposition,
            admission_to_zone,
            counter_to_zone,
            worker_ctx
                .forwarding
                .egress_zone_id(decision.resolution.egress_ifindex),
        ),
        meta.pkt_len as u64,
    );
    if decision.nat.rewrite_src.is_some() {
        telemetry.counters.snat_packets += 1;
    }
    if decision.nat.rewrite_dst.is_some() {
        telemetry.counters.dnat_packets += 1;
    }
    if decision.nat.nat64 {
        telemetry.counters.cold().nat64_translations += 1;
    }
    first_non_tcp_reply
}

fn check_and_record_lladdrless_overlap_9950(
    forwarding: &ForwardingState,
    decision: SessionDecision,
    overlap_pre_9950: Option<(crate::fragment_overlap::OverlapKey, u8, u32, u32, bool)>,
    now_ns: u64,
    counters: &mut BatchCounters,
) -> Result<Option<Box<crate::fragment_overlap::OverlapAdmissionTokens>>, ()> {
    let Some((pre_key, fragment_next_header, start, end, is_last)) = overlap_pre_9950 else {
        return Ok(None);
    };
    let mut pre_overlap = forwarding
        .nat64
        .frag_overlap
        .check_and_record_fragment_detailed(
            pre_key,
            start,
            end,
            is_last,
            now_ns,
            &crate::fragment_overlap::FRAG_OVERLAP_DROPPED,
        );
    let pre_admission = pre_overlap.admission.take();
    let pre_overlap_dropped = pre_overlap.dropped;
    counters.record_frag_overlap_result(pre_overlap, false);
    if pre_overlap_dropped {
        return Err(());
    }
    let egress_domain = if forwarding.has_routing_domains {
        forwarding
            .ifindex_to_routing_domain
            .get(&decision.resolution.egress_ifindex)
            .copied()
            .unwrap_or(0)
    } else {
        0
    };
    let frag_overlap = forwarding.nat64.frag_overlap.clone();
    let mut admissions =
        crate::fragment_overlap::OverlapAdmissionTokens::new(frag_overlap, pre_admission, None);
    match crate::fragment_overlap::translated_overlap_key(
        &pre_key,
        fragment_next_header,
        &decision.nat,
        egress_domain,
    ) {
        crate::fragment_overlap::TranslatedOverlapKey::Key(post_key)
            if !crate::fragment_overlap::overlap_same_datagram(&post_key, &pre_key) =>
        {
            let mut post_overlap = forwarding
                .nat64
                .frag_overlap
                .check_and_record_fragment_detailed(
                    post_key,
                    start,
                    end,
                    is_last,
                    now_ns,
                    &crate::fragment_overlap::FRAG_OVERLAP_POST_NAT_DROPPED,
                );
            admissions.post = post_overlap.admission.take();
            let post_overlap_dropped = post_overlap.dropped;
            counters.record_frag_overlap_result(post_overlap, true);
            if post_overlap_dropped {
                return Err(());
            }
        }
        crate::fragment_overlap::TranslatedOverlapKey::DropMissingNat64Rewrite => {
            return Err(());
        }
        _ => {}
    }
    Ok(Some(Box::new(admissions)))
}

#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(super) fn poll_binding_process_descriptor(
    binding: &mut BindingWorker,
    binding_index: usize,
    area: &UmemAreaHandle,
    available: u32,
    sessions: &mut SessionTable,
    screen: &mut ScreenState,
    validation: ValidationState,
    now_ns: u64,
    now_secs: u64,
    ha_startup_grace_until_secs: u64,
    worker_id: u32,
    conntrack_v4_fd: c_int,
    conntrack_v6_fd: c_int,
    worker_ctx: &WorkerContext,
    telemetry: &mut TelemetryContext,
) {
    poll_binding_process_descriptor_with_injection(
        binding,
        binding_index,
        &mut [],
        &mut [],
        area,
        available,
        None,
        sessions,
        screen,
        validation,
        now_ns,
        now_secs,
        ha_startup_grace_until_secs,
        worker_id,
        conntrack_v4_fd,
        conntrack_v6_fd,
        worker_ctx,
        telemetry,
    );
}
/// #15949 (H34-04 arm 2): verdict of the miss-path LocalDelivery
/// late-meter gate. `Drop` means an ingress three-color policer marked
/// this host-bound packet red; the caller must recycle the packet
/// without delivering it, without installing its session, without
/// evicting the closing pair an `owner_syn_reuse` SYN would replace,
/// and without anchoring a persistent-inbound lease hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum MissLocalPolicerVerdict {
    Pass,
    Drop,
}

/// #15949 fold (Opus): whether a miss-path packet's input policer is
/// owned by the LocalDelivery early gate. This is a function of the
/// packet's FINAL decision (its forwarding disposition), not of any
/// address-family/ownership set: a `LocalDelivery` target that is not
/// in `local_v4`/`local_v6` — e.g. a NAT64/NPTv6-translated host
/// target, or an interface address excluded from those sets by the
/// SNAT egress matrix — still never takes a TX-selection leg, so its
/// policer must meter here; a transit `ForwardCandidate` whose
/// destination happens to be a local-set address (e.g. a DNAT VIP on
/// an interface IP translating to a backend host) meters exactly once
/// in TX selection and must NOT also meter here. Classifying on the
/// address sets got both directions wrong.
#[inline]
pub(super) fn miss_input_policer_gate_covers(disposition: ForwardingDisposition) -> bool {
    disposition == ForwardingDisposition::LocalDelivery
}

/// #15949 (H34-04 arm 2): the miss-path LocalDelivery policer must
/// meter BEFORE the input-filter PERMIT `FilterLog`, the lo0
/// evaluation, and the junos-host policy evaluation produce their
/// side effects for a packet the policer drops. The input-filter
/// precheck defers metering to the TX-selection leg
/// (`InputPolicerMeter::DeferToTxSelection`), which host-bound traffic
/// never takes, so the LocalDelivery arms at the install site used to
/// meter only after those side effects — leaving a false PERMIT audit
/// record, lo0/junos-host counter increments, an evicted closing pair
/// (for an `owner_syn_reuse` SYN), and a persistent-hold side effect
/// for a dropped packet. This helper is the single early gate: it
/// captures the flow's cached policer handles once, meters this
/// packet, and hands the handles to the caller so the cacheable arm
/// stores them on the installed session without metering twice and
/// the non-cacheable arm needs no second capture. Packets with no
/// policer handles pass with an empty handle set. The session-HIT
/// path already folds policer drops to Discard before logging (see
/// `policer_drop_action` consumers); this restores the same ordering
/// on the miss path.
#[cold]
#[inline(never)]
pub(super) fn meter_miss_local_input_policers(
    forwarding: &ForwardingState,
    packet_frame: &[u8],
    flow: &SessionFlow,
    meta: UserspaceDpMeta,
    now_ns: u64,
) -> (
    MissLocalPolicerVerdict,
    crate::filter::CachedThreeColorPolicers,
) {
    let policers = evaluate_non_pbr_input_filter_policers_cached(
        forwarding,
        crate::afxdp::frame::term_match_extra_from_frame(packet_frame, meta),
        Some(flow),
        meta,
    );
    if policers.is_empty() {
        return (MissLocalPolicerVerdict::Pass, policers);
    }
    let action =
        crate::filter::apply_cached_three_color_policers(&policers, now_ns, meta.pkt_len as u64);
    if action.drop {
        (MissLocalPolicerVerdict::Drop, policers)
    } else {
        (MissLocalPolicerVerdict::Pass, policers)
    }
}

/// #19226: stack-only deferred Owner-hit payload carried out of the
/// session-hit slow path until the packet clears every terminal drop gate
/// (input filter, PBR, policy/SNAT revocation, owner-ICMP, host-inbound, lo0,
/// junos-host, TTL expiry, egress output filter / CoS policer, and slow-path
/// reinjector admission).
pub(in crate::afxdp) struct DeferredOwnerHitReplay {
    key: crate::session::SessionKey,
    created: bool,
    authority_deferred: bool,
    promotion: Option<crate::afxdp::shared_ops::DeferredSyncedPromotion>,
}

/// #19476: apply session-hit authority to a `#16217` fabric-adopted hit.
/// Captures `session_hit_authority` once: derives `session_hit_may_revoke`,
/// suppresses flow-cache seeding (`flow_cache_install_failed`) for non-owner
/// arrivals, and gates `#19175` `deferred_owner_replay` strictly on `Owner`.
#[inline]
#[expect(
    clippy::too_many_arguments,
    reason = "#19476: mirrors poll_descriptor adopted-hit authority state"
)]
pub(in crate::afxdp) fn apply_adopted_hit_authority(
    forwarding: &ForwardingState,
    resolved_key: crate::session::SessionKey,
    resolved_metadata: &crate::session::SessionMetadata,
    resolved_origin: crate::session::SessionOrigin,
    resolved_created: bool,
    resolved_authority_deferred: bool,
    meta: UserspaceDpMeta,
    fabric_ingress_for_session: bool,
    fabric_arrival_zone: Option<u32>,
    session_hit_may_revoke: &mut bool,
    flow_cache_install_failed: &mut bool,
    deferred_owner_replay: &mut Option<DeferredOwnerHitReplay>,
) {
    let adopted_authority = session_hit_authority(
        forwarding,
        resolved_metadata,
        resolved_origin,
        meta,
        fabric_ingress_for_session,
        fabric_arrival_zone,
    );
    let is_owner = matches!(adopted_authority, HitAuthority::Owner);
    *session_hit_may_revoke = matches!(
        adopted_authority,
        HitAuthority::Owner
            | HitAuthority::Foreign {
                on_admitting_interface: true,
                ..
            }
    );
    *flow_cache_install_failed |= !is_owner;
    if is_owner && resolved_created && resolved_authority_deferred {
        *deferred_owner_replay = Some(DeferredOwnerHitReplay {
            key: resolved_key,
            created: false,
            authority_deferred: true,
            promotion: None,
        });
    }
}

/// #19226: commit the deferred Owner-hit state transitions — synced-session
/// promotion (`apply_deferred_synced_promotion`), Owner hit replay
/// (`replay_owner_hit`), BPF conntrack timeout restamp (`#18530` handshake
/// completion and `#19175` reverse-synthesis close), and `#15947`
/// `note_tcp_seq_scaled` — once the packet has cleared every terminal drop
/// gate and is admitted for delivery.
#[inline]
#[expect(
    clippy::too_many_arguments,
    reason = "#19226: post-gate Owner hit promotion, replay, and TCP sequence note"
)]
fn commit_deferred_owner_hit(
    deferred_replay: &mut Option<DeferredOwnerHitReplay>,
    deferred_tcp_seq_note: &mut Option<(u32, u32, u16, Option<u8>)>,
    sessions: &mut SessionTable,
    session_map: crate::afxdp::bpf_map::SteeringMap<'_>,
    worker_ctx: &WorkerContext<'_>,
    final_decision: SessionDecision,
    worker_id: u32,
    conntrack_v4_fd: c_int,
    conntrack_v6_fd: c_int,
    flow: Option<&SessionFlow>,
    packet_frame: &[u8],
    meta: UserspaceDpMeta,
    now_ns: u64,
    flow_cache_owner_rg_id: &mut i32,
    flow_cache_install_failed: &mut bool,
) {
    let tcp_seq_note = deferred_tcp_seq_note.take();
    if let Some(pending) = deferred_replay.take() {
        // #19226 / #18552 / #19175: run synced promotion BEFORE the Owner
        // replay so a promoted pair's forward half flips `SyncImport ->
        // SharedPromote` before any closing replay emits HA Updates or
        // publishes shared close classes.
        if let Some(mut promotion) = pending.promotion {
            promotion.decision = final_decision;
            // #19226 / #18531 / #10507: zone-policy and SNAT revalidation
            // already ran on this packet before the deferred promotion and may
            // have stamped fresh `LiveEgress` policy provenance and
            // `source_nat_revalidated` at the live generation.
            // `promote_synced_with_origin` (`refresh_in_place`) resets both
            // expecting revalidation to run after it; restore them when this
            // packet already earned fresh `LiveEgress` / matching-NAT SNAT
            // provenance (leaving `#10507 A1`'s `RecordedEgress -> Unvalidated`
            // reset untouched).
            let promotion_is_reverse = promotion.metadata.is_reverse;
            let promotion_key = promotion.key.clone();
            let snat_canonical_key = if promotion_is_reverse {
                crate::session::reverse_session_key(&promotion_key, promotion.decision.nat)
            } else {
                promotion_key.clone()
            };
            let hit_policy_live_fresh =
                sessions.is_policy_revalidated_live_fresh(&promotion_key);
            let partner_policy_live_fresh = promotion_is_reverse
                && sessions.is_policy_revalidated_live_fresh(&snat_canonical_key);
            let live_snat_stamp =
                sessions.source_nat_revalidated_live_snapshot(&snat_canonical_key);
            let (promoted_metadata, suppresses_seed) =
                crate::afxdp::session_glue::apply_deferred_synced_promotion(
                    sessions,
                    session_map,
                    crate::afxdp::session_glue::SharedSessionRefs {
                        sessions: worker_ctx.shared_sessions,
                        nat_sessions: worker_ctx.shared_nat_sessions,
                        forward_wire_sessions: worker_ctx.shared_forward_wire_sessions,
                        owner_rg_indexes: &worker_ctx.shared_owner_rg_indexes,
                        peer_worker_commands: worker_ctx.peer_worker_commands,
                        worker_commands_by_id: worker_ctx.worker_commands_by_id,
                        conntrack: crate::afxdp::session_glue::ConntrackFds {
                            v4: conntrack_v4_fd,
                            v6: conntrack_v6_fd,
                        },
                        tick: crate::afxdp::session_glue::Tick::from_ns(now_ns),
                    },
                    worker_ctx.forwarding,
                    worker_ctx.ha_state,
                    worker_id,
                    promotion,
                );
            if hit_policy_live_fresh {
                sessions.mark_policy_revalidated(
                    &promotion_key,
                    crate::session::PolicyRevalidationKind::LiveEgress,
                );
            }
            if partner_policy_live_fresh {
                sessions.mark_policy_revalidated(
                    &snat_canonical_key,
                    crate::session::PolicyRevalidationKind::LiveEgress,
                );
            }
            if let Some((old_nat, static_nat)) = live_snat_stamp
                && sessions
                    .entry_with_origin(&snat_canonical_key)
                    .is_some_and(|(decision, _, _)| decision.nat == old_nat)
            {
                sessions.mark_source_nat_revalidated(&snat_canonical_key, static_nat);
            }
            if promoted_metadata.owner_rg_id > 0 {
                *flow_cache_owner_rg_id = promoted_metadata.owner_rg_id;
            }
            if suppresses_seed {
                *flow_cache_install_failed = true;
            }
        }
        if pending.authority_deferred {
            // #16042: the Owner replay validates the parsed ack.
            let ack = tcp_seq_note.map(|(_, ack, _, _)| ack);
            let replay = crate::afxdp::session_glue::replay_owner_hit(
                sessions,
                worker_ctx.shared_sessions,
                worker_ctx.shared_nat_sessions,
                worker_ctx.shared_forward_wire_sessions,
                &pending.key,
                now_ns,
                meta.tcp_flags,
                tcp_payload_len(packet_frame, meta),
                ack,
            );
            if let Some(stage_forward_key) = replay.completed_forward_key {
                // #18530 / #19372: Packet 3 (the completing ACK of a fresh TCP
                // 3-way handshake) takes this slow path because SYN and SYN-ACK
                // are flow-cache-ineligible. Refresh the forward conntrack row
                // timeout and state (`ESTABLISHED`) in one RMW at this one-shot
                // transition without waiting for ct-slice or taking shared-map
                // locks.
                let timeout_secs = match sessions.timeout_secs_for(&stage_forward_key) {
                    // #18530 (B2): only fall back to the hitting key's timeout when
                    // it actually transitioned to Established; a still-pending key
                    // must never clobber the forward conntrack row back to 20s.
                    0 if sessions.handshake_state_wire_for(&pending.key)
                        == crate::session::TcpHandshakeState::Established.to_wire() =>
                    {
                        sessions.timeout_secs_for(&pending.key)
                    }
                    secs => secs,
                };
                let state = match sessions.conntrack_state_for(&stage_forward_key) {
                    crate::afxdp::bpf_map::SESS_STATE_NONE
                        if sessions.handshake_state_wire_for(&pending.key)
                            == crate::session::TcpHandshakeState::Established.to_wire() =>
                    {
                        crate::afxdp::bpf_map::SESS_STATE_ESTABLISHED
                    }
                    state => state,
                };
                crate::afxdp::bpf_map::restamp_bpf_conntrack_timeout_and_state(
                    conntrack_v4_fd,
                    conntrack_v6_fd,
                    &stage_forward_key,
                    timeout_secs,
                    state,
                );
            }
            if let Some(promoted_forward_key) = replay.promoted_forward_key {
                // #19372: edge-trigger TCP `SYN_SENT -> SYN_RECV` on reverse
                // SYN-ACK without touching the opening timeout (20s), and
                // edge-trigger non-TCP app-timeout reply promotion (`NEW ->
                // ESTABLISHED` plus app timeout). Fall back to `&pending.key`
                // under asymmetric RSS when only the reverse entry lives in
                // this worker's local table.
                let is_non_tcp = promoted_forward_key.protocol != PROTO_TCP;
                let timeout_secs = if is_non_tcp {
                    match sessions.timeout_secs_for(&promoted_forward_key) {
                        0 => sessions.timeout_secs_for(&pending.key),
                        secs => secs,
                    }
                } else {
                    0
                };
                let state = if is_non_tcp {
                    crate::afxdp::bpf_map::SESS_STATE_ESTABLISHED
                } else {
                    match sessions.conntrack_state_for(&promoted_forward_key) {
                        crate::afxdp::bpf_map::SESS_STATE_NONE => {
                            sessions.conntrack_state_for(&pending.key)
                        }
                        state => state,
                    }
                };
                crate::afxdp::bpf_map::restamp_bpf_conntrack_timeout_and_state(
                    conntrack_v4_fd,
                    conntrack_v6_fd,
                    &promoted_forward_key,
                    timeout_secs,
                    state,
                );
            }
            // #19175 fold 1 / #19226 / #19372: when Owner replay makes TCP
            // close progress (FIN / RST), restamp the forward conntrack row's
            // close timeout and state (`FIN_WAIT`/`CLOSE_WAIT`/`TIME_WAIT`/
            // `CLOSED`) immediately; fall back to `&pending.key` when only the
            // reverse entry exists locally (`conntrack_state` direction-
            // normalizes `is_reverse`). Also restamp a freshly synthesized
            // reverse row when distinct from the forward key.
            if replay.closed_key.is_some() {
                if let Some(closed_forward_key) = replay.closed_forward_key.as_ref() {
                    let timeout_secs = match sessions.timeout_secs_for(closed_forward_key) {
                        0 => sessions.timeout_secs_for(&pending.key),
                        secs => secs,
                    };
                    let state = match sessions.conntrack_state_for(closed_forward_key) {
                        crate::afxdp::bpf_map::SESS_STATE_NONE => {
                            sessions.conntrack_state_for(&pending.key)
                        }
                        state => state,
                    };
                    crate::afxdp::bpf_map::restamp_bpf_conntrack_timeout_and_state(
                        conntrack_v4_fd,
                        conntrack_v6_fd,
                        closed_forward_key,
                        timeout_secs,
                        state,
                    );
                }
                if pending.created && replay.closed_forward_key.as_ref() != Some(&pending.key) {
                    let timeout_secs = sessions.timeout_secs_for(&pending.key);
                    let state = sessions.conntrack_state_for(&pending.key);
                    crate::afxdp::bpf_map::restamp_bpf_conntrack_timeout_and_state(
                        conntrack_v4_fd,
                        conntrack_v6_fd,
                        &pending.key,
                        timeout_secs,
                        state,
                    );
                }
            }
        }
    }
    // #15947 (H29-02 arm 3) / #19226: note TCP sequence/window state only
    // after the Owner packet passed every terminal drop gate AND after the
    // Owner replay above promoted any SYN-ACK pair (#18520 relay ordering).
    if let Some((seq, ack, win, scale)) = tcp_seq_note
        && let Some(flow) = flow
    {
        sessions.note_tcp_seq_scaled(
            &flow.forward_key,
            seq,
            ack,
            win,
            scale,
            tcp_payload_len(packet_frame, meta),
            meta.tcp_flags,
            worker_ctx.forwarding.tcp_maximum_window,
        );
    }
}

#[cfg(test)]
#[path = "miss_local_policer_15949_tests.rs"]
mod miss_local_policer_15949_tests;
#[cfg(test)]
#[path = "stage11_pbr_drop_16480_tests.rs"]
mod stage11_pbr_drop_16480_tests;

#[cfg(test)]
#[path = "pptp_domain_16055_tests.rs"]
mod pptp_domain_16055_tests;

#[cfg(test)]
#[path = "poisoned_dnat_counter_16483_tests.rs"]
mod poisoned_dnat_counter_16483_tests;

#[cfg(test)]
mod pptp_control_teardown_tests_11053 {
    use super::*;
    use crate::session::pptp::PptpCall;

    fn control_key() -> (IpAddr, IpAddr, SessionKey) {
        let (a, b): (IpAddr, IpAddr) = (
            "198.51.100.7".parse().unwrap(),
            "203.0.113.9".parse().unwrap(),
        );
        let key = SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: crate::ip_proto::PROTO_TCP,
            src_ip: a,
            dst_ip: b,
            src_port: 49152,
            dst_port: 1723,
            discriminator: crate::session::TunnelDiscriminator::None,
            routing_domain: 0,
        };
        (a, b, key)
    }

    #[test]
    fn control_close_clears_local_channel_and_queues_peer_forgets_11053() {
        let (a, b, key) = control_key();
        let channel = crate::session::pptp::ControlChannelId::new(a, 49152, b, 1723);
        let mut sessions = SessionTable::new();
        sessions
            .pptp_mut()
            .install(PptpCall::new(a, 0x1111, b, 0x2222), channel, 1)
            .expect("first call");
        sessions
            .pptp_mut()
            .install(PptpCall::new(a, 0x3333, b, 0x4444), channel, 1)
            .expect("second call");
        let inbox = crate::session::pptp_control::PptpControlInbox::default();
        let peer_queues: Vec<_> = (0..3)
            .map(|_| Arc::new(crate::afxdp::WorkerCommandQueue::new()))
            .collect();

        assert_eq!(
            forget_pptp_control_channel(&mut sessions, &inbox, None, &peer_queues, &key, 3),
            (2, 3)
        );
        assert_eq!(sessions.pptp().resolve(a, 0x1111), None);
        assert_eq!(sessions.pptp().resolve(b, 0x4444), None);
        for (worker, queue) in peer_queues.iter().enumerate() {
            let pending = queue.lock().expect("worker queue");
            assert_eq!(pending.len(), 1, "worker {worker} missed channel close");
            assert!(matches!(
                &pending[0],
                WorkerCommand::ForgetPptpControlChannel { control: queued, closed_ns: 3 }
                    if *queued == channel
            ));
        }
    }

    #[test]
    fn full_peer_queue_retries_control_forget_11053() {
        let (a, _, key) = control_key();
        let channel =
            crate::session::pptp::ControlChannelId::new(a, 49152, key.dst_ip, 1723);
        let inbox = crate::session::pptp_control::PptpControlInbox::default();
        // #19303: seed that a peer worker previously learned a call on this
        // channel (while local worker holds 0 calls) so close must fan out.
        inbox.note_channel_taught(channel, 1);
        let mut sessions = SessionTable::new();
        let queue = Arc::new(crate::afxdp::WorkerCommandQueue::new());
        {
            let mut pending = queue.lock().expect("worker queue");
            for _ in 0..crate::afxdp::worker_queue::MAX_PENDING_WORKER_COMMANDS {
                pending.push_back(WorkerCommand::DeleteSynced(key.clone()));
            }
        }

        assert_eq!(
            forget_pptp_control_channel(
                &mut sessions,
                &inbox,
                None,
                std::slice::from_ref(&queue),
                &key,
                7
            ),
            (0, 0)
        );
        {
            let mut pending = queue.lock().expect("worker queue");
            pending.pop_front().expect("make one queue slot");
        }

        crate::afxdp::worker_queue::drain_pptp_control_inbox(
            &inbox,
            &mut sessions,
            std::slice::from_ref(&queue),
            crate::session::pptp_control::CONTROL_DRAIN_INTERVAL_NS + 1,
        );
        let pending = queue.lock().expect("worker queue");
        assert!(matches!(
            pending.back(),
            Some(WorkerCommand::ForgetPptpControlChannel { control, closed_ns: 7 })
                if *control == crate::session::pptp::ControlChannelId::new(a, 49152, key.dst_ip, 1723)
        ));
    }

    #[test]
    fn close_purges_a_buffered_reply_before_the_next_drain_11053() {
        let (a, b, key) = control_key();
        let inbox = crate::session::pptp_control::PptpControlInbox::default();
        assert!(
            inbox.push(crate::session::pptp_control::PendingControlSegment {
                epoch: 0,
                src: a,
                dst: b,
                src_port: 49152,
                dst_port: 1723,
                captured_ns: 9,
                payload: crate::session::pptp_control::fixtures_7699::outgoing_call_reply(
                    0x1111, 0x2222, 1,
                ),
            })
        );
        assert_eq!(inbox.pending_len(), 1);

        let mut sessions = SessionTable::new();
        assert_eq!(
            forget_pptp_control_channel(&mut sessions, &inbox, None, &[], &key, 10),
            (0, 0)
        );
        assert_eq!(
            inbox.pending_len(),
            0,
            "the close must purge the buffered Reply"
        );
        assert_eq!(
            crate::afxdp::worker_queue::drain_pptp_control_inbox(
                &inbox,
                &mut sessions,
                &[],
                2 * crate::session::pptp_control::CONTROL_DRAIN_INTERVAL_NS,
            ),
            0
        );
        assert_eq!(
            sessions.pptp().resolve(b, 0x2222),
            None,
            "the queued Reply must not resurrect a call after close"
        );
    }

    #[test]
    fn local_channel_close_orders_after_queued_install_11053() {
        let (a, b, key) = control_key();
        let control = crate::session::pptp::ControlChannelId::new(a, 49152, b, 1723);
        let call = PptpCall::new(a, 0x1111, b, 0x2222);
        let own_queue = Arc::new(crate::afxdp::WorkerCommandQueue::from_deque(VecDeque::from([
            WorkerCommand::InstallPptpCall {
                call,
                control,
                learned_ns: 1,
                reply_sender: None,
            },
        ])));
        let peer_queue = Arc::new(crate::afxdp::WorkerCommandQueue::new());
        let inbox = crate::session::pptp_control::PptpControlInbox::default();
        // #19303: in production `InstallPptpCall` enters `own_queue` only after
        // draining `inbox`, which records `control` as taught.
        inbox.note_channel_taught(control, 1);
        let mut sessions = SessionTable::new();

        assert_eq!(
            forget_pptp_control_channel(
                &mut sessions,
                &inbox,
                Some(&own_queue),
                std::slice::from_ref(&peer_queue),
                &key,
                2,
            ),
            (0, 2)
        );
        {
            let pending = own_queue.lock().expect("own queue");
            assert!(matches!(
                pending.front(),
                Some(WorkerCommand::InstallPptpCall { .. })
            ));
            assert!(matches!(
                pending.back(),
                Some(WorkerCommand::ForgetPptpControlChannel {
                    control: queued,
                    closed_ns: 2
                }) if *queued == control
            ));
        }

        let result = crate::afxdp::session_glue::apply_worker_commands(
            &own_queue,
            &mut sessions,
            crate::afxdp::SteeringMap::unshared_for_test(-1),
            -1,
            -1,
            &crate::afxdp::ForwardingState::default(),
            &BTreeMap::new(),
            &Arc::new(crate::afxdp::ShardedNeighborMap::new()),
            0,
            &mut VecDeque::new(),
        );
        assert!(!result.commands_backlogged);
        assert_eq!(
            sessions.pptp().resolve(a, 0x1111),
            None,
            "the queued channel close must follow and remove the queued install"
        );
    }
}

#[cfg(test)]
mod tcp_payload_len_14937_tests {
    use super::*;

    fn tcp_frame(payload_len: usize) -> Vec<u8> {
        let total_len = 20 + 20 + payload_len;
        let mut frame = vec![0u8; 14 + total_len];
        frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        let l3 = 14;
        frame[l3] = 0x45;
        frame[l3 + 2..l3 + 4].copy_from_slice(&(total_len as u16).to_be_bytes());
        frame[l3 + 9] = crate::ip_proto::PROTO_TCP;
        frame[l3 + 12..l3 + 16].copy_from_slice(&[10, 0, 0, 1]);
        frame[l3 + 16..l3 + 20].copy_from_slice(&[8, 8, 8, 8]);
        let l4 = l3 + 20;
        frame[l4 + 12] = 5 << 4;
        frame[l4 + 13] = crate::tcp_flags::TCP_ACK | crate::tcp_flags::TCP_PSH;
        frame
    }

    fn meta(payload_offset: u16, frame: &[u8]) -> UserspaceDpMeta {
        UserspaceDpMeta {
            l3_offset: 14,
            l4_offset: 34,
            payload_offset,
            protocol: crate::ip_proto::PROTO_TCP,
            tcp_flags: crate::tcp_flags::TCP_ACK | crate::tcp_flags::TCP_PSH,
            addr_family: libc::AF_INET as u8,
            pkt_len: frame.len() as u16,
            ..UserspaceDpMeta::default()
        }
    }

    /// #14937 slow-path leg: stamped meta (the pre-#14937 happy path).
    #[test]
    fn stamped_meta_reports_payload_14937() {
        let frame = tcp_frame(100);
        assert_eq!(tcp_payload_len(&frame, meta(54, &frame)), 100);
    }

    /// #14937: unstamped meta (payload_offset=0, the suspect
    /// ingress/queue class) must derive payload from the frame, not
    /// report 0 — 0 froze CLOSING entries on those workers.
    /// RED pre-fix: returns 0.
    #[test]
    fn unstamped_meta_derives_payload_from_frame_14937() {
        let frame = tcp_frame(100);
        assert_eq!(tcp_payload_len(&frame, meta(0, &frame)), 100);
    }

    /// Bare ACK (no payload) reports 0 on both stamped and unstamped
    /// metas — the fallback must never invent payload progress.
    #[test]
    fn bare_ack_reports_zero_both_metas_14937() {
        let frame = tcp_frame(0);
        assert_eq!(tcp_payload_len(&frame, meta(54, &frame)), 0);
        assert_eq!(tcp_payload_len(&frame, meta(0, &frame)), 0);
    }

    /// Truncated frame with unstamped meta fails closed (0).
    #[test]
    fn truncated_unstamped_reports_zero_14937() {
        let frame = tcp_frame(100);
        let short = &frame[..40];
        let mut m = meta(0, &frame);
        m.pkt_len = short.len() as u16;
        assert_eq!(tcp_payload_len(short, m), 0);
    }
}
