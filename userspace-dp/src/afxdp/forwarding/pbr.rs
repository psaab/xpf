//! #5650: policy-based routing — ingress route-table override resolution and
//! its reject-sink/override types. Pure code-motion split out of
//! `forwarding/mod.rs` (behavior-identical).

use super::*;

/// #4392: a reject-reply sink for the flow-backed PBR drop path. Present on the
/// flow-backed session-miss path, which carries a full L4 header and can
/// synthesize a TCP RST / ICMP-unreachable exactly like a non-PBR `then reject`.
/// `None` on the flowless path (a non-first fragment / L3-only packet has no L4
/// header to reflect), where a PBR `reject`/`discard` degrades to a silent drop
/// — identical to the flowless non-PBR input-filter deny.
pub(in crate::afxdp) struct PbrRejectSink<'a> {
    pub(in crate::afxdp) tx_pipeline: &'a mut crate::afxdp::worker::WorkerTxPipeline,
    pub(in crate::afxdp) ingress_ifindex: i32,
    pub(in crate::afxdp) counters: &'a mut crate::afxdp::BatchCounters,
}

/// #4392: the route-lookup decision returned by `ingress_route_table_override`.
///
/// A PBR term `from { ... } then { routing-instance X; reject | discard; }`
/// carries BOTH a routing-instance override AND a drop action. Before this fix
/// the override was applied unconditionally and the packet was FORWARDED into
/// VRF X — a VRF leak plus a false audit (the filter log recorded a deny while
/// the data plane forwarded). The drop action now gates the override.
pub(in crate::afxdp) enum RouteOverride {
    /// No interface input filter affects route lookup here, or no PBR
    /// routing-instance term matched. Use the default route table.
    None,
    /// A PBR routing-instance term matched with a non-drop (accept) action.
    /// Steer to `<ri>.inet[6].0`, or to the global `inet[6].0` tables for the
    /// literal Juniper target `default`, then forward.
    /// #9752: carries the installing-table identity alongside the string so
    /// the miss path stamps the session without reverse-parsing the name
    /// (which could desync from this formation site).
    Table {
        /// The override table for this packet's family.
        table: String,
        /// The target instance's stable domain id (zero for literal `default`).
        domain: u32,
        /// The owner check for `domain` (same hash's high half; zero for `default`).
        check: u32,
    },
    /// A PBR routing-instance term matched with a `reject`/`discard` action.
    /// The caller MUST DROP: do NOT apply the override, do NOT route-lookup or
    /// forward. Any reject reply (TCP RST / ICMP unreachable) has already been
    /// synthesized inside `ingress_route_table_override` when a `PbrRejectSink`
    /// was supplied and the action is `reject`; `discard`, and the flowless
    /// (sink-less) path, drop silently.
    Drop,
}

/// Route result plus whether a routing-instance term supplied it. The tunnel
/// outer-filter gate retains the PBR result across an ECN construction failure;
/// a non-PBR native route must instead be resolved again with the ordinary
/// ingress-zone override.
pub(in crate::afxdp) struct RouteTableOverrideOutcome {
    pub(in crate::afxdp) route_override: RouteOverride,
    pub(in crate::afxdp) pbr_matched: bool,
}

const FBF_DEFAULT_ROUTING_INSTANCE: &str = "default";

/// Resolve a matched FBF target to its route table and session identity.
/// Juniper's literal `default` is the global master-RIB alias; unlike a named
/// routing instance it uses the default table identity `(0, 0)`.
pub(in crate::afxdp) fn pbr_table_target(
    routing_instance: &str,
    is_v6: bool,
) -> (String, (u32, u32)) {
    if routing_instance == FBF_DEFAULT_ROUTING_INSTANCE {
        let table = if is_v6 {
            DEFAULT_V6_TABLE
        } else {
            DEFAULT_V4_TABLE
        };
        return (table.to_string(), (0, 0));
    }
    let identity = crate::session::install_table_identity(routing_instance);
    let table = if is_v6 {
        format!("{routing_instance}.inet6.0")
    } else {
        format!("{routing_instance}.inet.0")
    };
    (table, identity)
}

#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(in crate::afxdp) fn ingress_route_table_override(
    forwarding: &ForwardingState,
    frame: &[u8],
    meta: UserspaceDpMeta,
    flow: &SessionFlow,
    ingress_zone_override: Option<u32>,
    event_stream: Option<&crate::event_stream::EventStreamWorkerHandle>,
    now_ns: u64,
    reject_sink: Option<PbrRejectSink<'_>>,
) -> RouteOverride {
    ingress_route_table_override_with_mode(
        forwarding,
        frame,
        meta,
        flow,
        ingress_zone_override,
        event_stream,
        now_ns,
        reject_sink,
        true,
    )
    .route_override
}

#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(in crate::afxdp) fn ingress_route_table_override_with_result(
    forwarding: &ForwardingState,
    frame: &[u8],
    meta: UserspaceDpMeta,
    flow: &SessionFlow,
    ingress_zone_override: Option<u32>,
    event_stream: Option<&crate::event_stream::EventStreamWorkerHandle>,
    now_ns: u64,
    reject_sink: Option<PbrRejectSink<'_>>,
) -> RouteTableOverrideOutcome {
    ingress_route_table_override_with_mode(
        forwarding,
        frame,
        meta,
        flow,
        ingress_zone_override,
        event_stream,
        now_ns,
        reject_sink,
        true,
    )
}

/// Re-resolve the route for a previously accepted tunnel outer when the gate
/// found no matching PBR term. Suppresses routing-filter counts and logs; a
/// matched PBR override should instead be reused from the gate result.
pub(in crate::afxdp) fn ingress_route_table_override_uncounted(
    forwarding: &ForwardingState,
    frame: &[u8],
    meta: UserspaceDpMeta,
    flow: &SessionFlow,
    ingress_zone_override: Option<u32>,
    now_ns: u64,
    reject_sink: Option<PbrRejectSink<'_>>,
) -> RouteOverride {
    ingress_route_table_override_uncounted_with_result(
        forwarding,
        frame,
        meta,
        flow,
        ingress_zone_override,
        now_ns,
        reject_sink,
    )
    .route_override
}

pub(in crate::afxdp) fn ingress_route_table_override_uncounted_with_result(
    forwarding: &ForwardingState,
    frame: &[u8],
    meta: UserspaceDpMeta,
    flow: &SessionFlow,
    ingress_zone_override: Option<u32>,
    now_ns: u64,
    reject_sink: Option<PbrRejectSink<'_>>,
) -> RouteTableOverrideOutcome {
    ingress_route_table_override_with_mode(
        forwarding,
        frame,
        meta,
        flow,
        ingress_zone_override,
        None,
        now_ns,
        reject_sink,
        false,
    )
}

#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
fn ingress_route_table_override_with_mode(
    forwarding: &ForwardingState,
    frame: &[u8],
    meta: UserspaceDpMeta,
    flow: &SessionFlow,
    ingress_zone_override: Option<u32>,
    event_stream: Option<&crate::event_stream::EventStreamWorkerHandle>,
    now_ns: u64,
    reject_sink: Option<PbrRejectSink<'_>>,
    count: bool,
) -> RouteTableOverrideOutcome {
    // #16503: a validated V2 fabric stamp names the peer's logical ingress
    // in `fabric_ingress_ifindex`; the raw `ingress_ifindex` is then the
    // fabric link, which carries no customer FBF filter. Mirror the CoS
    // re-walk's effective-ingress rule (#14663): consult the scope's filter
    // so the receiver re-applies the sender's `then routing-instance` steer.
    // Stage 9 populates this field only for a ValidScoped stamp, and the
    // poll path clears it when the owner-RG gate withholds the zone, so an
    // ambiguous stamp (which leaves it 0) never consults the scope filter.
    // V1-only punts keep the fabric-link lookup — a documented limitation,
    // as they carry no scoped ingress identity.
    let ingress_ifindex = if meta.fabric_ingress_ifindex != 0 {
        meta.fabric_ingress_ifindex as i32
    } else {
        resolve_ingress_logical_ifindex_with_frame(
            forwarding,
            meta.ingress_ifindex as i32,
            meta.ingress_vlan_id,
            frame,
        )
        .unwrap_or(meta.ingress_ifindex as i32)
    };
    let is_v6 = matches!(flow.dst_ip, IpAddr::V6(_));
    // #10312: native RI membership is the fallback route-table scope when no
    // PBR routing-instance term supplies an explicit override. The same helper
    // is used by reverse-session synthesis, so forward/reverse table identity
    // cannot drift.
    let native_route_table = || {
        match crate::afxdp::forwarding::native_route_table_for_flow_target(
            forwarding,
            flow.forward_key.routing_domain,
            meta.ingress_ifindex as i32,
            meta.ingress_vlan_id,
            ingress_zone_override,
            flow.dst_ip,
        ) {
            crate::afxdp::forwarding::NativeRouteTable::Default => RouteOverride::None,
            crate::afxdp::forwarding::NativeRouteTable::Table {
                table,
                domain,
                check,
            } => RouteOverride::Table {
                table,
                domain,
                check,
            },
            // A nonzero domain with a missing/invalid registry row MUST NOT
            // fall through to MAIN. Drop is the existing terminal arm the
            // poll caller handles without a second table lookup.
            crate::afxdp::forwarding::NativeRouteTable::Unresolvable { .. } => RouteOverride::Drop,
        }
    };
    // #6236 PR-2C: borrow the route-lookup-affecting filter once. A missing
    // filter is the ordinary native-RI path, not an implicit MAIN override.
    let Some(filter) = crate::filter::interface_filter_route_lookup_affecting(
        &forwarding.filter_state,
        ingress_ifindex,
        is_v6,
    ) else {
        return RouteTableOverrideOutcome {
            route_override: native_route_table(),
            pbr_matched: false,
        };
    };
    // #2362: PBR terms may carry per-packet L4 match conditions (tcp-flags /
    // is-fragment / icmp-type / icmp-code); build the extra inputs so a
    // `from { tcp-flags ...; } then routing-instance ...` term matches exactly
    // the authored packets. Built AFTER the precheck so a non-route-lookup-
    // affecting filter pays no extra-build.
    let extra = crate::afxdp::frame::term_match_extra_from_frame(frame, meta);
    // #9894 (GPT-2) / #16502: a (0,0)-ported flow is an L3-only enforcement
    // context (ports 0-substituted by construction, #3291) — its "ports" are
    // not on the wire, so port-constrained terms must fail closed instead of
    // matching the synthetic value (a `destination-port 0` positive term or
    // a negated/except term would otherwise spuriously steer). A real
    // TCP/UDP flow never has both ports zero; the builder cannot know (it
    // never sees the flow), so the bit is set HERE, where the evaluated
    // tuple is known, via the shared helper every sibling walk also uses.
    let extra = crate::filter::mark_ports_unknown_for_zero_flow(
        extra,
        flow.forward_key.src_port,
        flow.forward_key.dst_port,
    );
    // #10729 X2-F6: a v6 chain sighting AH steers as proto 51 (identity for
    // flow-backed callers: they never sight AH, since AH packets are flowless).
    let eval_protocol = crate::afxdp::frame::flowless_effective_protocol(frame, meta);
    let routing_result = if count {
        crate::filter::evaluate_filter_ref_routing_instance_event_counted(
            filter,
            flow.src_ip,
            flow.dst_ip,
            eval_protocol,
            flow.forward_key.src_port,
            flow.forward_key.dst_port,
            meta.dscp,
            extra,
            meta.pkt_len as u64,
        )
    } else {
        crate::filter::evaluate_filter_ref_routing_instance_uncounted(
            filter,
            flow.src_ip,
            flow.dst_ip,
            eval_protocol,
            flow.forward_key.src_port,
            flow.forward_key.dst_port,
            meta.dscp,
            extra,
        )
    };
    let Some(routing_result) = routing_result else {
        // #10312: a route-lookup-affecting filter can still have no matching
        // routing-instance term. Native RI membership remains the table scope.
        return RouteTableOverrideOutcome {
            route_override: native_route_table(),
            pbr_matched: false,
        };
    };
    // #4392: a matched PBR routing-instance term may ALSO carry a drop action
    // (`then { routing-instance X; reject | discard; }`). Such a term is a DENY,
    // NOT a forward: the routing-instance override must NOT be applied. On the
    // flow-backed session-miss path a `PbrRejectSink` is supplied, so a `reject`
    // synthesizes the TCP RST / ICMP-unreachable reply here — byte-identical to
    // a non-PBR `then reject` — and its ACTUAL outcome is threaded into the
    // filter log (#3615) below. A `discard`, and the flowless (sink-less) path,
    // drop silently.
    let is_drop = matches!(
        routing_result.action,
        crate::filter::FilterAction::Reject(_) | crate::filter::FilterAction::Discard
    );
    let reject_reply_enqueued = match (routing_result.action, reject_sink) {
        (crate::filter::FilterAction::Reject(reject_msg), Some(sink)) => {
            crate::afxdp::poll_descriptor::reject_reply::enqueue_filter_reject_reply(
                sink.tx_pipeline,
                forwarding,
                event_stream,
                sink.ingress_ifindex,
                frame,
                meta,
                flow,
                sink.counters,
                reject_msg,
            )
        }
        _ => false,
    };
    // #2619: emit the accumulated log_match — it captures fall-through
    // `then { log; next term; }` terms ahead of the routing-instance term that
    // the PBR path previously dropped, AND the routing-instance term's own log
    // (latest matched wins). Its action is already normalized to the verdict the
    // packet receives (#2616). Falls back to nothing when no matched term logged.
    if let Some(log_match) = routing_result.log_match {
        let ingress_zone_id = ingress_zone_override
            .filter(|id| forwarding.zone_id_to_name.contains_key(id))
            .or_else(|| forwarding.ifindex_to_zone_id.get(&ingress_ifindex).copied())
            .or_else(|| {
                forwarding
                    .ifindex_to_zone_id
                    .get(&(meta.ingress_ifindex as i32))
                    .copied()
            })
            .unwrap_or(0);
        emit_filter_log_event(
            event_stream,
            flow,
            meta,
            ingress_zone_id,
            0,
            log_match.filter_id,
            log_match.term_id,
            log_match.action,
            FilterLogSource::Pbr,
            // #2520: AppID via the hot-path app_catalog.lookup.
            resolve_flow_app_id(&forwarding.app_catalog, flow),
            // #3615/#4392: report the TRUTHFUL reject outcome. A forward
            // (non-drop) PBR term never rejects (false). A `then reject` on the
            // flow-backed session-miss path synthesizes an RST/ICMP reply above
            // and logs REJECT; a `discard`, or the flowless (sink-less) path,
            // logs the truthful DENY (silent drop).
            reject_reply_enqueued,
            now_ns,
        );
    }
    if is_drop {
        // #4392: reject/discard PBR term — the caller must drop; do NOT apply
        // the routing-instance override or route-lookup/forward.
        return RouteTableOverrideOutcome {
            route_override: RouteOverride::Drop,
            pbr_matched: true,
        };
    }
    let routing_instance = routing_result.routing_instance;
    // #9752: the identity travels with the string (no reverse-parsing at the
    // stamp site). The shared target builder also maps Juniper's `default`
    // alias to the global table and zero identity.
    let (table, (domain, check)) = pbr_table_target(routing_instance, is_v6);
    RouteTableOverrideOutcome {
        route_override: RouteOverride::Table {
            table,
            domain,
            check,
        },
        pbr_matched: true,
    }
}

/// #9752/#12056: the installing-table stamp follows the miss arm. A named
/// PBR override stamps its identity for table lookups and non-tunneled local
/// delivery; local outcomes without an override, blocked outcomes, and tunnel
/// outcomes remain `(0,0)`. Tunnel egress remains endpoint-pinned and table-free.
pub(in crate::afxdp) fn install_table_stamp_for_miss(
    pbr_install_table: Option<(u32, u32)>,
    resolved_in_table: bool,
    resolution: ForwardingResolution,
) -> (u32, u32) {
    if resolution.tunnel_endpoint_id != 0 {
        return (0, 0);
    }
    if resolved_in_table || resolution.disposition == ForwardingDisposition::LocalDelivery {
        pbr_install_table.unwrap_or((0, 0))
    } else {
        (0, 0)
    }
}
