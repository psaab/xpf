// Provenance: extracted from poll_descriptor/mod.rs at
// 602f34f052 (2026-07-23, #6386): the flowless (no-L4)
// LocalDelivery verdict helpers (#3292/#3600/#4743/#6122) —
// enum FlowlessLocalVerdict, ipv6_ext_header_over_limit_drop,
// flowless_local_delivery_verdict, flowless_base_resolution.
// At that commit each moved bare fn/enum became pub(super), the
// three per-packet-capable fns gained #[inline] (the only
// non-motion change — it restored same-CGU inlining eligibility
// across the new module boundary per the #6386 hot-path
// contract), and the bodies matched their prior location.
// That is a split-time record, not a claim about the current
// tree: this file has been edited since.

use super::filter::{
    emit_pending_filter_log, evaluate_non_pbr_input_filter_policers_cached_with_logical,
    host_inbound_gated_lo0_action,
};
use super::host_inbound_policy::{
    emit_host_inbound_deny_l4, emit_junos_host_deny_l4, junos_host_policy_eval,
};
use super::*;

/// #3292: verdict for the FLOWLESS (no-L4) LocalDelivery security gate. A
/// host-bound flowless packet — a non-first IPv4/IPv6 fragment, or any
/// LocalDelivery packet with no readable L4 header (#2344) — MUST traverse the
/// same management-plane gates the flow-backed LocalDelivery arm applies:
/// host-inbound admission, the lo0 host-bound filter, and `to-zone junos-host`
/// policy. Before #3292 the flowless arm reinjected to the host ungated
/// (fail-open). The synthetic L3 flow carries ports = 0 and is evaluated with
/// `l4_present = false`, so port-bearing host-inbound / lo0 / junos-host terms
/// fail CLOSED while protocol/address/`any` terms still admit — fail-closed
/// without over-gating a legitimately-admitted protocol/address packet.
///
/// Extracted (vs inlined in the un-callable poll loop) so the gate decision is
/// unit-testable; see `flowless_local_delivery_tests`. The poll loop performs
/// the recycle/counter side-effects keyed on the returned verdict. A flowless
/// deny is SILENT (no L4 header to synthesize a reject/RST), mirroring the
/// flowless transit deny — the junos-host deny event is still emitted for parity.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum FlowlessLocalVerdict {
    /// All gates passed (or none configured): deliver to the host.
    Deliver,
    /// Host-inbound denied — silent drop; account `host_inbound_denied_packets`.
    HostInboundDeny,
    /// lo0 host-bound filter discard/reject OR `to-zone junos-host` deny/reject —
    /// silent flowless drop.
    Filtered,
}

/// #4743/#10665: fail-closed drop gate for an over-limit IPv6 extension-header
/// chain. Returns `true` (and bumps `ipv6_ext_header_dropped` on `counters`)
/// when `frame` declares a traversable 8th header. Its bytes need not be
/// present: over-limit takes precedence over truncation at that bound. The
/// caller recycles the descriptor and continues. A truncation before the
/// 8th-header declaration, a real-L4 chain, or a non-IPv6 packet returns
/// `false` (unchanged flowless/normal handling). The caller gates this on
/// `flow.is_none()` so it fires only when the helper could not derive an L4
/// tuple; before #4743 that packet was forwarded flowless (`l4_present =
/// false`), an ext-header IDS-evasion. Factored out (rather than inlined) so it
/// is unit-testable for the RED-on-revert counter assertion.
#[inline]
pub(super) fn ipv6_ext_header_over_limit_drop(
    frame: &[u8],
    addr_family: u8,
    counters: &mut BatchCounters,
) -> bool {
    if crate::afxdp::frame::ipv6_ext_chain_over_limit(frame, addr_family) {
        counters.cold().ipv6_ext_header_dropped += 1;
        return true;
    }
    false
}

#[inline]
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(super) fn flowless_local_delivery_verdict(
    forwarding: &ForwardingState,
    event_stream: Option<&crate::event_stream::EventStreamWorkerHandle>,
    extra: crate::filter::TermMatchExtra<'_>,
    // #15951 fold: `flow` is the WIRE flow (retained for the deny record's
    // 5-tuple); `policy_flow` is the POST-translation flow the caller built
    // from `flowless_nat.rewrite_dst` (`post_nat_l3_flow`), or the same flow
    // when no address-only DNAT/NPTv6 applied. The host-inbound/lo0 gates and
    // the junos-host evaluation judge `policy_flow`; the emitted record keeps
    // `flow` as its tuple and carries `nat` in its `nat_dst_*` fields.
    flow: &SessionFlow,
    policy_flow: &SessionFlow,
    nat: crate::nat::NatDecision,
    meta: UserspaceDpMeta,
    logical_ingress_ifindex: i32,
    from_zone_id: u32,
    ingress_zone_override: Option<u32>,
    packet_len: u64,
    now_ns: u64,
    // #15951: credited with `policy_denied_packets` on a junos-host deny (the
    // flow-backed wrapper credits inside `junos_host_local_policy`; this arm
    // evaluates directly, so it credits here). A lo0-filter `Filtered` verdict
    // is NOT a policy deny and does not credit it.
    counters: &mut BatchCounters,
) -> FlowlessLocalVerdict {
    // #19249: flowless LocalDelivery handles both no-L4 packets (non-first
    // fragments, truncated headers, AH-obscured chains, non-L4 IP protocols)
    // AND every non-query ICMP/ICMPv6 packet (#3290 keeps ICMPv4 errors
    // 3/11/12, ICMPv6 errors 1-4, IPv6 ND 133-136, and ICMPv4 router-discovery
    // 9/10 flowless so they never seed fake sessions).
    //
    // `flow` / `policy_flow` carry synthetic (0, 0) ports by construction, so
    // mark `ports_unknown = true` for BOTH the lo0 filter and the interface
    // input policer below (TCP/UDP/SCTP port predicates fail closed; ICMP
    // type/code predicates are unaffected because `has_l4_ports` is false for
    // ICMP/ICMPv6).
    let mut extra = extra;
    extra.ports_unknown = true;
    // Verified ICMP/ICMPv6 L4 header: `term_match_extra_from_frame` has already
    // proven a family-matched `(addr_family, protocol)` pair,
    // `!non_first_fragment`, `!ipv6_ah_sighted`, exact IPv4 `l4 == l3 + ihl`
    // (or IPv6 `l4 >= l3 + 40`), and `l4 + 2 <= declared_end`. Also require
    // `!extra.is_fragment` (trailing non-first fragments per #14631
    // `is_term_fragment`) and family-paired ICMP/ICMPv6 across
    // `policy_flow.dst_ip`, `meta.addr_family`, `meta.protocol`, and
    // `policy_flow.forward_key.protocol` so cross-family protocol spoofs
    // (`AF_INET` + 58 / `AF_INET6` + 1), non-first fragments, truncated ICMP,
    // AH-obscured chains, and non-ICMP packets ALWAYS pass `None` / `0` and
    // fail closed (`HostInboundDeny`) rather than leaking payload or slack.
    let is_v6 = matches!(policy_flow.dst_ip, IpAddr::V6(_));
    let expected_icmp_proto = if is_v6 { PROTO_ICMPV6 } else { PROTO_ICMP };
    let expected_af = if is_v6 {
        libc::AF_INET6 as u8
    } else {
        libc::AF_INET as u8
    };
    let icmp_l4_verified = meta.addr_family == expected_af
        && meta.protocol == expected_icmp_proto
        && policy_flow.forward_key.protocol == expected_icmp_proto
        && extra.l4_present
        && !extra.is_fragment;
    let packet_icmp = if icmp_l4_verified {
        Some((extra.icmp_type, extra.icmp_code))
    } else {
        None
    };
    // Host-inbound admission FIRST, then the lo0 host-bound filter (#3485
    // order). dst_port = 0 (no L4 port). For verified ICMP/ICMPv6 packets
    // (whole or first-fragment with readable >=2B L4), pass `extra.icmp_type`
    // so the #3171 global ICMPv4/ICMPv6 error accept, #15671/#15931 IPv6 ND
    // default / `ndp except`, and ICMPv4 `router-discovery` (9/10) match the
    // flow-backed arm (`poll_descriptor/mod.rs`) and kernel nft chain
    // (#19234/#19249). When `!icmp_l4_verified`, pass 0 — never globally
    // accepted and never admitted by any concrete ICMP token (`ping`, `ndp`,
    // `router-discovery`), so fragmented/truncated/AH-obscured traffic fails
    // closed.
    // #15951 fold: the service gate judges the POST-translation destination
    // (`policy_flow.dst_ip`, #9529 parity with the flow-backed arms), while the
    // lo0 filter stays on the WIRE flow (Junos filters are pre-NAT).
    let icmp_first_l4_byte = if icmp_l4_verified { extra.icmp_type } else { 0 };
    match host_inbound_gated_lo0_action(
        forwarding,
        logical_ingress_ifindex,
        from_zone_id,
        policy_flow.dst_ip,
        0,
        is_v6,
        icmp_first_l4_byte,
        extra,
        flow,
        meta,
        ingress_zone_override,
        now_ns,
    ) {
        None => {
            // #3610: emit the tuple-rich host-inbound deny event before the
            // silent flowless drop so an operator can see WHICH host-bound
            // flowless flow (a non-first fragment / no-L4 packet) the zone
            // host-inbound gate dropped. Reuses the policy-deny event machinery
            // via the shared helper, identical to the flow-backed arms.
            emit_host_inbound_deny_l4(
                forwarding,
                event_stream,
                flow,
                meta,
                from_zone_id,
                flow.forward_key.dst_port,
                // #14313: flowless — ports are synthetic (0,0), not real L4.
                extra.l4_present,
                now_ns,
            );
            return FlowlessLocalVerdict::HostInboundDeny;
        }
        Some((action, lo0_log)) => {
            // #3615: flowless — no reply can be synthesized (a fragment has no
            // L4 header to build a RST/ICMP unreachable from), so emit the
            // matched lo0 filter-log with the truthful DENY
            // (reject_reply_enqueued = false).
            if let Some(lo0_log) = lo0_log {
                emit_pending_filter_log(event_stream, flow, meta, lo0_log, false, now_ns);
            }
            if !matches!(action, crate::filter::FilterAction::Accept) {
                return FlowlessLocalVerdict::Filtered;
            }
        }
    }
    // `to-zone junos-host` policy AFTER host-inbound admission (Junos order),
    // l4_present = false. A matching deny/reject is a SILENT flowless drop — a
    // fragment has no L4 header to synthesize a RST/ICMP reject from, so #3615
    // logs the truthful DENY (reject_reply_enqueued = false) for observability.
    // #3706: the eval now returns a matching PERMIT too; a flowless fragment is
    // NEVER installed as a session (this synthetic L3 tuple is evaluation- and
    // logging-only), so a permit simply falls through to Deliver with no
    // metadata to carry — only a deny/reject drives the flowless filter drop.
    if let Some(result) = junos_host_policy_eval(
        forwarding,
        policy_flow,
        // #9529/#15951 fold: judged post-translation — `policy_flow` already
        // carries the DNAT/NPTv6-rewritten destination (ports stay 0, as
        // flowless address-only translation rewrites no port).
        (policy_flow.dst_ip, policy_flow.forward_key.dst_port),
        from_zone_id,
        packet_len,
        false,
        packet_icmp,
        now_ns,
        false,
    ) {
        if !matches!(result.action, PolicyAction::Permit) {
            // #15951: a junos-host deny/reject credits the global policy-deny
            // counter exactly once per denied packet.
            counters.cold().policy_denied_packets += 1;
            emit_junos_host_deny_l4(
                forwarding,
                event_stream,
                // Wire flow: the record's 5-tuple is the received tuple; `nat`
                // carries the translated destination it was judged on.
                flow,
                meta,
                policy_flow.forward_key.dst_port,
                &nat,
                from_zone_id,
                result.policy_id,
                result.action,
                // Flowless: no reply is ever synthesized.
                false,
                // #14313: flowless — ports are synthetic (0,0).
                extra.l4_present,
                now_ns,
            );
            return FlowlessLocalVerdict::Filtered;
        }
    }
    // #14317: interface INPUT three-color policer. A flowless host-bound
    // packet never installs a session and never takes a TX-selection leg,
    // so meter the captured handles HERE, once, on the LocalDelivery
    // verdict path. The early input-filter evaluation on the miss arm
    // deferred (`DeferToTxSelection`); only this path knows the packet is
    // host-bound. `extra.ports_unknown` is already set above, so a
    // port-scoped policer term fails closed exactly as the early walk's
    // port terms do; an L3/protocol-scoped term meters here and only here.
    {
        let policers = evaluate_non_pbr_input_filter_policers_cached_with_logical(
            forwarding,
            extra,
            Some(flow),
            meta,
            Some(logical_ingress_ifindex),
        );
        if !policers.is_empty() {
            let action =
                crate::filter::apply_cached_three_color_policers(&policers, now_ns, packet_len);
            if action.drop {
                return FlowlessLocalVerdict::Filtered;
            }
        }
    }
    FlowlessLocalVerdict::Deliver
}

/// The flowless route result and any safe pre-routing destination rewrite.
pub(super) struct FlowlessBaseResolution {
    pub(super) resolution: ForwardingResolution,
    pub(super) nat: NatDecision,
    pub(super) dnat_counter: Option<std::sync::Arc<crate::nat::NatRuleCounter>>,
}

/// #3292 / #3600 / #11435: compute the base forwarding resolution for a
/// FLOWLESS (no-L4) packet. Address-only static-DNAT, DNAT, and inbound NPTv6
/// are resolved before local-address checks and the route lookup, matching the
/// flow-backed pre-routing order. Ambiguous or unsupported translations are
/// fail-closed for transit, but first retain untranslated LocalDelivery so its
/// existing host-inbound gates still run. A TRANSLATED cold-route miss
/// (NoRoute / MissingNeighbor) is returned, not dropped (#12905): the
/// disposition arms own the fail-closed handling and both can carry the
/// recorded rewrite (pending_neigh replay / translated slow-path reinject).
///
/// Ingress-interface local delivery remains ahead of the PBR override, because
/// it identifies the packet's actual ingress interface. Interface-NAT
/// delivery is also checked before the lookup, but it receives the selected
/// table and matches only when that table owns the address (#12086); otherwise
/// the PBR table governs the transit fallback.
#[inline]
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(super) fn flowless_base_resolution(
    forwarding: &ForwardingState,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    now_secs: u64,
    l3_flow: &SessionFlow,
    meta: UserspaceDpMeta,
    packet_icmp: Option<(u8, u8)>,
    nat_wire_info: super::frag_assoc::FlowlessNatWireInfo,
    ingress_zone_override: Option<u32>,
    fabric_ingress_scope_ifindex: Option<i32>,
    route_override: Option<&str>,
    ambiguous_fabric_arrival: bool,
) -> Option<FlowlessBaseResolution> {
    // #15117: on-link NDP (ICMPv6 133-137, hop 255) to a NAT external must
    // reach the kernel proxy-NDP, not be destination-translated to the
    // internal host. Skip pre-routing NAT entirely and resolve the
    // ORIGINAL destination locally when the NAT external / interface-NAT
    // / local table owns it; otherwise fall through untranslated so the
    // normal FIB/policy path adjudicates it (never a rewrite).
    if super::frag_assoc::is_ndp_hop255(nat_wire_info) {
        if let Some(local) =
            flowless_local_resolution(forwarding, meta, l3_flow.dst_ip, route_override)
        {
            let resolution = enforce_ha_resolution_snapshot(forwarding, ha_state, now_secs, local);
            return Some(FlowlessBaseResolution {
                resolution,
                nat: NatDecision::default(),
                dnat_counter: None,
            });
        }
        let resolution = enforce_ha_resolution_snapshot(
            forwarding,
            ha_state,
            now_secs,
            lookup_forwarding_resolution_in_table_with_dynamic(
                forwarding,
                dynamic_neighbors,
                l3_flow.dst_ip,
                route_override,
            )
            .resolution,
        );
        return Some(FlowlessBaseResolution {
            resolution,
            nat: NatDecision::default(),
            dnat_counter: None,
        });
    }
    let (nat, dnat_counter) = match super::frag_assoc::flowless_pre_routing_destination_nat(
        forwarding,
        l3_flow,
        meta,
        nat_wire_info,
        ingress_zone_override,
        fabric_ingress_scope_ifindex,
        packet_icmp,
        ambiguous_fabric_arrival,
    ) {
        super::frag_assoc::FlowlessPreRoutingNat::None => (NatDecision::default(), None),
        super::frag_assoc::FlowlessPreRoutingNat::Translated { decision, counter } => {
            (decision, counter)
        }
        super::frag_assoc::FlowlessPreRoutingNat::Untranslatable => {
            let resolution =
                flowless_local_resolution(forwarding, meta, l3_flow.dst_ip, route_override)?;
            // #14662: a local hit is still HA-gated (see below).
            let resolution =
                enforce_ha_resolution_snapshot(forwarding, ha_state, now_secs, resolution);
            return Some(FlowlessBaseResolution {
                resolution,
                nat: NatDecision::default(),
                dnat_counter: None,
            });
        }
        super::frag_assoc::FlowlessPreRoutingNat::Poisoned { counter } => {
            // #15534: poisoned DNAT claims the flowless packet — drop it
            // (returning None recycles the descriptor in the caller, the
            // same terminal signal the Untranslatable-local miss uses).
            // The poisoned rule's hit counter is counted here because no
            // session is ever installed for a dropped packet.
            if let Some(counter) = &counter {
                counter.add(meta.pkt_len as u64);
            }
            return None;
        }
    };
    let dst = nat.rewrite_dst.unwrap_or(l3_flow.dst_ip);
    // #14662: HA enforcement applies to a local hit exactly as to a FIB
    // resolution. The pre-fix `unwrap_or_else` ran it only on a local miss,
    // so a peer-owned RG's local/interface-NAT address delivered on the
    // inactive node. `enforce_ha_resolution_snapshot` already handles
    // LocalDelivery (including the empty-ha_state standalone contract).
    let untranslated_nat_local = nat.rewrite_dst.is_none()
        && match dst {
            IpAddr::V4(v4) => forwarding.local_nat_to_self_v4.contains_key(&v4),
            IpAddr::V6(v6) => forwarding.local_nat_to_self_v6.contains_key(&v6),
        };
    let resolution = match flowless_local_resolution(forwarding, meta, dst, route_override) {
        Some(local) => enforce_ha_resolution_snapshot(forwarding, ha_state, now_secs, local),
        None if untranslated_nat_local => enforce_ha_resolution_snapshot(
            forwarding,
            ha_state,
            now_secs,
            lookup_forwarding_resolution_without_nat_local(
                forwarding,
                Some(dynamic_neighbors),
                dst,
                route_override,
            )
            .resolution,
        ),
        None => enforce_ha_resolution_snapshot(
            forwarding,
            ha_state,
            now_secs,
            lookup_forwarding_resolution_in_table_with_dynamic(
                forwarding,
                dynamic_neighbors,
                dst,
                route_override,
            )
            .resolution,
        ),
    };
    // #12905: a translated resolution that lands on NoRoute or MissingNeighbor
    // is NOT dropped here. The cold dispositions carry the rewrite downstream:
    // the MissingNeighbor arm parks the frame in pending_neigh with this
    // decision (the retry TX applies it via rewrite_forwarded_frame_in_place)
    // and the NoRoute arm reinjects through extract_l3_packet_with_nat, which
    // applies the recorded rewrite before the kernel FIB sees the packet.
    // Dropping here blackholed every flowless static-DNAT/DNAT/NPTv6 flow at
    // cold start (before zone policy and neighbor resolution could run) while
    // the untranslated population kept its probe/defer/retry liveness.
    Some(FlowlessBaseResolution {
        resolution,
        nat,
        dnat_counter,
    })
}

#[inline]
fn flowless_local_resolution(
    forwarding: &ForwardingState,
    meta: UserspaceDpMeta,
    dst: IpAddr,
    resolving_table: Option<&str>,
) -> Option<ForwardingResolution> {
    ingress_interface_local_resolution_on_session_miss(
        forwarding,
        meta.ingress_ifindex as i32,
        meta.ingress_vlan_id,
        dst,
        meta.protocol,
    )
    .or_else(|| {
        interface_nat_local_resolution_on_session_miss(
            forwarding,
            dst,
            meta.protocol,
            resolving_table,
        )
    })
}

#[cfg(test)]
#[path = "flowless_verdict_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "flowless_icmp_host_inbound_19249_tests.rs"]
mod flowless_icmp_frame_host_inbound_19249_tests;
