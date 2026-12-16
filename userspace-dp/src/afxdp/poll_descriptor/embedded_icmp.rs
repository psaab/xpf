// #5690: generic embedded-ICMP NAT reversal, wired into the FLOWLESS poll
// arm — the path an inbound non-query ICMP error actually takes.
//
// An ICMP error (Time-Exceeded, Destination-Unreachable, Packet-Too-Big,
// Parameter-Problem, Redirect, ...) carries the offending datagram quoted in
// its payload. When that quoted datagram belongs to a NAT'd flow, the quoted
// inner header still holds the POST-NAT (public/SNAT) tuple, and the error's
// outer destination is the firewall's own NAT address. To deliver the error to
// the real internal host, the inner quoted packet must be reverse-translated
// back to the pre-NAT tuple and the frame forwarded toward the client.
//
// Why this lives on the flowless path: #3290 makes every non-query ICMP type
// FLOWLESS — `parse_session_flow_from_bytes` discards the metadata pseudo-port
// so the shim's ungated `[l4+4..l4+6)` control word can never seed a fake
// identifier-keyed session (session-table pollution / spurious collisions).
// That routing is correct and MUST be preserved. But it also meant this
// reversal — historically wired only into the FLOW-BACKED session-miss arm —
// could never run in production: a real ICMP error never has a flow, so it
// never entered that arm. The helper below is invoked from the flowless arm,
// where these errors land, so the capability is live and not merely
// helper-tested. The suppression's legitimate effect (no fake session) is
// untouched: the reversed error is queued as a prebuilt forward with
// `flow_key: None`, so it never becomes a session / flow-cache authority.

use super::*;

/// Outcome of [`try_reverse_embedded_icmp_error`].
pub(in crate::afxdp) enum EmbeddedIcmpReversal {
    /// A live session matched and the related error frame was queued as a
    /// prebuilt forward toward the quoted packet's original source. NAT'd
    /// matches are reverse-translated; untranslated matches preserve the wire
    /// tuple. The original descriptor is now owned by that
    /// `PendingForwardRequest`; the caller MUST then pop + recycle on deny and
    /// MUST stop processing this descriptor.
    /// `related_admit` is true for the type-scoped, zone-validated same-family
    /// path-error contract (#10286/#10684/#18174), or for a NAT64 path error
    /// of any supported type after its arm validates arrival against the
    /// quoted session's direction (#18557). A NAT'd same-family reply-quote
    /// error retains the PMTUD-only admission (#10666). Anything else keeps it
    /// false and the caller adjudicates the queued prebuilt against zone policy.
    Queued {
        related_admit: bool,
        /// #13649/#14123: builders rewrite the outer source before the
        /// queued policy gate (outbound SNAT re-NAT; NAT64 V6→V4 pool
        /// rewrite); retain the actual ingress source for policy.
        policy_src_ip: Option<IpAddr>,
        /// #14316: the ORIGINAL packet's ICMP type/code, captured before
        /// in-place translation rewrites them (NAT64 V4→V6 / V6→V4). The
        /// queued gate prefers this over the translated frame's type/code
        /// so icmp-type terms judge the arriving error, not its RFC 7915
        /// translation. `None` for producers that do not translate.
        policy_icmp: Option<(u8, u8)>,
        /// #10667: the F-077 gating key the matcher charged — the caller
        /// refunds it via `SessionTable::refund_icmp_error_not_delivered`
        /// when the queued prebuilt is policy-refused.
        budget_key: SessionKey,
    },
    /// A NAT'd flow matched and a reversed frame was built, but the egress
    /// CoS / output classification dropped it. The caller MUST recycle the
    /// descriptor and stop processing it (fail-closed: never generate an ICMP
    /// error in response to an ICMP error).
    Dropped,
    /// #15941: like `Dropped`, but the terminal verdict was specifically
    /// the egress output-filter/policer `cos.drop`, so the caller counts
    /// it as a transit output-filter drop (plus ring attribution) instead
    /// of folding it into the silent `Dropped` recycle.
    OutputFilterDropped,
    /// #19164 review (P1-2): an authoritative non-forward verdict (such as
    /// `HAInactive`, `DiscardRoute`, `NoRoute`, `TableUnavailable`,
    /// `PolicyDenied`, or an unsendable `FabricRedirect`) from the reply
    /// pipeline or fail-closed redirect restamp. Refunded before return; the
    /// caller records the refusal counters/exception for the carried
    /// resolution and recycles the descriptor without falling through to
    /// `flowless_base_resolution`.
    TerminalDrop(ForwardingResolution),
    /// No matching session / unbuildable reversed frame. The caller falls
    /// through to normal flowless enforcement, unchanged.
    NotHandled,
}


/// #19164 v3 (D1): the arrival facts of an embedded ICMP error, mapped onto the
/// `FabricArrival::Packet` a reply arriving the same way would carry:
/// - `fabric_ingress`: the session fabric-ingress flag the hit arm receives
///   (`fabric_ingress_for_session`);
/// - `fabric_link_ingress`: arrival on the fabric link itself (the retain verdict
///   and #16217 are then skipped, anti-loop);
/// - the HA startup grace. Never `fabric_adopted`: an error is not a session
///   packet the #16217 adoption gate proved.
#[derive(Clone, Copy, Debug, Default)]
pub(in crate::afxdp) struct EmbeddedIcmpArrival {
    pub(in crate::afxdp) fabric_ingress: bool,
    pub(in crate::afxdp) fabric_link_ingress: bool,
    pub(in crate::afxdp) ha_startup_grace_until_secs: u64,
}

/// Attempt the generic embedded-ICMP NAT reversal for a non-query ICMP error
/// on the flowless poll path. Returns [`EmbeddedIcmpReversal`] telling the
/// caller how the descriptor was consumed. Invoked for every classified ICMP
/// error; only a live-session match can produce a reversal.
/// #16053: `ambiguous_zone` is the withheld claimed zone of a #15916
/// ambiguous fabric stamp. It is promoted to an arrival-zone override
/// ONLY after the quoted session's finalized resolution proves local
/// owner-RG ownership (the same V2 predicate as
/// `transit_policy::promoted_zone_override`); an unowned claim leaves the raw
/// fabric arrival zone in force, so it can never manufacture RELATED.
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(in crate::afxdp) fn try_reverse_embedded_icmp_error(
    desc: XdpDesc,
    // #8271: the frame this function PARSES. On a native-GRE-decapped packet
    // this is the owned inner frame, NOT the raw UMEM frame `desc` points at.
    // `meta` describes the inner packet after `stage_native_gre_decap` rebinds
    // it, so every read here must be at inner offsets against the inner bytes.
    // Pairing `meta` with the un-decapped outer frame is the #1885/#1902 class:
    // two other arms of `poll_binding_process_descriptor` were fixed for it and
    // these were not. `desc` is still the OUTER descriptor and stays that way —
    // it is used only to queue/recycle the original UMEM frame, which is
    // correct.
    packet_frame: &[u8],
    meta: UserspaceDpMeta,
    binding_index: usize,
    sessions: &mut SessionTable,
    worker_ctx: &WorkerContext,
    scratch_forwards: &mut Vec<PendingForwardRequest>,
    now_ns: u64,
    now_secs: u64,
    ingress_zone_override: Option<u32>,
    ambiguous_zone: Option<u32>,
    arrival: EmbeddedIcmpArrival,
) -> EmbeddedIcmpReversal {
    #[cfg(feature = "debug-log")]
    let icmpv6_trace = meta.protocol == PROTO_ICMPV6
        && ICMPV6_EMBED_LOGGED.fetch_add(1, Ordering::Relaxed) < 32;
    let mut icmp_match = match try_embedded_icmp_nat_match_from_frame_with_owner_indexes(
        packet_frame,
        meta,
        sessions,
        worker_ctx.forwarding,
        worker_ctx.dynamic_neighbors,
        worker_ctx.shared_sessions,
        worker_ctx.shared_nat_sessions,
        worker_ctx.shared_owner_rg_indexes,
        worker_ctx.shared_forward_wire_sessions,
        now_ns,
        ingress_zone_override,
    ) {
        EmbeddedMatchOutcome::Match(m) => m,
        // #9901 (F-077): a session MATCHED but its per-session error budget
        // is exhausted. Drop the descriptor — falling through to flowless
        // forwarding would keep delivering the "suppressed" error under an
        // ICMP-permitting policy (an outbound-SNAT error would even forward
        EmbeddedMatchOutcome::BudgetDenied => return EmbeddedIcmpReversal::Dropped,
        EmbeddedMatchOutcome::NoMatch => {
            #[cfg(feature = "debug-log")]
            if icmpv6_trace {
                debug_log!(
                    "ICMPV6_EMBED: no_match ingress_if={} proto={}",
                    meta.ingress_ifindex,
                    meta.protocol,
                );
            }
            return EmbeddedIcmpReversal::NotHandled;
        }
    };
    #[cfg(feature = "debug-log")]
    if icmpv6_trace {
        debug_log!(
            "ICMPV6_EMBED: match orig_src={} orig_port={} nat={:?} resolution={:?} egress_if={} tx_if={} neigh={:?}",
            icmp_match.original_src,
            icmp_match.original_src_port,
            icmp_match.nat,
            icmp_match.resolution.disposition,
            icmp_match.resolution.egress_ifindex,
            icmp_match.resolution.tx_ifindex,
            icmp_match.resolution.neighbor_mac,
        );
    }
    // A matched quote is a live-session RELATED candidate, translated or
    // not. Carry its expected arrival zone to the queued-policy adjudicator:
    // a zone-consistent path error may use the RELATED shortcut, while a
    // cross-zone or unresolved arrival receives ordinary arrival-to-egress
    // policy judgment. Each builder independently guards its address/port
    // writes, so untranslated output remains wire-identical apart from
    // checksum refresh (#9030 widened the rewrite predicate the builders use
    // to every NAT field).
    let arrival_zone = actual_embedded_icmp_ingress_zone(
        worker_ctx.forwarding,
        meta,
        ingress_zone_override,
    );
    // Fabric finalization must NOT consult the withheld claimed zone: a
    // non-owner FabricRedirect is adjudicated on the peer, and passing the
    // claim here would stamp it into the redirect before owner proof.
    // #19164 v3 (D2): a FORWARD quote that matched a reverse session returns by
    // the verdict a REPLY on that reverse gets (`reverse_reply_resolution`: the
    // lookup variant, the alias handoff, prefer-local, HA, fabric composition,
    // the retain verdict, #19171 Stage A live HA / more-specific route
    // judgment, #16217). That verdict is
    // already HA-judged, so it replaces the finalization rather than feeding
    // it: HA runs once. Every other match finalizes its resolution as before.
    let used_reply_verdict = icmp_match.reply_reverse.is_some();
    let pre_restamp_resolution = match icmp_match.reply_reverse.take() {
        Some(reverse) => {
            let resolved_key = reverse.hit.key.as_ref(&reverse.flow.forward_key);
            crate::afxdp::session_glue::reverse_reply_resolution(
                sessions,
                Some(worker_ctx.shared_sessions),
                worker_ctx.forwarding,
                worker_ctx.ha_state,
                worker_ctx.dynamic_neighbors,
                now_secs,
                &reverse.hit.lookup,
                resolved_key,
                reverse.hit.origin,
                reverse
                    .hit
                    .shared_entry
                    .as_ref()
                    .map(|entry| entry.leak_incarnation),
                &reverse.flow,
                sessions.forwarding_resolution_is_stale(reverse.hit.lookup.forwarding_generation),
                crate::afxdp::session_glue::FabricArrival::Packet {
                    fabric_ingress: arrival.fabric_ingress,
                    fabric_link_ingress: arrival.fabric_link_ingress,
                    ingress_ifindex: meta.ingress_ifindex as i32,
                    ha_startup_grace_until_secs: arrival.ha_startup_grace_until_secs,
                    fabric_adopted: false,
                    adopted_recovery: None,
                },
                None,
            )
        }
        None => finalize_embedded_icmp_resolution_parts(
            worker_ctx.forwarding,
            worker_ctx.ha_state,
            now_secs,
            meta.ingress_ifindex as i32,
            icmp_match.resolution,
            arrival_zone,
        ),
    };
    let icmp_resolution = restamp_embedded_fabric_redirect(
        worker_ctx.forwarding,
        meta,
        pre_restamp_resolution,
        arrival_zone,
    );
    let restamped_fail_closed = pre_restamp_resolution.disposition
        == ForwardingDisposition::FabricRedirect
        && icmp_resolution.disposition == ForwardingDisposition::HAInactive;
    // #19164 review (P1-2 + R2 exhaustive match): authoritative non-forward
    // verdicts from the reply pipeline (or a fail-closed FabricRedirect
    // restamp) must terminate HERE, before the L2 frame builders inspect
    // `neighbor_mac`. Otherwise a neighbor-less `HAInactive` / `DiscardRoute` /
    // `RejectRoute` / `NextTableUnsupported` / `NoRoute` / etc. causes the
    // builder to return `None`, escaping as `NotHandled` into
    // `flowless_base_resolution` (potentially delivering to the host or wrong
    // route). Exhaustive match pins every `ForwardingDisposition` variant at
    // compile time: only `ForwardCandidate`, `LocalDelivery` (host-originated
    // flows), and `MissingNeighbor` (#15152) proceed past this guard.
    let authoritative_drop = match icmp_resolution.disposition {
        ForwardingDisposition::HAInactive
        | ForwardingDisposition::ClusterTerminalHAInactive
        | ForwardingDisposition::DiscardRoute
        | ForwardingDisposition::RejectRoute
        | ForwardingDisposition::NextTableUnsupported
        | ForwardingDisposition::NoRoute
        | ForwardingDisposition::TableUnavailable
        | ForwardingDisposition::PolicyDenied => true,
        ForwardingDisposition::FabricRedirect => {
            icmp_resolution.egress_ifindex <= 0
                || icmp_resolution.neighbor_mac.is_none()
                || icmp_resolution.src_mac.is_none()
        }
        ForwardingDisposition::ForwardCandidate
        | ForwardingDisposition::LocalDelivery
        | ForwardingDisposition::MissingNeighbor => false,
    };
    if (used_reply_verdict || restamped_fail_closed) && authoritative_drop {
        sessions.refund_icmp_error_not_delivered(&icmp_match.budget_key, now_ns);
        return EmbeddedIcmpReversal::TerminalDrop(icmp_resolution);
    }
    // #16053: promote the withheld ambiguous claim ONLY on this packet's
    // finalized-resolution owner-RG proof, then re-derive the arrival zone
    // from the promoted override. A proved peer punt already arrives as
    // `ingress_zone_override`, so this or-else never re-gates it; an
    // unowned claim yields None and the raw fabric arrival zone stands.
    // #17031: ungated promoted-or-raw in transit_policy (this arm must
    // not re-gate a proved punt — see promoted_zone_override).
    let effective_ingress_zone_override = super::transit_policy::promoted_zone_override(
        worker_ctx.forwarding,
        worker_ctx.ha_state,
        now_secs,
        ingress_zone_override,
        ambiguous_zone,
        icmp_resolution,
    );
    let arrival_zone = actual_embedded_icmp_ingress_zone(
        worker_ctx.forwarding,
        meta,
        effective_ingress_zone_override,
    );
    // #10666/#18174/#18557: a path error quoting a live session rides the
    // RELATED bypass iff it arrives from the side the quoted packet travels
    // toward (inbound, a forward quote) or from (outbound, a reply quote) —
    // the #7169 arrival rule applied as an admission check, not a match
    // constraint. The match stays Unconstrained on purpose: an intermediate
    // router's error still ingresses on the egress link, so the zone check
    // keeps PMTUD and traceroute working while a wrong-zone forgery falls to
    // the #9948 gate below.
    // #10671: the matcher resolves whether this quote names the forward or
    // reply packet (`via_reply_key XOR is_reverse`) and carries its
    // expected arrival zone on every arm, so one direction-derived zone
    // serves translated and untranslated matches alike.
    // #10684: scope the RELATED bypass to genuine path errors (v4 3/11/12,
    // v6 1-4). Source Quench (4, deprecated by RFC 6633) and Redirect (5,
    // link-scoped) quoting a live session still face arrival-to-egress
    // policy. Keep `is_icmp_error`'s broader 4/5 set for NAT reversal
    // (#2393); only policy-less admission is scoped. This matches the host
    // path, which already excludes 4/5.
    // #18174: #10666 admitted only NAT'd PMTUD (v4 3/4, v6 2/0), so every
    // NAT'd Time Exceeded and Destination Unreachable — every traceroute /
    // mtr hop past an SNAT firewall, and a UDP traceroute's final port
    // unreachable — reached the reverse `wan -> lan` pair and died under
    // default deny (live: POLICY_DENY src=<hop> dst=<LAN host> for every
    // hop). The same-family builders are the SAME code for PMTUD and for
    // Time Exceeded, so the narrower scope bought no safety the untranslated
    // arm lacked; the per-session F-077 budget and the zone check bound both.
    // Only FORWARD quotes widen — errors the session's far side sends back
    // about the client's packets. A NAT'd REPLY-quote error keeps the
    // PMTUD-only admission: the outbound SNAT error (#6474: an internal host
    // ORIGINATES it about a reply it declined and the builder re-NATs it to
    // the public identity) and its already-re-NAT'd fabric hand-off at the
    // peer (#13772, where `outbound_snat` is deliberately false) both stay a
    // `lan -> wan` policy decision on the internal sender (#13649), exactly
    // as before.
    // #18557: the separate NAT64 cross-family arm uses the same path-error
    // types in both directions, but only in the quoted session's expected
    // arrival zone.
    let expected_arrival_zone = icmp_match.related_expected_zone;
    let untranslated = icmp_match.nat.rewrite_src.is_none()
        && icmp_match.nat.rewrite_dst.is_none()
        && icmp_match.nat.rewrite_src_port.is_none()
        && icmp_match.nat.rewrite_dst_port.is_none();
    let related_type = if untranslated || !icmp_match.quoted_is_reply {
        outer_is_related_path_error(packet_frame, meta)
    } else {
        outer_is_pmtud_error(packet_frame, meta)
    };
    let related_admit = expected_arrival_zone != 0
        && arrival_zone == expected_arrival_zone
        && related_type;
    // Builders consume the match's resolution for L2 construction. Replace it
    // with the finalized (possibly zone-stamped FabricRedirect) decision before
    // building the prebuilt frame.
    icmp_match.resolution = icmp_resolution;
    if matches!(packet_ttl_would_expire(packet_frame, meta), Some(true)) {
        // #10667: the match was charged pre-policy; a TTL-expired error is
        // never delivered, so refund — refused errors must not starve
        // permitted ones.
        sessions.refund_icmp_error_not_delivered(&icmp_match.budget_key, now_ns);
        return EmbeddedIcmpReversal::Dropped;
    }
    if !crate::afxdp::icmp_embed::inbound_embedded_icmp_checksum_valid(packet_frame, meta) {
        // #20316: a matched ICMP error with a corrupted outer IPv4, outer ICMP,
        // or embedded IPv4 checksum MUST be dropped (and its F-077 token
        // refunded), never returned as `NotHandled` (which would fall through
        // to flowless L3 forwarding and leak an untranslated error onto WAN).
        sessions.refund_icmp_error_not_delivered(&icmp_match.budget_key, now_ns);
        return EmbeddedIcmpReversal::Dropped;
    }
    let qinq_egress = worker_ctx
        .forwarding
        .parity
        .qinq_egress_tag(icmp_resolution.egress_ifindex);
    let rewritten = match meta.addr_family as i32 {
        // #6474/#20191: an OUTBOUND error through source NAT takes the re-NAT
        // builders (external outer source + associable quote), preserving QinQ
        // stacked egress tags when the egress unit is a QinQ sub-interface.
        libc::AF_INET if icmp_match.outbound_snat => {
            build_snat_outbound_icmp_error_v4_with_qinq(
                packet_frame,
                meta,
                &icmp_match,
                qinq_egress,
            )
        }
        libc::AF_INET6 if icmp_match.outbound_snat => {
            build_snat_outbound_icmp_error_v6_with_qinq(
                packet_frame,
                meta,
                &icmp_match,
                qinq_egress,
            )
        }
        libc::AF_INET => build_nat_reversed_icmp_error_v4_with_qinq(
            packet_frame,
            meta,
            &icmp_match,
            qinq_egress,
        ),
        libc::AF_INET6 => build_nat_reversed_icmp_error_v6_with_qinq(
            packet_frame,
            meta,
            &icmp_match,
            qinq_egress,
        ),
        _ => None,
    };
    let Some(rewritten_frame) = rewritten else {
        // #15152 (residual of #10667/#14123): the matcher already charged
        // the F-077 token (`nat_match_v4.rs` `note_icmp_error_delivered`),
        // but a same-family builder can still decline AFTER that charge —
        // e.g. `neighbor_mac?` / `src_mac?` in `icmp_embed/builders.rs`
        // when the client neighbor is missing, or a truncated/cross-family
        // quote. Falling through as `NotHandled` then LEAKS the token:
        // while the cause persists every genuine PMTUD / Time-Exceeded
        // error for this session is suppressed until refill (~1s for the
        // 64-burst at 64/s), exactly the starvation #14123 fixed for the
        // NAT64 arm. The error still falls through to flowless
        // enforcement unchanged (a miss is not a drop); only the charged
        // token is returned, mirroring every sibling post-match terminal
        // (TTL-expire above, CoS drop / policy-refuse in the queue tail).
        sessions.refund_icmp_error_not_delivered(&icmp_match.budget_key, now_ns);
        #[cfg(feature = "debug-log")]
        if icmpv6_trace {
            debug_log!(
                "ICMPV6_EMBED: build_none resolution={:?} egress_if={} tx_if={} neigh={:?}",
                icmp_resolution.disposition,
                icmp_resolution.egress_ifindex,
                icmp_resolution.tx_ifindex,
                icmp_resolution.neighbor_mac,
            );
        }
        return EmbeddedIcmpReversal::NotHandled;
    };
    let pre_snat_policy_src = if icmp_match.outbound_snat {
        let Some((policy_flow, _)) = queued_embedded_icmp_identity(packet_frame) else {
            // A matched outbound SNAT frame must never fall back to judging
            // the rewritten source if its original identity cannot be read.
            sessions.refund_icmp_error_not_delivered(&icmp_match.budget_key, now_ns);
            return EmbeddedIcmpReversal::Dropped;
        };
        Some(policy_flow.src_ip)
    } else if (meta.meta_flags & FABRIC_INGRESS_FLAG) != 0
        && icmp_match.nat.rewrite_dst.is_some()
        && queued_embedded_icmp_identity(packet_frame)
            .is_some_and(|(flow, _)| icmp_match.original_dst == flow.src_ip)
    {
        icmp_match.nat.rewrite_dst
    } else {
        None
    };
    let queued = queue_prebuilt_embedded_icmp_error(
        desc,
        meta,
        binding_index,
        worker_ctx,
        scratch_forwards,
        now_ns,
        sessions,
        &icmp_match.budget_key,
        icmp_resolution,
        rewritten_frame.into(),
        #[cfg(feature = "debug-log")]
        icmpv6_trace,
    );
    match queued {
        EmbeddedIcmpReversal::Queued {
            budget_key,
            policy_src_ip: _,
            policy_icmp: _,
            ..
        } => EmbeddedIcmpReversal::Queued {
            related_admit,
            policy_src_ip: pre_snat_policy_src,
            policy_icmp: None,
            budget_key,
        },
        other => other,
    }
}

/// Shared tail of the embedded-ICMP error paths (#5690 same-family
/// reversal, #6472 NAT64 cross-family translation): run egress CoS /
/// output classification on the already-finalized resolution and queue the
/// prebuilt frame as a forward that never seeds a session. Extracted so
/// both arms carry ONE copy of the CoS/target-binding/queue mechanics —
/// behavior for the #5690 path is byte-identical to the pre-extraction
/// inline tail.
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(super) fn queue_prebuilt_embedded_icmp_error(
    desc: XdpDesc,
    meta: UserspaceDpMeta,
    binding_index: usize,
    worker_ctx: &WorkerContext,
    scratch_forwards: &mut Vec<PendingForwardRequest>,
    now_ns: u64,
    sessions: &mut SessionTable,
    budget_key: &SessionKey,
    icmp_resolution: ForwardingResolution,
    rewritten_frame: crate::afxdp::cos::redirect_pool::PooledBuffer,
    #[cfg(feature = "debug-log")] icmpv6_trace: bool,
) -> EmbeddedIcmpReversal {
    // #14122: classify CoS / the egress output filter on the frame that
    // actually leaves the box. `rewritten_frame` is post-translation (its
    // outer family, addresses and ICMP type/code may all differ from the
    // ingress packet — NAT64 swaps ICMPv6<->ICMP and the address family),
    // while `meta` describes the INGRESS packet. The pre-fix tail passed the
    // ingress `meta`, no post-translation flow key and
    // `term_match_extra_from_meta(meta)`: the flowless arm then selected the
    // output filter by the ingress family, matched it against the ingress
    // addresses/protocol, and (via the meta-only extra) reported
    // `l4_present=false` for ICMP, so every `icmp-type`/`icmp-code` term
    // failed closed and never matched. A V6->V4 NAT64 reversed error could
    // therefore evade a matching IPv4 output rule, and the queue below marks
    // classification complete so no second authoritative check runs.
    //
    // Derive the extra, the synthetic wire key and the classification meta
    // from the rewritten frame exactly as the #7656 flowless forward path
    // does (`forward_request.rs`): family/addresses/protocol move together
    // from the wire, the ICMP type/code come from the wire L4 header, and
    // ports stay 0 with `ports_unknown` set so no port term can match a
    // fabricated tuple. BA classification (DSCP/PCP) still reads the packet
    // via `wire_meta.dscp`/`ingress_*`; the NAT64 translators copy the
    // traffic class / TOS into the rewritten frame, and the same-family
    // builders preserve the outer header, so that read is the egress one.
    // Every derivation failure fails closed (drop + budget refund, the same
    // terminal as a CoS drop) rather than falling back to the ingress tuple.
    let Some((wire_flow, wire_meta)) = queued_embedded_icmp_identity(&rewritten_frame) else {
        sessions.refund_icmp_error_not_delivered(budget_key, now_ns);
        return EmbeddedIcmpReversal::Dropped;
    };
    // `queued_embedded_icmp_identity` leaves DSCP 0 (it parses addresses
    // only); recover the egress DSCP from the rewritten wire header so BA
    // classification sees the packet that leaves, not a zeroed class.
    let wire_dscp = {
        let l3 = wire_meta.l3_offset as usize;
        match wire_meta.addr_family as i32 {
            libc::AF_INET => rewritten_frame.get(l3 + 1).map(|tos| tos >> 2).unwrap_or(0),
            libc::AF_INET6 => rewritten_frame
                .get(l3..l3 + 2)
                .map(|b| (((b[0] & 0x0f) << 2) | (b[1] >> 6)) & 0x3f)
                .unwrap_or(0),
            _ => 0,
        }
    };
    let mut wire_forward_meta: ForwardPacketMeta = wire_meta.into();
    wire_forward_meta.ingress_ifindex = meta.ingress_ifindex;
    wire_forward_meta.ingress_vlan_id = meta.ingress_vlan_id;
    wire_forward_meta.ingress_pcp = meta.ingress_pcp;
    wire_forward_meta.ingress_vlan_present = meta.ingress_vlan_present;
    wire_forward_meta.dscp = wire_dscp;
    wire_forward_meta.fabric_ingress_ifindex = meta.fabric_ingress_ifindex;
    let mut extra =
        crate::afxdp::frame::term_match_extra_from_frame(&rewritten_frame, wire_forward_meta);
    extra.ports_unknown = true;
    if worker_ctx.forwarding.has_dpi {
        let (dpi_app_id, _, _) = sessions.dpi_state_for(budget_key);
        crate::afxdp::forward_request::stamp_term_match_extra_dpi(
            &mut extra,
            worker_ctx.forwarding,
            dpi_app_id,
        );
    }
    let icmp_decision = SessionDecision {
        resolution: icmp_resolution,
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let target_ifindex = if icmp_decision.resolution.tx_ifindex > 0 {
        icmp_decision.resolution.tx_ifindex
    } else {
        resolve_tx_binding_ifindex(worker_ctx.forwarding, icmp_decision.resolution.egress_ifindex)
    };
    let cos = resolve_cos_tx_selection_at_prenat(
        worker_ctx.forwarding,
        icmp_decision.resolution.egress_ifindex,
        wire_forward_meta,
        // #5690/#14122: the reversed error is a synthesized L3 reply with no
        // trustworthy 5-tuple (a non-query ICMP error's `[l4+4..l4+6)` bytes
        // are a control word, not ports), so it never becomes a session /
        // flow-cache authority. The egress OUTPUT filter instead runs on the
        // post-translation L3 wire key (ports 0) via the flowless-wire slot,
        // and the ingress INPUT re-walk runs on that same L3 tuple — the only
        // tuple this packet has. Port terms fail closed on both legs
        // (`ports_unknown` above; ICMP carries no ports at all).
        None,
        None,
        extra,
        now_ns,
        Some(&wire_flow.forward_key),
        Some(&wire_flow.forward_key),
    );
    if cos.drop {
        #[cfg(feature = "debug-log")]
        if icmpv6_trace {
            debug_log!(
                "ICMPV6_EMBED: cos_drop egress_if={}",
                icmp_decision.resolution.egress_ifindex,
            );
        }
        // #10667: refund the pre-policy charge — a CoS-dropped error is
        // never delivered.
        sessions.refund_icmp_error_not_delivered(budget_key, now_ns);
        return EmbeddedIcmpReversal::OutputFilterDropped;
    }
    let target_binding_index = worker_ctx.binding_lookup.target_index(
        binding_index,
        worker_ctx.ident.ifindex,
        worker_ctx.ident.queue_id,
        target_ifindex,
    );
    #[cfg(feature = "debug-log")]
    if icmpv6_trace {
        debug_log!(
            "ICMPV6_EMBED: queued resolution={:?} egress_if={} tx_if={} target_if={}",
            icmp_decision.resolution.disposition,
            icmp_decision.resolution.egress_ifindex,
            icmp_decision.resolution.tx_ifindex,
            target_ifindex,
        );
    }
    scratch_forwards.push(PendingForwardRequest {
        target_ifindex,
        target_binding_index,
        ingress_queue_id: worker_ctx.ident.queue_id,
        desc,
        // #16603: retain access to the received bytes for dispatch's
        // mirror decision. Normal ingress remains in UMEM; when GRE has
        // decapsulated into an owned inner frame, the poll path moves that
        // existing allocation into `Owned` before the descriptor is recycled.
        frame: PendingForwardFrame::PrebuiltTransit {
            frame: rewritten_frame,
            ingress_source: PrebuiltTransitIngress::Descriptor,
            ingress_meta: meta.into(),
        },
        // #15947 (H26-02): the queued frame is the TRANSLATED wire frame,
        // so the request meta must describe it (family/protocol/DSCP/offsets
        // from wire_forward_meta), not the ingress packet — dispatch stamps
        // expected_* and mirror-classifies from this meta. Ingress identity
        // (ifindex/VLAN/PCP) was already carried onto wire_forward_meta
        // above, so mirror config resolution still keys on the ingress unit.
        meta: wire_forward_meta,
        decision: icmp_decision,
        apply_nat_on_fabric: false,
        expected_ports: None,
        // #5690: keep `flow_key` None so the non-query ICMP error never becomes
        // a session / flow-cache authority — the same invariant #3290 protects
        // by routing it flowless in the first place.
        flow_key: None,
        nat64_reverse: None,
        overlap_admissions: None,
        cos_queue_id: cos.queue_id,
        dscp_rewrite: cos.dscp_rewrite,
        cos_tx_selection_resolved: true,
    });
    EmbeddedIcmpReversal::Queued {
        related_admit: false,
        policy_src_ip: None,
        policy_icmp: None,
        budget_key: budget_key.clone(),
    }
}

/// Authorize the queued disposition and, for locally forwardable frames, apply
/// the flowless transit zone-policy gate. Only `ForwardCandidate` dispositions
/// are policy-evaluated here; non-forward dispositions fail closed without a
/// fabricated policy event. The input/PBR filters are intentionally evaluated
/// by the caller before either ICMP arm (#7359/#9528); this helper is the missing
/// final authorization that the queued prebuilt otherwise skips (#9948).
/// The policy direction is the packet's actual arrival zone to the queued
/// resolution's egress zone, not the quoted session's original direction.
/// That keeps a forged error arriving from an untrusted zone subject to the
/// same `wan -> lan` policy as any other flowless transit packet, while a
/// genuine path error (PMTUD, Time Exceeded, Destination Unreachable,
/// Parameter Problem) arriving from the quoted session's far side rides the
/// RELATED bypass (#10666/#18174) and an explicitly permitted error still
/// passes (#7169).
/// #17303: explicit verdict for queued embedded-ICMP policy enforcement so
/// callers distinguish a real zone-policy denial from a non-policy refusal
/// (upstream disposition or malformed prebuilt frame) without conflating
/// `ForwardCandidate` with `PolicyDenied` in `record_queued_embedded_icmp_refusal`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::afxdp) enum QueuedEmbeddedIcmpPolicyVerdict {
    Allowed,
    PolicyDenied,
    RefusedNonPolicy,
}

#[cfg(test)]
pub(in crate::afxdp) fn enforce_queued_embedded_icmp_policy(
    queued_frame: &[u8],
    ingress_meta: UserspaceDpMeta,
    ingress_zone_override: Option<u32>,
    ambiguous_zone: Option<u32>,
    resolution: ForwardingResolution,
    worker_ctx: &WorkerContext,
    now_ns: u64,
    now_secs: u64,
    related_admit: bool,
    policy_src_ip: Option<IpAddr>,
    policy_icmp: Option<(u8, u8)>,
) -> bool {
    matches!(
        enforce_queued_embedded_icmp_policy_verdict(
            queued_frame,
            ingress_meta,
            ingress_zone_override,
            ambiguous_zone,
            resolution,
            worker_ctx,
            now_ns,
            now_secs,
            related_admit,
            policy_src_ip,
            policy_icmp,
        ),
        QueuedEmbeddedIcmpPolicyVerdict::Allowed
    )
}

pub(in crate::afxdp) fn enforce_queued_embedded_icmp_policy_verdict(
    queued_frame: &[u8],
    ingress_meta: UserspaceDpMeta,
    ingress_zone_override: Option<u32>,
    ambiguous_zone: Option<u32>,
    resolution: ForwardingResolution,
    worker_ctx: &WorkerContext,
    now_ns: u64,
    now_secs: u64,
    related_admit: bool,
    policy_src_ip: Option<IpAddr>,
    policy_icmp: Option<(u8, u8)>,
) -> QueuedEmbeddedIcmpPolicyVerdict {
    // A queued prebuilt never reaches the later flowless disposition arms:
    // both callers continue after this adjudicator and TX dispatch sends a
    // `Prebuilt` unconditionally. FabricRedirect is the one peer-owned
    // exception: #3291 adjudicates it on the owning peer, and TX #1946
    // explicitly transmits its prebuilt frame across the fabric.
    if resolution.disposition == ForwardingDisposition::FabricRedirect {
        return QueuedEmbeddedIcmpPolicyVerdict::Allowed;
    }
    // A supported same-family path error quoting a live session, translated
    // or not, is admitted by the type- and zone-scoped RELATED contract
    // (#10286/#10684/#18174); a NAT'd reply-quote error rides the same bypass
    // only as PMTUD (#10666), and a NAT64 error rides it for every path
    // error (#18557), always with its arrival validated against the quoted
    // session's direction.
    // Keep the reverse flowless zone pair scoped to ForwardCandidate; a
    // non-forward disposition is not a policy verdict.
    if related_admit && resolution.disposition == ForwardingDisposition::ForwardCandidate {
        return QueuedEmbeddedIcmpPolicyVerdict::Allowed;
    }
    // Only a ForwardCandidate is adjudicated by this gate. Other local
    // dispositions have an authoritative non-policy cause (for example,
    // HAInactive or an upstream PolicyDenied); do not invent a default-policy
    // verdict or duplicate its event here.
    if resolution.disposition != ForwardingDisposition::ForwardCandidate {
        return QueuedEmbeddedIcmpPolicyVerdict::RefusedNonPolicy;
    }
    let Some((mut policy_flow, mut policy_meta)) = queued_embedded_icmp_identity(queued_frame)
    else {
        // A prebuilt frame that cannot expose an L3 policy identity is not
        // safe to deliver. Builders normally make this unreachable; keeping
        // the gate fail-closed protects the queue if a new builder regresses.
        return QueuedEmbeddedIcmpPolicyVerdict::RefusedNonPolicy;
    };
    // #14316: the deny event below keeps the queued (wire) identity; only
    // the policy EVALUATION judges the original sender when carried.
    let wire_flow = policy_flow.clone();
    if let Some(src_ip) = policy_src_ip {
        policy_flow.src_ip = src_ip;
        policy_flow.forward_key.src_ip = src_ip;
    }
    policy_meta.ingress_ifindex = ingress_meta.ingress_ifindex;
    policy_meta.ingress_vlan_id = ingress_meta.ingress_vlan_id;
    let ingress_logical = super::resolve_ingress_logical_ifindex(
        worker_ctx.forwarding,
        ingress_meta.ingress_ifindex as i32,
        ingress_meta.ingress_vlan_id,
    )
    .unwrap_or(ingress_meta.ingress_ifindex as i32);
    // #16053: the same owner-RG promotion as the match arm — the packet's
    // own (queued) resolution is the proof, never the claimed zone alone.
    // #17031: the ONE admission rule in transit_policy.
    let gated_zone_override = super::transit_policy::admission_zone_override(
        worker_ctx.forwarding,
        worker_ctx.ha_state,
        now_secs,
        ingress_zone_override,
        ambiguous_zone,
        resolution,
    );
    let (from_zone_id, to_zone_id) = super::zone_pair_ids_for_flow_with_override(
        worker_ctx.forwarding,
        ingress_logical,
        gated_zone_override,
        resolution.egress_ifindex,
    );
    // #10729 X2-F6: same effective-proto-51 substitution as the transit
    // flowless arms (identity today: prebuilts carry no AH).
    // #14123: a policy source override carries the ORIGINAL packet's
    // family; the queued frame is its translation, so the original
    // packet's protocol (read from its family) is the policy protocol.
    // Without this a V6→V4 override would evaluate an ICMPv6 sender
    // under the translated frame's ICMPv4 protocol and no
    // ICMPv6-application rule could ever match it.
    // #14316: likewise, a carried `policy_icmp` is the ORIGINAL type/code
    // (pre-translation); the queued frame's are the RFC 7915 translation,
    // so icmp-type terms must judge the carried pair when present.
    let policy_proto = match policy_src_ip {
        Some(IpAddr::V6(_)) if policy_flow.dst_ip.is_ipv4() => PROTO_ICMPV6,
        Some(IpAddr::V4(_)) if policy_flow.dst_ip.is_ipv6() => PROTO_ICMP,
        _ => crate::afxdp::frame::flowless_effective_protocol(queued_frame, policy_meta),
    };
    let policy_result = crate::policy::evaluate_policy_result_l3_aware_at(
        &worker_ctx.forwarding.policy,
        from_zone_id,
        to_zone_id,
        policy_flow.src_ip,
        policy_flow.dst_ip,
        policy_proto,
        0,
        0,
        policy_icmp.or_else(|| super::policy_packet_icmp(queued_frame, policy_meta)),
        queued_frame.len() as u64,
        false,
        now_ns,
    );
    if matches!(policy_result.action, PolicyAction::Permit) {
        return QueuedEmbeddedIcmpPolicyVerdict::Allowed;
    }
    let owner_rg_id = super::owner_rg_for_resolution(worker_ctx.forwarding, resolution);
    super::emit_policy_deny_event(
        worker_ctx.event_stream,
        &wire_flow,
        &NatDecision::default(),
        policy_meta,
        from_zone_id,
        to_zone_id,
        owner_rg_id,
        policy_result.policy_id,
        policy_result.action,
        0,
        false,
        now_ns,
    );
    QueuedEmbeddedIcmpPolicyVerdict::PolicyDenied
}

/// #18174: an embedded-ICMP error handed to the fabric peer must carry the
/// zone it ACTUALLY arrived in. The resolution can come from the quoted
/// session's cached reverse half, whose FabricRedirect was minted for that
/// session's REPLY traffic: production reverse synthesis
/// (`build_reverse_session_from_forward_match_in_table`) stamps a "fabric
/// return" with the FORWARD flow's ingress zone (`lan`), and
/// `finalize_embedded_icmp_resolution_parts` keeps an existing
/// FabricRedirect verbatim. Live on tcp with RG2 split to node1, every hop's
/// reversed Time Exceeded therefore reached the LAN owner claiming `lan`,
/// failed the RELATED arrival check (expected: the forward egress zone,
/// `wan`) and was default-denied `lan -> lan`. Re-derive the stamp from the
/// real arrival zone; a fabric arrival is never re-stamped (it is not
/// redirected again).
///
/// #19164 review (P1-1): an unzoned non-fabric arrival (`arrival_zone == 0`)
/// MUST NOT keep a session-metadata zone stamp (`wan`/`lan`) from the stored
/// or re-resolved redirect — doing so would forge a trusted zone stamp on the
/// peer. Re-derive through `resolve_fabric_redirect_for_ingress_zone`:
/// single-table deployments (`!has_routing_domains`) receive an unstamped
/// `fabric.local_mac` redirect, while routing-domain deployments (or any
/// topology without a live fabric) fail closed to `HAInactive`.
pub(in crate::afxdp) fn restamp_embedded_fabric_redirect(
    forwarding: &ForwardingState,
    meta: UserspaceDpMeta,
    resolution: ForwardingResolution,
    arrival_zone: u32,
) -> ForwardingResolution {
    if resolution.disposition != ForwardingDisposition::FabricRedirect
        || crate::afxdp::forwarding::ingress_is_fabric(forwarding, meta.ingress_ifindex as i32)
    {
        return resolution;
    }
    let peer_mtu = resolution.fabric_redirect_peer_mtu();
    crate::afxdp::forwarding::resolve_fabric_redirect_for_ingress_zone(
        forwarding,
        (arrival_zone != 0).then_some(arrival_zone),
    )
    .map(|mut redirect| {
        redirect.apply_fabric_redirect_peer_mtu(peer_mtu);
        redirect
    })
    .unwrap_or(ForwardingResolution {
        disposition: ForwardingDisposition::HAInactive,
        egress_ifindex: 0,
        tx_ifindex: 0,
        neighbor_mac: None,
        src_mac: None,
        route_mtu: 0,
        transport_route_mtu: 0,
        ..resolution
    })
}

/// #10684/#18174/#18557: the same-family RELATED path-error branch (untranslated
/// and translated FORWARD quotes) and the NAT64 cross-family arms keep only
/// ICMPv4 errors with usable path-error semantics (Destination Unreachable,
/// Time Exceeded, Parameter Problem) and the supported quoted-packet ICMPv6
/// errors (Destination Unreachable, Packet Too Big, Time Exceeded, Parameter
/// Problem). Deprecated Source Quench and link-scoped Redirect remain
/// policy-gated.
pub(super) fn outer_is_related_path_error(
    packet_frame: &[u8],
    meta: UserspaceDpMeta,
) -> bool {
    let l4 = meta.l4_offset as usize;
    match (meta.protocol, packet_frame.get(l4).copied()) {
        (PROTO_ICMP, Some(3 | 11 | 12)) => true,
        (PROTO_ICMPV6, Some(1 | 2 | 3 | 4)) => true,
        _ => false,
    }
}

/// #10666: whether the OUTER error is the PMTUD signal — v4
/// Fragmentation-Needed (type 3 / code 4, RFC 1191) or v6 Packet-Too-Big
/// (type 2 / code 0, RFC 4443). Since #18174 this scopes a same-family
/// NAT'd REPLY-quote error (#6474/#13649/#13772); every other same-family
/// match and both NAT64 arms (#18557) admit each path error through
/// `outer_is_related_path_error`.
pub(super) fn outer_is_pmtud_error(packet_frame: &[u8], meta: UserspaceDpMeta) -> bool {
    let l4 = meta.l4_offset as usize;
    match (
        meta.protocol,
        packet_frame.get(l4).copied(),
        packet_frame.get(l4 + 1).copied(),
    ) {
        (PROTO_ICMP, Some(3), Some(4)) => true,
        (PROTO_ICMPV6, Some(2), Some(0)) => true,
        _ => false,
    }
}

/// #10666: the quoted session's FORWARD-direction zones (ingress side →
/// egress side), normalizing a reverse-half match back to the forward
/// flow so the RELATED arrival check reads one way for every match arm.
pub(in crate::afxdp) fn related_forward_zones(metadata: &SessionMetadata) -> (u32, u32) {
    if metadata.is_reverse {
        (metadata.egress_zone, metadata.ingress_zone)
    } else {
        (metadata.ingress_zone, metadata.egress_zone)
    }
}

/// Resolve the zone identity that a peer-owned embedded error must carry.
/// Fabric ingress already supplies an authenticated override; otherwise derive
/// the actual packet arrival zone from the logical ingress unit, not the quoted
/// session metadata.
pub(super) fn actual_embedded_icmp_ingress_zone(
    forwarding: &ForwardingState,
    meta: UserspaceDpMeta,
    ingress_zone_override: Option<u32>,
) -> u32 {
    ingress_zone_override.unwrap_or_else(|| {
        let logical_ifindex = super::resolve_ingress_logical_ifindex(
            forwarding,
            meta.ingress_ifindex as i32,
            meta.ingress_vlan_id,
        )
        .unwrap_or(meta.ingress_ifindex as i32);
        forwarding
            .ifindex_to_zone_id
            .get(&logical_ifindex)
            .copied()
            .unwrap_or(0)
    })
}

#[cfg(test)]
mod tests_12866 {
    use super::*;

    fn meta(parent: i32, vlan: u16, shim_zone: u32) -> UserspaceDpMeta {
        let mut m = UserspaceDpMeta::default();
        m.ingress_ifindex = parent as u32;
        m.ingress_vlan_id = vlan;
        m.ingress_zone = shim_zone;
        m
    }

    #[test]
    fn unzoned_logical_unit_resolves_zero_not_shim_zone_12866() {
        let mut fwd = ForwardingState::default();
        // Known VLAN unit 20 on parent 10, deliberately unzoned.
        fwd.ingress_logical_ifindex.insert((10, 100), 20);
        // The physical parent has zone 7, but the known logical child is unzoned.
        fwd.ifindex_to_zone_id.insert(10, 7);
        assert_eq!(
            actual_embedded_icmp_ingress_zone(&fwd, meta(10, 100, 7), None),
            0
        );
    }

    #[test]
    fn zoned_logical_unit_resolves_own_zone_12866() {
        let mut fwd = ForwardingState::default();
        fwd.ingress_logical_ifindex.insert((10, 100), 20);
        fwd.ifindex_to_zone_id.insert(20, 9);
        assert_eq!(
            actual_embedded_icmp_ingress_zone(&fwd, meta(10, 100, 7), None),
            9
        );
    }

    #[test]
    fn override_takes_precedence_12866() {
        let fwd = ForwardingState::default();
        assert_eq!(
            actual_embedded_icmp_ingress_zone(&fwd, meta(10, 100, 7), Some(3)),
            3
        );
    }

    #[test]
    fn resolver_miss_unzoned_physical_resolves_zero_12866() {
        let fwd = ForwardingState::default();
        assert_eq!(
            actual_embedded_icmp_ingress_zone(&fwd, meta(10, 0, 7), None),
            0
        );
    }

    #[test]
    fn zoned_physical_fallback_resolves_own_zone_12866() {
        let mut fwd = ForwardingState::default();
        fwd.ifindex_to_zone_id.insert(10, 7);
        assert_eq!(
            actual_embedded_icmp_ingress_zone(&fwd, meta(10, 0, 5), None),
            7
        );
    }
}

/// Recover the outer L3 identity from the actual prebuilt wire frame. The
/// queued frame can be cross-family (NAT64), so the original ingress metadata
/// is not authoritative for policy addresses or ICMP type/code. Also used
/// by the NAT64 arm (#14123) to read the original error sender from the
/// arriving frame before translation.
pub(in crate::afxdp) fn queued_embedded_icmp_identity(frame: &[u8]) -> Option<(SessionFlow, UserspaceDpMeta)> {
    let l3 = crate::afxdp::frame::frame_l3_offset(frame)?;
    let version = frame.get(l3).map(|byte| byte >> 4)?;
    let (addr_family, protocol, src_ip, dst_ip) = match version {
        4 => {
            let src = <[u8; 4]>::try_from(frame.get(l3 + 12..l3 + 16)?).ok()?;
            let dst = <[u8; 4]>::try_from(frame.get(l3 + 16..l3 + 20)?).ok()?;
            (
                libc::AF_INET as u8,
                *frame.get(l3 + 9)?,
                IpAddr::V4(Ipv4Addr::from(src)),
                IpAddr::V4(Ipv4Addr::from(dst)),
            )
        }
        6 => {
            let src = <[u8; 16]>::try_from(frame.get(l3 + 8..l3 + 24)?).ok()?;
            let dst = <[u8; 16]>::try_from(frame.get(l3 + 24..l3 + 40)?).ok()?;
            (
                libc::AF_INET6 as u8,
                PROTO_ICMPV6,
                IpAddr::V6(Ipv6Addr::from(src)),
                IpAddr::V6(Ipv6Addr::from(dst)),
            )
        }
        _ => return None,
    };
    let l4 = crate::afxdp::frame::frame_l4_offset(frame, addr_family)?;
    let policy_meta = UserspaceDpMeta {
        l3_offset: l3 as u16,
        l4_offset: l4 as u16,
        pkt_len: frame.len().min(u16::MAX as usize) as u16,
        addr_family,
        protocol,
        ..UserspaceDpMeta::default()
    };
    let flow = SessionFlow {
        src_ip,
        dst_ip,
        forward_key: SessionKey {
            addr_family,
            protocol,
            src_ip,
            dst_ip,
            src_port: 0,
            dst_port: 0,
            discriminator: Default::default(),
            routing_domain: 0,
        },
    };
    Some((flow, policy_meta))
}
